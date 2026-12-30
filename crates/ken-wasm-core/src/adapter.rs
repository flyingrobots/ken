//! Top-level bounded byte-in / canonical-JCS-byte-out WASM execution adapter (`T07`, `PR06`).
//!
//! Accepts a UTF-8 `ken.wasm-request/v1` JSON byte slice, enforces strict JSON decoding
//! (rejecting bare unsafe integers outside `±(2^53 - 1)`), cooperative cancellation,
//! tighten-only budget bounds, explicit numeric profile resolution, and in-memory
//! execution, returning canonical RFC 8785 JCS UTF-8 `ken.wasm-response/v1` bytes.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ken_bundle::verify_bundle_v2;
use ken_canon::{canonicalize_value_jcs, decode_strict_json};
use ken_exec::{
    ExecContext, ExecutionMetadata, InMemoryCutProvider, canonical_result_digest_hex,
    emit_derivation_receipt, execute_with_budget,
};
use ken_numeric::ExactTracker;
use serde_json::Value as JsonValue;

use crate::carrier_replay::{
    decode_base64_carrier_v2, inspect_carrier_in_memory, replay_investigation_from_carrier,
    replay_scenario_from_carrier,
};
use crate::profiles::{supported_numeric_profiles, verify_numeric_profile_binding};
use crate::protocol::{
    ExecuteQueryRequest, ExecuteQueryResult, ListProfilesResult, WASM_REQUEST_VERSION,
    WasmAdapterError, WasmErrorCode, WasmLimits, WasmOperation, WasmRequest, WasmResponse,
};
use crate::value_codec::{decode_row_from_wire, encode_rows_to_wire};

/// Executes a versioned `ken.wasm-request/v1` byte payload using default [`WasmLimits`]
/// and returns canonical RFC 8785 JCS `ken.wasm-response/v1` bytes.
///
/// Panic-free: every invalid input, unknown profile, malformed carrier, cancellation,
/// or exhausted budget yields a canonical JSON error response with no `result` payload.
#[must_use]
pub fn execute_request_bytes(req_bytes: &[u8], cancelled: &AtomicBool) -> Vec<u8> {
    execute_request_bytes_with_limits(req_bytes, &WasmLimits::default(), cancelled)
}

/// Executes a versioned `ken.wasm-request/v1` byte payload enforcing explicit [`WasmLimits`],
/// returning canonical RFC 8785 JCS `ken.wasm-response/v1` bytes.
#[must_use]
pub fn execute_request_bytes_with_limits(
    req_bytes: &[u8],
    limits: &WasmLimits,
    cancelled: &AtomicBool,
) -> Vec<u8> {
    let response = match dispatch_request(req_bytes, limits, cancelled) {
        Ok(result_value) => WasmResponse::ok(result_value),
        Err(err) => WasmResponse::error(&err),
    };
    encode_canonical_response(&response, limits.max_response_bytes)
}

fn dispatch_request(
    req_bytes: &[u8],
    base_limits: &WasmLimits,
    cancelled: &AtomicBool,
) -> Result<JsonValue, WasmAdapterError> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(WasmAdapterError::new(
            WasmErrorCode::Cancelled,
            "execution cancelled",
        ));
    }
    if req_bytes.len() > base_limits.max_request_bytes {
        return Err(WasmAdapterError::new(
            WasmErrorCode::LimitExceeded,
            format!(
                "request byte length {} exceeds max_request_bytes {}",
                req_bytes.len(),
                base_limits.max_request_bytes
            ),
        ));
    }
    let req_str = std::str::from_utf8(req_bytes).map_err(|_| {
        WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            "request payload is not valid UTF-8",
        )
    })?;
    let strict_val = decode_strict_json(req_str.as_bytes()).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("strict JSON decode failed: {e}"),
        )
    })?;
    let request: WasmRequest = serde_json::from_value(strict_val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("request schema decode failed: {e}"),
        )
    })?;
    if request.version != WASM_REQUEST_VERSION {
        return Err(WasmAdapterError::new(
            WasmErrorCode::UnsupportedRequestVersion,
            format!(
                "unsupported request version {:?}; expected {WASM_REQUEST_VERSION:?}",
                request.version
            ),
        ));
    }

    let request_cancelled = request
        .limits
        .as_ref()
        .and_then(|l| l.cancelled)
        .unwrap_or(false);
    let effective_cancelled =
        AtomicBool::new(cancelled.load(Ordering::SeqCst) || request_cancelled);
    if effective_cancelled.load(Ordering::SeqCst) {
        return Err(WasmAdapterError::new(
            WasmErrorCode::Cancelled,
            "execution cancelled",
        ));
    }

    let effective_limits = match &request.limits {
        Some(overrides) => overrides.apply_tightening(*base_limits),
        None => *base_limits,
    };

    match request.operation {
        WasmOperation::ListProfiles => {
            let profiles = supported_numeric_profiles()?;
            to_json_value(&ListProfilesResult { profiles })
        }
        WasmOperation::InspectCarrier { carrier_base64 } => {
            let inspected = inspect_carrier_in_memory(&carrier_base64, &effective_limits)?;
            to_json_value(&inspected)
        }
        WasmOperation::ExecuteQuery(req) => {
            let executed = execute_query_in_memory(&req, &effective_limits, &effective_cancelled)?;
            to_json_value(&executed)
        }
        WasmOperation::ReplayScenario(req) => {
            let replayed =
                replay_scenario_from_carrier(&req, &effective_limits, &effective_cancelled)?;
            to_json_value(&replayed)
        }
        WasmOperation::ReplayInvestigation(req) => {
            let replayed =
                replay_investigation_from_carrier(&req, &effective_limits, &effective_cancelled)?;
            to_json_value(&replayed)
        }
    }
}

fn verify_optional_carrier(
    carrier_base64: Option<&str>,
    limits: &WasmLimits,
) -> Result<Option<String>, WasmAdapterError> {
    let Some(b64) = carrier_base64 else {
        return Ok(None);
    };
    let bundle = decode_base64_carrier_v2(b64, limits)?;
    let caps = verify_bundle_v2(&bundle, limits.bundle_limits).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::MalformedCarrier,
            format!("carrier verification failed: {e}"),
        )
    })?;
    if !caps.offline_complete {
        return Err(WasmAdapterError::new(
            WasmErrorCode::CarrierNotOfflineComplete,
            "carrier declares external dependencies; WASM execution resolves embedded in-memory inputs only",
        ));
    }
    Ok(Some(bundle.manifest.artifact_digest))
}

fn decode_query_rows(
    req: &ExecuteQueryRequest,
    profile: ken_numeric::NumericProfile,
    limits: &WasmLimits,
    cancelled: &AtomicBool,
) -> Result<Vec<ken_exec::Row>, WasmAdapterError> {
    if req.rows.len() > limits.max_rows {
        return Err(WasmAdapterError::new(
            WasmErrorCode::LimitExceeded,
            format!(
                "input row count {} exceeds max_rows {}",
                req.rows.len(),
                limits.max_rows
            ),
        ));
    }
    let mut decode_tracker = ExactTracker::new(limits.exact_budget);
    let mut rows = Vec::with_capacity(req.rows.len());
    for wire_row in &req.rows {
        if cancelled.load(Ordering::SeqCst) {
            return Err(WasmAdapterError::new(
                WasmErrorCode::Cancelled,
                "execution cancelled",
            ));
        }
        rows.push(decode_row_from_wire(
            wire_row,
            &req.column_types,
            profile,
            &mut decode_tracker,
        )?);
    }
    Ok(rows)
}

fn execute_query_in_memory(
    req: &ExecuteQueryRequest,
    limits: &WasmLimits,
    cancelled: &AtomicBool,
) -> Result<ExecuteQueryResult, WasmAdapterError> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(WasmAdapterError::new(
            WasmErrorCode::Cancelled,
            "execution cancelled",
        ));
    }

    let carrier_artifact_digest = verify_optional_carrier(req.carrier_base64.as_deref(), limits)?;

    let (profile, profile_digest) = verify_numeric_profile_binding(
        &req.numeric_profile,
        req.numeric_profile_digest.as_deref(),
    )?;
    if req.query_ir.numeric_profile != profile.id() {
        return Err(WasmAdapterError::new(
            WasmErrorCode::NumericProfileMismatch,
            format!(
                "query IR numericProfile {:?} disagrees with requested profile {:?}",
                req.query_ir.numeric_profile,
                profile.id()
            ),
        ));
    }

    let rows = decode_query_rows(req, profile, limits, cancelled)?;
    let admitted_plan: ken_compiler::AdmittedPlan = (&req.plan).into();
    let mut provider = InMemoryCutProvider::new();
    provider.insert(&admitted_plan.cut_digest, &req.relation, rows);

    let mut ctx = ExecContext::with_scopes(req.authorized_scopes.iter().cloned());
    if cancelled.load(Ordering::SeqCst) {
        ctx.cancel();
    } else {
        ctx.cancelled = Arc::new(AtomicBool::new(false));
    }

    let output_rows = execute_with_budget(
        &admitted_plan,
        &req.query_ir,
        &provider,
        &ctx,
        limits.exact_budget,
    )
    .map_err(WasmAdapterError::from_exec)?;

    if cancelled.load(Ordering::SeqCst) {
        return Err(WasmAdapterError::new(
            WasmErrorCode::Cancelled,
            "execution cancelled",
        ));
    }

    let result_digest =
        canonical_result_digest_hex(&output_rows).map_err(WasmAdapterError::from_exec)?;
    let lineage_refs: Vec<String> = output_rows
        .iter()
        .flat_map(|r| r.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let metadata = ExecutionMetadata {
        invocation_id: "ken-wasm-deterministic".to_owned(),
        physical_plan_id: "ken-wasm-in-memory".to_owned(),
        elapsed_ms: 0,
        cache_hit: false,
    };
    let receipt =
        emit_derivation_receipt(&admitted_plan, &req.query_ir, &ctx, &output_rows, metadata)
            .map_err(WasmAdapterError::from_exec)?;

    Ok(ExecuteQueryResult {
        numeric_profile_id: profile.id().to_owned(),
        numeric_profile_digest: profile_digest,
        rows: encode_rows_to_wire(&output_rows)?,
        result_digest,
        lineage_refs,
        receipt,
        carrier_artifact_digest,
    })
}

fn to_json_value<T: serde::Serialize>(val: &T) -> Result<JsonValue, WasmAdapterError> {
    serde_json::to_value(val).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::ExecutionError,
            format!("response serialization failed: {e}"),
        )
    })
}

fn encode_canonical_response(response: &WasmResponse, max_response_bytes: usize) -> Vec<u8> {
    let serialized = serde_json::to_value(response)
        .and_then(|v| canonicalize_value_jcs(&v).map_err(serde_json::Error::io_or_custom));

    match serialized {
        Ok(bytes) if bytes.len() <= max_response_bytes => bytes,
        Ok(bytes) => fallback_error_jcs(
            "LIMIT_EXCEEDED",
            &format!(
                "response byte length {} exceeds max_response_bytes {max_response_bytes}",
                bytes.len()
            ),
        ),
        Err(err) => fallback_error_jcs(
            "EXECUTION_ERROR",
            &format!("canonical response encoding failed: {err}"),
        ),
    }
}

trait SerdeErrorExt {
    fn io_or_custom(err: ken_canon::CanonError) -> serde_json::Error;
}

impl SerdeErrorExt for serde_json::Error {
    fn io_or_custom(err: ken_canon::CanonError) -> serde_json::Error {
        serde::ser::Error::custom(err.to_string())
    }
}

fn fallback_error_jcs(code: &str, message: &str) -> Vec<u8> {
    let val = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
        },
        "status": "error",
        "version": crate::protocol::WASM_RESPONSE_VERSION,
    });
    canonicalize_value_jcs(&val).unwrap_or_else(|_| {
            br#"{"error":{"code":"EXECUTION_ERROR","message":"canonical encoding failed"},"status":"error","version":"ken.wasm-response/v1"}"#.to_vec()
        })
}
