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
use ken_compiler::{DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, query_ir_digest_hex};
use ken_exec::{
    ExecContext, ExecutionMetadata, InMemoryCutProvider, canonical_result_digest_hex,
    emit_derivation_receipt, execute_with_budget,
};
use ken_numeric::ExactTracker;
use serde_json::Value as JsonValue;

use crate::carrier_replay::{
    decode_base64_carrier_v2, inspect_carrier_in_memory,
    replay_investigation_from_carrier_with_signal, replay_scenario_from_carrier_with_signal,
};
use crate::profiles::{supported_numeric_profiles, verify_numeric_profile_binding};
use crate::protocol::{
    ExecuteQueryRequest, ExecuteQueryResult, ListProfilesResult, WASM_REQUEST_VERSION,
    WasmAdapterError, WasmErrorCode, WasmLimits, WasmOperation, WasmRequest, WasmResponse,
};
use crate::reader_ops::evaluate_reader_operation_from_carrier_with_signal;
use crate::value_codec::{decode_row_from_wire, encode_rows_to_wire};

/// Internal cooperative cancellation handle supporting both borrowed `&AtomicBool`
/// callers and shared `Arc<AtomicBool>` callers (which wire directly into [`ExecContext`]).
pub(crate) enum CancelSignal<'a> {
    Borrowed(&'a AtomicBool),
    Shared(Arc<AtomicBool>),
}

impl CancelSignal<'_> {
    pub(crate) fn is_cancelled(&self) -> bool {
        match self {
            Self::Borrowed(flag) => flag.load(Ordering::SeqCst),
            Self::Shared(flag) => flag.load(Ordering::SeqCst),
        }
    }

    pub(crate) fn check(&self) -> Result<(), WasmAdapterError> {
        if self.is_cancelled() {
            return Err(WasmAdapterError::new(
                WasmErrorCode::Cancelled,
                "execution cancelled",
            ));
        }
        Ok(())
    }

    pub(crate) fn to_exec_context<I, S>(&self, scopes: I) -> ExecContext
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut ctx = ExecContext::with_scopes(scopes);
        match self {
            Self::Shared(arc) => {
                ctx.cancelled = Arc::clone(arc);
            }
            Self::Borrowed(flag) => {
                if flag.load(Ordering::SeqCst) {
                    ctx.cancel();
                }
            }
        }
        ctx
    }
}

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
    let signal = CancelSignal::Borrowed(cancelled);
    execute_request_bytes_with_signal(req_bytes, limits, &signal)
}

/// Executes a versioned `ken.wasm-request/v1` byte payload using default [`WasmLimits`]
/// and a shared [`Arc<AtomicBool>`] cancellation flag wired directly into [`ExecContext`],
/// enabling live mid-execution cancellation during query evaluation and scenario replay.
#[must_use]
pub fn execute_request_bytes_with_cancel_arc(
    req_bytes: &[u8],
    cancelled: Arc<AtomicBool>,
) -> Vec<u8> {
    execute_request_bytes_with_limits_and_cancel_arc(req_bytes, &WasmLimits::default(), cancelled)
}

/// Executes a versioned `ken.wasm-request/v1` byte payload enforcing explicit [`WasmLimits`]
/// and a shared [`Arc<AtomicBool>`] cancellation flag wired directly into [`ExecContext`],
/// enabling live mid-execution cancellation during query evaluation and scenario replay.
#[must_use]
pub fn execute_request_bytes_with_limits_and_cancel_arc(
    req_bytes: &[u8],
    limits: &WasmLimits,
    cancelled: Arc<AtomicBool>,
) -> Vec<u8> {
    let signal = CancelSignal::Shared(cancelled);
    execute_request_bytes_with_signal(req_bytes, limits, &signal)
}

fn execute_request_bytes_with_signal(
    req_bytes: &[u8],
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Vec<u8> {
    let response = match dispatch_request(req_bytes, limits, cancel) {
        Ok(result_value) => WasmResponse::ok(result_value),
        Err(err) => WasmResponse::error(&err),
    };
    encode_canonical_response(&response, limits.max_response_bytes)
}

fn dispatch_request(
    req_bytes: &[u8],
    base_limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<JsonValue, WasmAdapterError> {
    cancel.check()?;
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
    if request_cancelled || cancel.is_cancelled() {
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
            cancel.check()?;
            let inspected = inspect_carrier_in_memory(&carrier_base64, &effective_limits)?;
            cancel.check()?;
            to_json_value(&inspected)
        }
        WasmOperation::ExecuteQuery(req) => {
            let executed = execute_query_in_memory(&req, &effective_limits, cancel)?;
            to_json_value(&executed)
        }
        WasmOperation::ReplayScenario(req) => {
            let replayed =
                replay_scenario_from_carrier_with_signal(&req, &effective_limits, cancel)?;
            to_json_value(&replayed)
        }
        WasmOperation::ReplayInvestigation(req) => {
            let replayed =
                replay_investigation_from_carrier_with_signal(&req, &effective_limits, cancel)?;
            to_json_value(&replayed)
        }
        WasmOperation::EvaluateReaderOperation(req) => {
            let evaluated = evaluate_reader_operation_from_carrier_with_signal(
                &req,
                &effective_limits,
                cancel,
            )?;
            to_json_value(&evaluated)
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
    cancel: &CancelSignal<'_>,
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
        cancel.check()?;
        rows.push(decode_row_from_wire(
            wire_row,
            &req.column_types,
            profile,
            &mut decode_tracker,
        )?);
    }
    Ok(rows)
}

fn validate_execute_query_ir(
    req: &ExecuteQueryRequest,
    profile: ken_numeric::NumericProfile,
) -> Result<(), WasmAdapterError> {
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
    if req.query_ir.version != DATA_QUERY_IR_VERSION {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!(
                "unsupported query IR version {:?}; expected {DATA_QUERY_IR_VERSION:?}",
                req.query_ir.version
            ),
        ));
    }
    if req.query_ir.execution_profile != DEFAULT_EXECUTION_PROFILE {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!(
                "unsupported execution profile {:?}; expected {DEFAULT_EXECUTION_PROFILE:?}",
                req.query_ir.execution_profile
            ),
        ));
    }
    let computed_ir_digest = query_ir_digest_hex(&req.query_ir).map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("invalid query IR: {e}"),
        )
    })?;
    if req.plan.query_ir_digest != computed_ir_digest {
        return Err(WasmAdapterError::new(
            WasmErrorCode::AdmissionRefused,
            format!(
                "admitted plan queryIrDigest {:?} disagrees with computed query IR digest {computed_ir_digest:?}",
                req.plan.query_ir_digest
            ),
        ));
    }
    Ok(())
}

fn execute_query_in_memory(
    req: &ExecuteQueryRequest,
    limits: &WasmLimits,
    cancel: &CancelSignal<'_>,
) -> Result<ExecuteQueryResult, WasmAdapterError> {
    cancel.check()?;

    let carrier_artifact_digest = verify_optional_carrier(req.carrier_base64.as_deref(), limits)?;
    cancel.check()?;

    let (profile, profile_digest) = verify_numeric_profile_binding(
        &req.numeric_profile,
        req.numeric_profile_digest.as_deref(),
    )?;
    validate_execute_query_ir(req, profile)?;

    let rows = decode_query_rows(req, profile, limits, cancel)?;
    let admitted_plan: ken_compiler::AdmittedPlan = (&req.plan).into();
    let mut provider = InMemoryCutProvider::new();
    provider.insert(&admitted_plan.cut_digest, &req.relation, rows);

    let ctx = cancel.to_exec_context(req.authorized_scopes.iter().cloned());

    let output_rows = execute_with_budget(
        &admitted_plan,
        &req.query_ir,
        &provider,
        &ctx,
        limits.exact_budget,
    )
    .map_err(WasmAdapterError::from_exec)?;

    cancel.check()?;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cancel_signal_wires_live_arc_into_exec_context() {
        let cancel_arc = Arc::new(AtomicBool::new(false));
        let signal = CancelSignal::Shared(Arc::clone(&cancel_arc));
        let ctx = signal.to_exec_context(["items"]);

        assert!(Arc::ptr_eq(&ctx.cancelled, &cancel_arc));
        assert!(!ctx.is_cancelled());
        cancel_arc.store(true, Ordering::SeqCst);
        assert!(ctx.is_cancelled());
        assert!(signal.is_cancelled());
    }
}
