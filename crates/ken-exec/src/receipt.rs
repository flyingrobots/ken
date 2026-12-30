//! Canonical derivation receipts and lineage (`G4c`: `Q09`, `Q11`, `R02`, `E15`).
//!
//! Binds:
//! - Query IR digest
//! - Provider cut identity
//! - Catalog digest
//! - Numerical profile ID and digest (`ken_numeric::profile_digest_hex`)
//! - Execution semantic profile ID
//! - Authorized scope (sorted, deduplicated)
//! - Canonical result digest (separate domain to avoid circularity)
//! - Merged lineage references (sorted, deduplicated native `evidence_refs`)
//!
//! Explicitly excludes non-semantic execution metadata:
//! - `invocation_id`
//! - `physical_plan_id`
//! - `elapsed_ms`
//! - `cache_hit`

use std::collections::BTreeSet;

use ken_canon::{EXACT_RATIONAL_TAG, ExactInt, domain_digest_hex, encode_exact_int};
use ken_compiler::{AdmittedPlan, QueryIr};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue, json};

use crate::exec::{ExecContext, ExecError, Row, Value};

/// Wire version tag for canonical derivation receipts.
pub const DERIVATION_RECEIPT_VERSION: &str = "ken.derivation-receipt/v1";

/// Domain separator for canonical result digests (kept separate from receipt digest).
pub const DERIVATION_RESULT_DOMAIN: &str = "ken.derivation-result/v1";

/// Domain separator for canonical derivation receipt digests.
pub const DERIVATION_RECEIPT_DOMAIN: &str = "ken.derivation-receipt/v1";

/// Non-semantic invocation metadata attached to a receipt for observability.
///
/// Explicitly excluded from [`DerivationReceipt::derivation_digest`] so different
/// invocation IDs, physical plans, timings, and cache states yield identical
/// derivation identities (`E15`, `R02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecutionMetadata {
    /// Unique identifier for this invocation (excluded from digest).
    pub invocation_id: String,
    /// Physical execution plan identifier (excluded from digest).
    pub physical_plan_id: String,
    /// Wall-clock elapsed time in milliseconds (excluded from digest).
    pub elapsed_ms: u64,
    /// Whether results were served from cache (excluded from digest).
    pub cache_hit: bool,
}

/// Canonical derivation receipt emitted after executing an admitted query (`Q09`, `Q11`, `R02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DerivationReceipt {
    /// Receipt wire version (`ken.derivation-receipt/v1`).
    pub version: String,
    /// Canonical SHA-256 hex digest binding semantic inputs and `result_digest`.
    pub derivation_digest: String,
    /// Separate canonical SHA-256 hex digest of the output rows and their lineage.
    pub result_digest: String,
    /// Digest of the canonical `data-query-ir/v1` query.
    pub query_ir_digest: String,
    /// Provider cut digest pinned by the admitted plan.
    pub cut_digest: String,
    /// Catalog digest pinned by the admitted plan.
    pub catalog_digest: String,
    /// Ratified numeric profile identifier.
    pub numeric_profile_id: String,
    /// Canonical digest of the numeric profile semantics.
    pub numeric_profile_digest: String,
    /// Execution semantic profile identifier.
    pub execution_profile: String,
    /// Sorted, deduplicated authorized relation scopes.
    pub authorized_scope: Vec<String>,
    /// Sorted, deduplicated native evidence references backing the result.
    pub lineage_refs: Vec<String>,
    /// Number of rows in the result set.
    pub row_count: usize,
    /// Non-semantic invocation metadata (excluded from `derivation_digest`).
    pub metadata: ExecutionMetadata,
}

/// Computes the canonical SHA-256 hex digest of `rows` under [`DERIVATION_RESULT_DOMAIN`].
///
/// Exact integer and rational values use `ken_canon` tagged wire encodings.
/// Negative zero (`-0.0`) is normalized to `+0.0`, nonfinite `binary64` values are
/// rejected, and each row's `evidence_refs` are sorted and deduplicated.
///
/// # Errors
///
/// Returns [`ExecError`] if a value is nonfinite or canonical JCS framing fails.
pub fn canonical_result_digest_hex(rows: &[Row]) -> Result<String, ExecError> {
    let mut encoded_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = Map::new();
        for (k, v) in &row.fields {
            fields.insert(k.clone(), encode_value(v)?);
        }
        let evidence: BTreeSet<&str> = row.evidence_refs.iter().map(String::as_str).collect();
        let evidence_vec: Vec<&str> = evidence.into_iter().collect();
        encoded_rows.push(json!({
            "evidenceRefs": evidence_vec,
            "fields": JsonValue::Object(fields),
        }));
    }
    let payload = json!({
        "rowCount": rows.len(),
        "rows": encoded_rows,
    });
    Ok(domain_digest_hex(DERIVATION_RESULT_DOMAIN, &payload)?)
}

/// Emits a canonical [`DerivationReceipt`] for an executed admitted query.
///
/// # Errors
///
/// Returns [`ExecError::UnsupportedNumericProfile`] for unrecognized profiles,
/// [`ExecError::Profile`] if profile digesting fails, [`ExecError::NonFinite`] if
/// a result contains a nonfinite float, or [`ExecError::Canon`] on JCS errors.
pub fn emit_derivation_receipt(
    plan: &AdmittedPlan,
    ir: &QueryIr,
    ctx: &ExecContext,
    rows: &[Row],
    metadata: ExecutionMetadata,
) -> Result<DerivationReceipt, ExecError> {
    emit_derivation_receipt_parts(
        &plan.query_ir_digest,
        &plan.cut_digest,
        &plan.catalog_digest,
        ir,
        ctx,
        rows,
        metadata,
    )
}

pub(crate) fn emit_derivation_receipt_parts(
    query_ir_digest: &str,
    cut_digest: &str,
    catalog_digest: &str,
    ir: &QueryIr,
    ctx: &ExecContext,
    rows: &[Row],
    metadata: ExecutionMetadata,
) -> Result<DerivationReceipt, ExecError> {
    let profile = parse_numeric_profile(&ir.numeric_profile)?;
    let numeric_profile_digest = profile_digest_hex(profile)?;
    let result_digest = canonical_result_digest_hex(rows)?;

    let authorized_scope: Vec<String> = ctx.authorized_scopes.iter().cloned().collect();
    let lineage_set: BTreeSet<String> = rows
        .iter()
        .flat_map(|row| row.evidence_refs.iter().cloned())
        .collect();
    let lineage_refs: Vec<String> = lineage_set.into_iter().collect();

    let derivation_digest = compute_derivation_digest(
        query_ir_digest,
        cut_digest,
        catalog_digest,
        profile.id(),
        &numeric_profile_digest,
        &ir.execution_profile,
        &authorized_scope,
        &result_digest,
        &lineage_refs,
    )?;

    Ok(DerivationReceipt {
        version: DERIVATION_RECEIPT_VERSION.to_owned(),
        derivation_digest,
        result_digest,
        query_ir_digest: query_ir_digest.to_owned(),
        cut_digest: cut_digest.to_owned(),
        catalog_digest: catalog_digest.to_owned(),
        numeric_profile_id: profile.id().to_owned(),
        numeric_profile_digest,
        execution_profile: ir.execution_profile.clone(),
        authorized_scope,
        lineage_refs,
        row_count: rows.len(),
        metadata,
    })
}

/// Verifies a [`DerivationReceipt`] against `rows`, recomputing both `result_digest`
/// and `derivation_digest` independently of non-semantic metadata.
///
/// # Errors
///
/// Returns [`ExecError::ReceiptMismatch`] if the version, result digest, row count,
/// lineage references, or derivation digest do not match.
pub fn verify_derivation_receipt(
    receipt: &DerivationReceipt,
    rows: &[Row],
) -> Result<(), ExecError> {
    if receipt.version != DERIVATION_RECEIPT_VERSION {
        return Err(ExecError::ReceiptMismatch {
            reason: format!(
                "unsupported receipt version {:?}; expected {:?}",
                receipt.version, DERIVATION_RECEIPT_VERSION
            ),
        });
    }
    if receipt.row_count != rows.len() {
        return Err(ExecError::ReceiptMismatch {
            reason: format!(
                "row count mismatch: receipt has {}, actual has {}",
                receipt.row_count,
                rows.len()
            ),
        });
    }
    let expected_result_digest = canonical_result_digest_hex(rows)?;
    if receipt.result_digest != expected_result_digest {
        return Err(ExecError::ReceiptMismatch {
            reason: "result digest does not match rows".to_owned(),
        });
    }
    let expected_lineage: Vec<String> = rows
        .iter()
        .flat_map(|row| row.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if receipt.lineage_refs != expected_lineage {
        return Err(ExecError::ReceiptMismatch {
            reason: "lineage references do not match rows".to_owned(),
        });
    }
    let expected_derivation_digest = compute_derivation_digest(
        &receipt.query_ir_digest,
        &receipt.cut_digest,
        &receipt.catalog_digest,
        &receipt.numeric_profile_id,
        &receipt.numeric_profile_digest,
        &receipt.execution_profile,
        &receipt.authorized_scope,
        &receipt.result_digest,
        &receipt.lineage_refs,
    )?;
    if receipt.derivation_digest != expected_derivation_digest {
        return Err(ExecError::ReceiptMismatch {
            reason: "derivation digest does not match semantic inputs".to_owned(),
        });
    }
    Ok(())
}

fn parse_numeric_profile(id: &str) -> Result<NumericProfile, ExecError> {
    match id {
        EXACT_PROFILE_ID => Ok(NumericProfile::ExactV1),
        KEN_BINARY64_PROFILE_ID => Ok(NumericProfile::Binary64FiniteV1),
        other => Err(ExecError::UnsupportedNumericProfile {
            found: other.to_owned(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_derivation_digest(
    query_ir_digest: &str,
    cut_digest: &str,
    catalog_digest: &str,
    numeric_profile_id: &str,
    numeric_profile_digest: &str,
    execution_profile: &str,
    authorized_scope: &[String],
    result_digest: &str,
    lineage_refs: &[String],
) -> Result<String, ExecError> {
    let payload = json!({
        "authorizedScope": authorized_scope,
        "catalogDigest": catalog_digest,
        "cutDigest": cut_digest,
        "executionProfile": execution_profile,
        "lineageRefs": lineage_refs,
        "numericProfileDigest": numeric_profile_digest,
        "numericProfileId": numeric_profile_id,
        "queryIrDigest": query_ir_digest,
        "resultDigest": result_digest,
        "version": DERIVATION_RECEIPT_VERSION,
    });
    Ok(domain_digest_hex(DERIVATION_RECEIPT_DOMAIN, &payload)?)
}

fn encode_value(value: &Value) -> Result<JsonValue, ExecError> {
    match value {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::String(s) => Ok(JsonValue::String(s.clone())),
        Value::ExactInt(i) => {
            let exact = ExactInt::parse(&i.to_canonical_string())?;
            Ok(encode_exact_int(&exact))
        }
        Value::ExactRational(r) => {
            let mut map = Map::new();
            map.insert(
                "$type".to_owned(),
                JsonValue::String(EXACT_RATIONAL_TAG.to_owned()),
            );
            map.insert("den".to_owned(), JsonValue::String(r.den_string()));
            map.insert("num".to_owned(), JsonValue::String(r.num_string()));
            Ok(JsonValue::Object(map))
        }
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(ExecError::NonFinite);
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            let number = serde_json::Number::from_f64(normalized).ok_or(ExecError::NonFinite)?;
            Ok(JsonValue::Number(number))
        }
    }
}
