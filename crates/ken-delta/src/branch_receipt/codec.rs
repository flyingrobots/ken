//! Canonical G0 JCS encoders, strict JSON decoders, and domain-separated SHA-256
//! digest functions for `ken.scenario/v1`, `ken.branch-trace/v1`, `ken.branch-lineage/v1`,
//! `ken.branch-delta/v1`, and `ken.branch-receipt/v1` (`RFC 13 §3`, `T04`).

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value as JsonValue, json};

use crate::branch_receipt::error::BranchReceiptError;
use crate::branch_receipt::verify;
use crate::branch_receipt::{
    BRANCH_DELTA_DOMAIN, BRANCH_LINEAGE_DOMAIN, BRANCH_RECEIPT_DOMAIN, BRANCH_TRACE_DOMAIN,
    BranchDeltaExplanation, BranchLineageRecord, BranchReceipt, BranchReceiptDigest,
    BranchTraceRecord, RESOLUTION_PROFILE_DOMAIN, SCENARIO_DOMAIN, ScenarioDigest,
    ScenarioIdentity,
};

/// Computes the canonical `ken.resolution-profile/v1` digest for a pinned resolver
/// version identifier (such as `"ken.resolver/v1"`).
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if `resolver_version` is blank/NUL or JCS framing fails.
pub fn canonical_resolution_profile_digest_hex(
    resolver_version: &str,
) -> Result<String, BranchReceiptError> {
    verify::validate_non_blank_no_nul(resolver_version, "resolverVersion")?;
    let payload = json!({
        "resolverVersion": resolver_version,
        "version": RESOLUTION_PROFILE_DOMAIN,
    });
    Ok(domain_digest_hex(RESOLUTION_PROFILE_DOMAIN, &payload)?)
}

/// Serializes `scenario` (`ken.scenario/v1`, no self-digest) to canonical RFC 8785 JCS JSON.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if serialization or JCS framing fails.
pub fn canonical_scenario_jcs(scenario: &ScenarioIdentity) -> Result<String, BranchReceiptError> {
    canonical_jcs_string(scenario)
}

/// Computes the typed `ken.scenario/v1` digest over `(baseCutDigest, overlayDigest,
/// resolutionProfileDigest)`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if JCS framing fails.
pub fn compute_scenario_digest(
    scenario: &ScenarioIdentity,
) -> Result<ScenarioDigest, BranchReceiptError> {
    let hex = compute_domain_digest(SCENARIO_DOMAIN, scenario)?;
    ScenarioDigest::new(hex)
}

/// Strictly decodes `bytes` as a `ken.scenario/v1` JSON object (rejecting duplicate
/// JSON keys, NUL bytes, trailing garbage, and unknown fields such as a self-digest).
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on strict JSON or schema errors.
pub fn decode_scenario_json(bytes: &[u8]) -> Result<ScenarioIdentity, BranchReceiptError> {
    decode_strict_typed(bytes)
}

/// Serializes `trace` (`ken.branch-trace/v1`, no self-digest) to canonical RFC 8785 JCS JSON.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if serialization or JCS framing fails.
pub fn canonical_branch_trace_jcs(trace: &BranchTraceRecord) -> Result<String, BranchReceiptError> {
    canonical_jcs_string(trace)
}

/// Computes the lowercase 64-hex SHA-256 digest of `trace` under `ken.branch-trace/v1`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if JCS framing fails.
pub fn compute_branch_trace_digest_hex(
    trace: &BranchTraceRecord,
) -> Result<String, BranchReceiptError> {
    compute_domain_digest(BRANCH_TRACE_DOMAIN, trace)
}

/// Strictly decodes `bytes` as a `ken.branch-trace/v1` JSON object.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on strict JSON or schema errors.
pub fn decode_branch_trace_json(bytes: &[u8]) -> Result<BranchTraceRecord, BranchReceiptError> {
    decode_strict_typed(bytes)
}

/// Serializes `lineage` (`ken.branch-lineage/v1`, no self-digest) to canonical RFC 8785 JCS JSON.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if serialization or JCS framing fails.
pub fn canonical_branch_lineage_jcs(
    lineage: &BranchLineageRecord,
) -> Result<String, BranchReceiptError> {
    canonical_jcs_string(lineage)
}

/// Computes the lowercase 64-hex SHA-256 digest of `lineage` under `ken.branch-lineage/v1`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if JCS framing fails.
pub fn compute_branch_lineage_digest_hex(
    lineage: &BranchLineageRecord,
) -> Result<String, BranchReceiptError> {
    compute_domain_digest(BRANCH_LINEAGE_DOMAIN, lineage)
}

/// Strictly decodes `bytes` as a `ken.branch-lineage/v1` JSON object.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on strict JSON or schema errors.
pub fn decode_branch_lineage_json(bytes: &[u8]) -> Result<BranchLineageRecord, BranchReceiptError> {
    decode_strict_typed(bytes)
}

/// Serializes `explanation` (`ken.branch-delta/v1`, no self-digest, no receipt digest)
/// to canonical RFC 8785 JCS JSON.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if serialization or JCS framing fails.
pub fn canonical_branch_delta_jcs(
    explanation: &BranchDeltaExplanation,
) -> Result<String, BranchReceiptError> {
    canonical_jcs_string(explanation)
}

/// Computes the lowercase 64-hex SHA-256 digest of `explanation` under `ken.branch-delta/v1`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if JCS framing fails.
pub fn compute_branch_delta_digest_hex(
    explanation: &BranchDeltaExplanation,
) -> Result<String, BranchReceiptError> {
    compute_domain_digest(BRANCH_DELTA_DOMAIN, explanation)
}

/// Strictly decodes `bytes` as a `ken.branch-delta/v1` JSON object.
///
/// Rejects any unknown field (including any attempt to embed `receiptDigest` or
/// `branchReceiptDigest`, preventing an identity cycle).
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on strict JSON or schema errors.
pub fn decode_branch_delta_json(
    bytes: &[u8],
) -> Result<BranchDeltaExplanation, BranchReceiptError> {
    decode_strict_typed(bytes)
}

/// Serializes `receipt` (`ken.branch-receipt/v1`, exact 23 semantic fields, no self-digest,
/// no runtime metadata) to canonical RFC 8785 JCS JSON.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if serialization or JCS framing fails.
pub fn canonical_branch_receipt_jcs(receipt: &BranchReceipt) -> Result<String, BranchReceiptError> {
    canonical_jcs_string(receipt)
}

/// Computes the lowercase 64-hex SHA-256 digest of `receipt` under `ken.branch-receipt/v1`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if JCS framing fails.
pub fn compute_branch_receipt_digest_hex(
    receipt: &BranchReceipt,
) -> Result<String, BranchReceiptError> {
    compute_domain_digest(BRANCH_RECEIPT_DOMAIN, receipt)
}

/// Computes the typed [`BranchReceiptDigest`] of `receipt` under `ken.branch-receipt/v1`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if JCS framing fails.
pub fn compute_branch_receipt_digest(
    receipt: &BranchReceipt,
) -> Result<BranchReceiptDigest, BranchReceiptError> {
    let hex = compute_branch_receipt_digest_hex(receipt)?;
    BranchReceiptDigest::new(hex)
}

/// Strictly decodes `bytes` as a `ken.branch-receipt/v1` JSON object.
///
/// Rejects duplicate JSON keys, NUL bytes, trailing garbage, self-digest fields,
/// runtime metadata (`elapsedMs`, `invocationId`, `viewerBuild`, `releaseDecision`),
/// and any other unknown fields.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on strict JSON or schema errors.
pub fn decode_branch_receipt_json(bytes: &[u8]) -> Result<BranchReceipt, BranchReceiptError> {
    decode_strict_typed(bytes)
}

fn to_json_value<T: Serialize>(value: &T) -> Result<JsonValue, BranchReceiptError> {
    serde_json::to_value(value).map_err(|err| BranchReceiptError::Codec {
        detail: err.to_string(),
    })
}

fn canonical_jcs_string<T: Serialize>(value: &T) -> Result<String, BranchReceiptError> {
    let json = to_json_value(value)?;
    let bytes = canonicalize_value_jcs(&json)?;
    String::from_utf8(bytes).map_err(|err| BranchReceiptError::Codec {
        detail: err.to_string(),
    })
}

fn compute_domain_digest<T: Serialize>(
    domain: &str,
    value: &T,
) -> Result<String, BranchReceiptError> {
    let json = to_json_value(value)?;
    Ok(domain_digest_hex(domain, &json)?)
}

fn decode_strict_typed<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, BranchReceiptError> {
    let value = decode_strict_json(bytes)?;
    serde_json::from_value(value).map_err(|err| BranchReceiptError::Codec {
        detail: err.to_string(),
    })
}
