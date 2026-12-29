//! Canonical `ken.coverage-decision/v1` record schema, validation, and identity digest.

use std::collections::BTreeSet;

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::error::EvidenceError;
use crate::evidence::limits::{
    EvidenceLimits, SortWorkBudget, check_count_limit, precheck_json_bounds,
};
use crate::evidence::subject::{
    OperationalMetadata, RecordSignature, canonicalize_digest_set, validate_digest_hex,
    validate_identifier, validate_metadata, validate_optional_identifier, validate_signatures,
    verify_optional_self_digest,
};

/// Format tag and digest domain for canonical coverage decision records.
pub const COVERAGE_DECISION_DOMAIN: &str = "ken.coverage-decision/v1";

/// Admission decision verdict vocabulary matching `S05` and `RFC 10 §4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CoverageDecisionStatus {
    /// Every obligation for the selected plan alternative is established.
    Established,
    /// One or more obligations still lack verified coverage evidence.
    RequiresEvidence,
    /// Malformed, contradictory, unlawful, or explicitly denied.
    Rejected,
}

/// Ordered obligation verdict inside a [`CoverageDecision`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecisionObligation {
    /// Unique obligation identifier (order preserved across `obligations`).
    pub obligation_id: String,
    /// Lowercase 64-hex SHA-256 requirement identifier discharged or blocking.
    pub requirement_id: String,
    /// Verdict for this obligation.
    pub status: CoverageDecisionStatus,
    /// Machine-readable reason code (e.g. `"OK_RECONSTRUCTED"`, `"MISSING_RANGE_COVERAGE"`).
    pub reason_code: String,
    /// Canonical set of accepted witness digests (lowercase 64-hex, UTF-8 sorted).
    pub accepted_witness_digests: Vec<String>,
}

/// Canonical `ken.coverage-decision/v1` record binding a footprint, manifest,
/// policy, trust profile, selected alternative, status, and ordered obligation verdicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoverageDecision {
    /// Format tag (must equal [`COVERAGE_DECISION_DOMAIN`]).
    pub format: String,
    /// Lowercase 64-hex digest of the `ken.evidence-footprint/v1` record.
    pub footprint_digest: String,
    /// Lowercase 64-hex digest of the `ken.coverage-manifest/v1` record.
    pub manifest_digest: String,
    /// Lowercase 64-hex digest of the admission policy snapshot.
    pub admission_policy_digest: String,
    /// Lowercase 64-hex digest of the trust profile / verifier policy snapshot.
    pub trust_profile_digest: String,
    /// Selected plan alternative ID (required when `status == Established`; `None` otherwise).
    pub selected_alternative_id: Option<String>,
    /// Overall decision verdict.
    pub status: CoverageDecisionStatus,
    /// Ordered obligation verdicts with reason codes and accepted witness digests.
    pub obligations: Vec<DecisionObligation>,
    /// Optional self-digest (excluded from canonical digest; verified when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_digest: Option<String>,
    /// Optional signature envelopes (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<RecordSignature>,
    /// Optional operational metadata (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OperationalMetadata>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalDecisionPayload<'a> {
    format: &'a str,
    footprint_digest: &'a str,
    manifest_digest: &'a str,
    admission_policy_digest: &'a str,
    trust_profile_digest: &'a str,
    selected_alternative_id: &'a Option<String>,
    status: CoverageDecisionStatus,
    obligations: &'a [DecisionObligation],
}

/// Strictly decodes and validates a `ken.coverage-decision/v1` JSON document using default limits.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or consistency violation.
pub fn decode_coverage_decision_json(input: &str) -> Result<CoverageDecision, EvidenceError> {
    decode_coverage_decision_json_with_limits(input, &EvidenceLimits::DEFAULT)
}

/// Strictly decodes and validates a `ken.coverage-decision/v1` JSON document under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or consistency violation.
pub fn decode_coverage_decision_json_with_limits(
    input: &str,
    limits: &EvidenceLimits,
) -> Result<CoverageDecision, EvidenceError> {
    precheck_json_bounds(input, limits)?;
    let value = decode_strict_json(input.as_bytes())?;
    let decision: CoverageDecision = serde_json::from_value(value)
        .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
    normalize_and_validate_decision(&decision, limits)
}

/// Validates a [`CoverageDecision`] under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if any field, consistency rule, limit, or self-digest check fails.
pub fn validate_coverage_decision(
    decision: &CoverageDecision,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    let _ = normalize_and_validate_decision(decision, limits)?;
    Ok(())
}

/// Returns the canonical RFC 8785 JCS JSON string of `decision` excluding
/// `decisionDigest`, `signatures`, and `metadata`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or JCS serialization fails.
pub fn canonical_decision_json(decision: &CoverageDecision) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_decision(decision, &EvidenceLimits::DEFAULT)?;
    let value = decision_payload_json_value(&normalized)?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}

/// Computes the canonical `ken.coverage-decision/v1` SHA-256 hex digest of `decision`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or canonical JCS framing fails.
pub fn decision_digest_hex(decision: &CoverageDecision) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_decision(decision, &EvidenceLimits::DEFAULT)?;
    let value = decision_payload_json_value(&normalized)?;
    Ok(domain_digest_hex(COVERAGE_DECISION_DOMAIN, &value)?)
}

fn normalize_and_validate_decision(
    decision: &CoverageDecision,
    limits: &EvidenceLimits,
) -> Result<CoverageDecision, EvidenceError> {
    if decision.format != COVERAGE_DECISION_DOMAIN {
        return Err(EvidenceError::UnsupportedFormat {
            found: decision.format.clone(),
            expected: COVERAGE_DECISION_DOMAIN,
        });
    }
    let mut budget = SortWorkBudget::new(limits.max_sort_work);

    validate_digest_hex(&decision.footprint_digest, "$.footprintDigest")?;
    validate_digest_hex(&decision.manifest_digest, "$.manifestDigest")?;
    validate_digest_hex(&decision.admission_policy_digest, "$.admissionPolicyDigest")?;
    validate_digest_hex(&decision.trust_profile_digest, "$.trustProfileDigest")?;
    validate_optional_identifier(
        decision.selected_alternative_id.as_deref(),
        "$.selectedAlternativeId",
        limits,
    )?;

    match (decision.status, &decision.selected_alternative_id) {
        (CoverageDecisionStatus::Established, None) => {
            return Err(EvidenceError::InconsistentDecision {
                reason: "Established decision must name selectedAlternativeId",
            });
        }
        (CoverageDecisionStatus::RequiresEvidence | CoverageDecisionStatus::Rejected, Some(_)) => {
            return Err(EvidenceError::InconsistentDecision {
                reason: "non-Established decision must not set selectedAlternativeId",
            });
        }
        _ => {}
    }

    if decision.status == CoverageDecisionStatus::Established && decision.obligations.is_empty() {
        return Err(EvidenceError::InconsistentDecision {
            reason: "Established decision must discharge at least one obligation",
        });
    }

    let obligations =
        canonicalize_obligations(&decision.obligations, decision.status, limits, &mut budget)?;
    validate_signatures(&decision.signatures, "$.signatures", limits)?;
    validate_metadata(decision.metadata.as_ref(), "$.metadata", limits)?;

    let normalized = CoverageDecision {
        format: decision.format.clone(),
        footprint_digest: decision.footprint_digest.clone(),
        manifest_digest: decision.manifest_digest.clone(),
        admission_policy_digest: decision.admission_policy_digest.clone(),
        trust_profile_digest: decision.trust_profile_digest.clone(),
        selected_alternative_id: decision.selected_alternative_id.clone(),
        status: decision.status,
        obligations,
        decision_digest: decision.decision_digest.clone(),
        signatures: decision.signatures.clone(),
        metadata: decision.metadata.clone(),
    };

    let value = decision_payload_json_value(&normalized)?;
    let expected = domain_digest_hex(COVERAGE_DECISION_DOMAIN, &value)?;
    verify_optional_self_digest(
        decision.decision_digest.as_deref(),
        &expected,
        "$.decisionDigest",
    )?;
    Ok(normalized)
}

fn canonicalize_obligations(
    obligations: &[DecisionObligation],
    decision_status: CoverageDecisionStatus,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<DecisionObligation>, EvidenceError> {
    check_count_limit(
        "maxProofSteps",
        "$.obligations",
        obligations.len(),
        limits.max_proof_steps,
    )?;
    let mut seen = BTreeSet::new();
    let mut total_steps = 0usize;
    let mut out = Vec::with_capacity(obligations.len());
    for (idx, obl) in obligations.iter().enumerate() {
        let path = format!("$.obligations[{idx}]");
        validate_identifier(&obl.obligation_id, &format!("{path}.obligationId"), limits)?;
        validate_digest_hex(&obl.requirement_id, &format!("{path}.requirementId"))?;
        validate_identifier(&obl.reason_code, &format!("{path}.reasonCode"), limits)?;
        if !seen.insert(obl.obligation_id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "obligationId",
                id: obl.obligation_id.clone(),
                context: "$.obligations".to_owned(),
            });
        }
        if decision_status == CoverageDecisionStatus::Established
            && obl.status != CoverageDecisionStatus::Established
        {
            return Err(EvidenceError::InconsistentDecision {
                reason: "Established decision cannot contain unresolved or rejected obligations",
            });
        }
        if obl.status == CoverageDecisionStatus::Established
            && obl.accepted_witness_digests.is_empty()
        {
            return Err(EvidenceError::InconsistentDecision {
                reason: "Established obligation must list at least one accepted witness digest",
            });
        }
        total_steps = total_steps.saturating_add(obl.accepted_witness_digests.len().max(1));
        check_count_limit(
            "maxProofSteps",
            "$.obligations",
            total_steps,
            limits.max_proof_steps,
        )?;
        let accepted_witness_digests = canonicalize_digest_set(
            &obl.accepted_witness_digests,
            "witnessDigest",
            &format!("{path}.acceptedWitnessDigests"),
            false,
            limits.max_proof_steps,
            budget,
        )?;
        out.push(DecisionObligation {
            obligation_id: obl.obligation_id.clone(),
            requirement_id: obl.requirement_id.clone(),
            status: obl.status,
            reason_code: obl.reason_code.clone(),
            accepted_witness_digests,
        });
    }
    Ok(out)
}

fn decision_payload_json_value(decision: &CoverageDecision) -> Result<Value, EvidenceError> {
    let payload = CanonicalDecisionPayload {
        format: &decision.format,
        footprint_digest: &decision.footprint_digest,
        manifest_digest: &decision.manifest_digest,
        admission_policy_digest: &decision.admission_policy_digest,
        trust_profile_digest: &decision.trust_profile_digest,
        selected_alternative_id: &decision.selected_alternative_id,
        status: decision.status,
        obligations: &decision.obligations,
    };
    serde_json::to_value(&payload).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}
