//! Canonical `ken.evidence-footprint/v1` record schema, validation, and identity digest.

use std::collections::BTreeSet;

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::error::EvidenceError;
use crate::evidence::limits::{
    EvidenceLimits, SortWorkBudget, check_count_limit, precheck_json_bounds,
};
use crate::evidence::requirement::{
    CanonicalEmbeddedRequirement, EvidenceRequirement, normalize_and_validate_requirement,
};
use crate::evidence::subject::{
    EvidenceSubject, ObservationKind, OperationKind, OperationalMetadata, RecordSignature,
    sort_named_set, validate_digest_hex, validate_identifier, validate_metadata,
    validate_optional_digest_hex, validate_signatures, validate_subject,
    verify_optional_self_digest,
};

/// Format tag and digest domain for canonical evidence footprint records.
pub const EVIDENCE_FOOTPRINT_DOMAIN: &str = "ken.evidence-footprint/v1";

/// Default evidence footprint rule-set version identifier.
pub const DEFAULT_EVIDENCE_RULESET_VERSION: &str = "ken.evidence-rules/v1";

/// Strategy named by an explicit [`PlanAlternative`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PlanStrategy {
    /// Complete scan over the full requested relation/layer.
    FullScan,
    /// Disjoint partition coverage over normalized domain cells.
    PartitionedCoverage,
    /// Admitted sufficient-statistics rewrite (exact sums/counts).
    SufficientStatistics,
    /// Historical assertion resolution replay over Bronze/source inputs.
    SourceReplay,
}

/// Explicit candidate plan alternative in canonical preference order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanAlternative {
    /// Unique identifier for this plan alternative.
    pub alternative_id: String,
    /// Plan evaluation strategy.
    pub strategy: PlanStrategy,
    /// Canonical set of requirement IDs needed to discharge this alternative (UTF-8 sorted).
    pub requirement_ids: Vec<String>,
}

/// Canonical `ken.evidence-footprint/v1` record binding an operation, requested
/// observations, ordered subjects, query IR digest, requirements, and plan alternatives.
///
/// Neither the footprint nor any witness refers to its own future decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceFootprint {
    /// Format tag (must equal [`EVIDENCE_FOOTPRINT_DOMAIN`]).
    pub format: String,
    /// Requested analytical operation.
    pub operation: OperationKind,
    /// Canonical named set of requested observations (sorted by UTF-8 wire name).
    pub requested_observations: Vec<ObservationKind>,
    /// Ordered input subjects (1 for single-input queries; >= 2 for delta/join operations).
    pub subjects: Vec<EvidenceSubject>,
    /// Lowercase 64-hex SHA-256 digest of the typed IR including parameters.
    pub query_ir_digest: String,
    /// Evidence derivation rule-set version identifier.
    pub rule_set_version: String,
    /// Optional lowercase 64-hex SHA-256 digest binding a hypothetical scenario overlay.
    pub scenario_digest: Option<String>,
    /// Canonical named set of normalized requirements (sorted by UTF-8 `id`).
    pub requirements: Vec<EvidenceRequirement>,
    /// Explicit candidate plan alternatives in canonical preference order.
    pub alternatives: Vec<PlanAlternative>,
    /// Optional self-digest (excluded from canonical digest; verified when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footprint_digest: Option<String>,
    /// Optional signature envelopes (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<RecordSignature>,
    /// Optional operational metadata (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OperationalMetadata>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalFootprintPayload<'a> {
    format: &'a str,
    operation: OperationKind,
    requested_observations: &'a [ObservationKind],
    subjects: &'a [EvidenceSubject],
    query_ir_digest: &'a str,
    rule_set_version: &'a str,
    scenario_digest: &'a Option<String>,
    requirements: Vec<CanonicalEmbeddedRequirement<'a>>,
    alternatives: &'a [PlanAlternative],
}

/// Strictly decodes and validates a `ken.evidence-footprint/v1` JSON document using default limits.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or semantic violation.
pub fn decode_evidence_footprint_json(input: &str) -> Result<EvidenceFootprint, EvidenceError> {
    decode_evidence_footprint_json_with_limits(input, &EvidenceLimits::DEFAULT)
}

/// Strictly decodes and validates a `ken.evidence-footprint/v1` JSON document under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or semantic violation.
pub fn decode_evidence_footprint_json_with_limits(
    input: &str,
    limits: &EvidenceLimits,
) -> Result<EvidenceFootprint, EvidenceError> {
    precheck_json_bounds(input, limits)?;
    let value = decode_strict_json(input.as_bytes())?;
    let fp: EvidenceFootprint = serde_json::from_value(value)
        .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
    normalize_and_validate_footprint(&fp, limits)
}

/// Validates an [`EvidenceFootprint`] under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if any field, reference, limit, or self-digest check fails.
pub fn validate_evidence_footprint(
    footprint: &EvidenceFootprint,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    let _ = normalize_and_validate_footprint(footprint, limits)?;
    Ok(())
}

/// Returns the canonical RFC 8785 JCS JSON string of `footprint` excluding
/// `footprintDigest`, `signatures`, and `metadata` (including embedded requirement metadata).
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or JCS serialization fails.
pub fn canonical_footprint_json(footprint: &EvidenceFootprint) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_footprint(footprint, &EvidenceLimits::DEFAULT)?;
    let value = footprint_payload_json_value(&normalized)?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}

/// Computes the canonical `ken.evidence-footprint/v1` SHA-256 hex digest of `footprint`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or canonical JCS framing fails.
pub fn footprint_digest_hex(footprint: &EvidenceFootprint) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_footprint(footprint, &EvidenceLimits::DEFAULT)?;
    let value = footprint_payload_json_value(&normalized)?;
    Ok(domain_digest_hex(EVIDENCE_FOOTPRINT_DOMAIN, &value)?)
}

fn normalize_and_validate_footprint(
    fp: &EvidenceFootprint,
    limits: &EvidenceLimits,
) -> Result<EvidenceFootprint, EvidenceError> {
    if fp.format != EVIDENCE_FOOTPRINT_DOMAIN {
        return Err(EvidenceError::UnsupportedFormat {
            found: fp.format.clone(),
            expected: EVIDENCE_FOOTPRINT_DOMAIN,
        });
    }
    let mut budget = SortWorkBudget::new(limits.max_sort_work);

    let requested_observations =
        canonicalize_observations(&fp.requested_observations, &mut budget)?;
    validate_subjects(fp.operation, &fp.subjects, limits)?;
    validate_digest_hex(&fp.query_ir_digest, "$.queryIrDigest")?;
    validate_identifier(&fp.rule_set_version, "$.ruleSetVersion", limits)?;
    validate_optional_digest_hex(fp.scenario_digest.as_deref(), "$.scenarioDigest")?;

    let (requirements, req_id_set) =
        canonicalize_requirements(&fp.requirements, limits, &mut budget)?;
    let alternatives =
        canonicalize_alternatives(&fp.alternatives, &req_id_set, limits, &mut budget)?;

    validate_signatures(&fp.signatures, "$.signatures", limits)?;
    validate_metadata(fp.metadata.as_ref(), "$.metadata", limits)?;

    let normalized = EvidenceFootprint {
        format: fp.format.clone(),
        operation: fp.operation,
        requested_observations,
        subjects: fp.subjects.clone(),
        query_ir_digest: fp.query_ir_digest.clone(),
        rule_set_version: fp.rule_set_version.clone(),
        scenario_digest: fp.scenario_digest.clone(),
        requirements,
        alternatives,
        footprint_digest: fp.footprint_digest.clone(),
        signatures: fp.signatures.clone(),
        metadata: fp.metadata.clone(),
    };

    let value = footprint_payload_json_value(&normalized)?;
    let expected = domain_digest_hex(EVIDENCE_FOOTPRINT_DOMAIN, &value)?;
    verify_optional_self_digest(
        fp.footprint_digest.as_deref(),
        &expected,
        "$.footprintDigest",
    )?;
    Ok(normalized)
}

fn canonicalize_observations(
    observations: &[ObservationKind],
    budget: &mut SortWorkBudget,
) -> Result<Vec<ObservationKind>, EvidenceError> {
    if observations.is_empty() {
        return Err(EvidenceError::EmptyIdentifier {
            context: "$.requestedObservations".to_owned(),
        });
    }
    budget.charge(observations.len(), "$.requestedObservations")?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(observations.len());
    for &obs in observations {
        if !seen.insert(obs.as_wire_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "observation",
                id: obs.as_wire_str().to_owned(),
                context: "$.requestedObservations".to_owned(),
            });
        }
        out.push(obs);
    }
    out.sort_by(|a, b| a.as_wire_str().as_bytes().cmp(b.as_wire_str().as_bytes()));
    Ok(out)
}

fn validate_subjects(
    operation: OperationKind,
    subjects: &[EvidenceSubject],
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    if subjects.is_empty() {
        return Err(EvidenceError::EmptyIdentifier {
            context: "$.subjects".to_owned(),
        });
    }
    check_count_limit(
        "maxSubjects",
        "$.subjects",
        subjects.len(),
        limits.max_subjects,
    )?;
    match operation {
        OperationKind::Query | OperationKind::Why | OperationKind::SourceRehearsal => {
            if subjects.len() != 1 {
                return Err(EvidenceError::InvalidValue {
                    context: "$.subjects".to_owned(),
                    reason: format!(
                        "single-input operation {operation:?} requires exactly 1 subject, found {}",
                        subjects.len()
                    ),
                });
            }
        }
        OperationKind::ExplainDelta | OperationKind::Join => {
            if subjects.len() < 2 {
                return Err(EvidenceError::InvalidValue {
                    context: "$.subjects".to_owned(),
                    reason: format!(
                        "multi-input operation {operation:?} requires at least 2 subjects, found {}",
                        subjects.len()
                    ),
                });
            }
        }
    }
    for (idx, subject) in subjects.iter().enumerate() {
        validate_subject(subject, &format!("$.subjects[{idx}]"), limits)?;
    }
    Ok(())
}

fn canonicalize_requirements(
    requirements: &[EvidenceRequirement],
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<(Vec<EvidenceRequirement>, BTreeSet<String>), EvidenceError> {
    if requirements.is_empty() {
        return Err(EvidenceError::EmptyIdentifier {
            context: "$.requirements".to_owned(),
        });
    }
    check_count_limit(
        "maxRequirements",
        "$.requirements",
        requirements.len(),
        limits.max_requirements,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(requirements.len());
    for (idx, req) in requirements.iter().enumerate() {
        let normalized = normalize_and_validate_requirement(
            req,
            &format!("$.requirements[{idx}]"),
            limits,
            budget,
            true,
        )?;
        if !seen.insert(normalized.id.clone()) {
            return Err(EvidenceError::DuplicateId {
                kind: "requirementId",
                id: normalized.id,
                context: "$.requirements".to_owned(),
            });
        }
        out.push(normalized);
    }
    sort_named_set(&mut out, |r| r.id.as_str(), "$.requirements", budget)?;
    Ok((out, seen))
}

fn canonicalize_alternatives(
    alternatives: &[PlanAlternative],
    req_id_set: &BTreeSet<String>,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<PlanAlternative>, EvidenceError> {
    if alternatives.is_empty() {
        return Err(EvidenceError::EmptyIdentifier {
            context: "$.alternatives".to_owned(),
        });
    }
    check_count_limit(
        "maxAlternatives",
        "$.alternatives",
        alternatives.len(),
        limits.max_alternatives,
    )?;
    let mut seen_alt_ids = BTreeSet::new();
    let mut total_steps = 0usize;
    let mut out = Vec::with_capacity(alternatives.len());
    for (idx, alt) in alternatives.iter().enumerate() {
        let path = format!("$.alternatives[{idx}]");
        validate_identifier(
            &alt.alternative_id,
            &format!("{path}.alternativeId"),
            limits,
        )?;
        if !seen_alt_ids.insert(alt.alternative_id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "alternativeId",
                id: alt.alternative_id.clone(),
                context: "$.alternatives".to_owned(),
            });
        }
        if alt.requirement_ids.is_empty() {
            return Err(EvidenceError::EmptyIdentifier {
                context: format!("{path}.requirementIds"),
            });
        }
        total_steps = total_steps.saturating_add(alt.requirement_ids.len());
        check_count_limit(
            "maxProofSteps",
            "$.alternatives",
            total_steps,
            limits.max_proof_steps,
        )?;
        budget.charge(alt.requirement_ids.len(), &format!("{path}.requirementIds"))?;
        let mut seen_reqs = BTreeSet::new();
        let mut sorted_ids = Vec::with_capacity(alt.requirement_ids.len());
        for (r_idx, rid) in alt.requirement_ids.iter().enumerate() {
            validate_digest_hex(rid, &format!("{path}.requirementIds[{r_idx}]"))?;
            if !seen_reqs.insert(rid.as_str()) {
                return Err(EvidenceError::DuplicateId {
                    kind: "requirementId",
                    id: rid.clone(),
                    context: format!("{path}.requirementIds"),
                });
            }
            if !req_id_set.contains(rid) {
                return Err(EvidenceError::UnknownReference {
                    kind: "requirement",
                    reference: rid.clone(),
                    context: format!("{path}.requirementIds"),
                });
            }
            sorted_ids.push(rid.clone());
        }
        sorted_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        out.push(PlanAlternative {
            alternative_id: alt.alternative_id.clone(),
            strategy: alt.strategy,
            requirement_ids: sorted_ids,
        });
    }
    Ok(out)
}

fn footprint_payload_json_value(fp: &EvidenceFootprint) -> Result<Value, EvidenceError> {
    let payload = CanonicalFootprintPayload {
        format: &fp.format,
        operation: fp.operation,
        requested_observations: &fp.requested_observations,
        subjects: &fp.subjects,
        query_ir_digest: &fp.query_ir_digest,
        rule_set_version: &fp.rule_set_version,
        scenario_digest: &fp.scenario_digest,
        requirements: fp
            .requirements
            .iter()
            .map(EvidenceRequirement::as_embedded_canonical)
            .collect(),
        alternatives: &fp.alternatives,
    };
    serde_json::to_value(&payload).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}
