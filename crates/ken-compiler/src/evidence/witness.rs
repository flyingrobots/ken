//! Canonical `ken.coverage-witness/v1` record schema, validation, and identity digest.

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::error::EvidenceError;
use crate::evidence::limits::{EvidenceLimits, SortWorkBudget, precheck_json_bounds};
use crate::evidence::subject::{
    CompletenessKind, EvidenceSubject, OperationalMetadata, PopulationDomain, RecordSignature,
    canonicalize_digest_set, canonicalize_domain, validate_identifier, validate_metadata,
    validate_optional_digest_hex, validate_optional_identifier, validate_signatures,
    validate_subject, verify_optional_self_digest,
};
use crate::ir::Layer;

/// Format tag and digest domain for canonical coverage witness records.
pub const COVERAGE_WITNESS_DOMAIN: &str = "ken.coverage-witness/v1";

/// Default coverage check version identifier.
pub const DEFAULT_COVERAGE_CHECK_VERSION: &str = "ken.coverage-check/v1";

/// Result recorded by a coverage check inside a [`CoverageWitness`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WitnessCheckResult {
    /// Coverage check succeeded for the bound subject and domain.
    Verified,
    /// Coverage check failed (contradiction, gap, or digest mismatch).
    Failed,
    /// Coverage check could not establish completeness (e.g. missing history).
    Indeterminate,
}

/// How the witness authority established the coverage claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuthorityKind {
    /// Local reconstruction over authoritative committed history.
    Reconstructed,
    /// External or pinned verifier attestation.
    Attested,
}

/// Authority reference identifying who checked coverage and under what trust horizon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityRef {
    /// Reconstructed vs attested authority kind.
    pub authority_kind: AuthorityKind,
    /// Issuer identifier (adapter or verifier authority).
    pub issuer_id: String,
    /// Verifier profile identifier.
    pub verifier_profile_id: String,
    /// Optional pinned trust snapshot digest (lowercase 64-hex).
    pub trust_snapshot_digest: Option<String>,
    /// Optional validity window start (canonical ISO-8601 UTC timestamp).
    pub valid_from: Option<String>,
    /// Optional validity window end / horizon (canonical ISO-8601 UTC timestamp).
    pub valid_until: Option<String>,
}

/// Canonical `ken.coverage-witness/v1` record attesting to a segment's coverage
/// independently of any later question or decision (`RFC 10 §2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoverageWitness {
    /// Format tag (must equal [`COVERAGE_WITNESS_DOMAIN`]).
    pub format: String,
    /// Stable witness identifier.
    pub witness_id: String,
    /// Exact semantic subject attested by this witness.
    pub subject: EvidenceSubject,
    /// Analytical layer (`bronze`, `silver`, or `gold`).
    pub layer: Layer,
    /// Relation name covered by this witness.
    pub relation: String,
    /// Claim kind established over `domain`.
    pub claim_kind: CompletenessKind,
    /// Normalized covered population domain.
    pub domain: PopulationDomain,
    /// Result of the coverage check.
    pub check_result: WitnessCheckResult,
    /// Canonical set of covered content digests (lowercase 64-hex, UTF-8 sorted, non-empty).
    pub covered_content_digests: Vec<String>,
    /// Version identifier of the check logic that produced this witness.
    pub check_version: String,
    /// Authority and trust-horizon reference.
    pub authority_ref: AuthorityRef,
    /// Optional binding to a data-dependent instantiated requirement digest (e.g. join key set).
    pub instantiated_requirement_digest: Option<String>,
    /// Optional binding to the derivation digest that produced the instantiated requirement.
    pub derivation_digest: Option<String>,
    /// Optional self-digest (excluded from canonical digest; verified when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_digest: Option<String>,
    /// Optional signature envelopes (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<RecordSignature>,
    /// Optional operational metadata (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OperationalMetadata>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalWitnessPayload<'a> {
    format: &'a str,
    witness_id: &'a str,
    subject: &'a EvidenceSubject,
    layer: Layer,
    relation: &'a str,
    claim_kind: CompletenessKind,
    domain: &'a PopulationDomain,
    check_result: WitnessCheckResult,
    covered_content_digests: &'a [String],
    check_version: &'a str,
    authority_ref: &'a AuthorityRef,
    instantiated_requirement_digest: &'a Option<String>,
    derivation_digest: &'a Option<String>,
}

/// Strictly decodes and validates a `ken.coverage-witness/v1` JSON document using default limits.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or semantic violation.
pub fn decode_coverage_witness_json(input: &str) -> Result<CoverageWitness, EvidenceError> {
    decode_coverage_witness_json_with_limits(input, &EvidenceLimits::DEFAULT)
}

/// Strictly decodes and validates a `ken.coverage-witness/v1` JSON document under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or semantic violation.
pub fn decode_coverage_witness_json_with_limits(
    input: &str,
    limits: &EvidenceLimits,
) -> Result<CoverageWitness, EvidenceError> {
    precheck_json_bounds(input, limits)?;
    let value = decode_strict_json(input.as_bytes())?;
    let witness: CoverageWitness = serde_json::from_value(value)
        .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
    normalize_and_validate_witness(&witness, limits)
}

/// Validates a [`CoverageWitness`] under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if any field, limit, or self-digest check fails.
pub fn validate_coverage_witness(
    witness: &CoverageWitness,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    let _ = normalize_and_validate_witness(witness, limits)?;
    Ok(())
}

/// Returns the canonical RFC 8785 JCS JSON string of `witness` excluding
/// `witnessDigest`, `signatures`, and `metadata`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or JCS serialization fails.
pub fn canonical_witness_json(witness: &CoverageWitness) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_witness(witness, &EvidenceLimits::DEFAULT)?;
    let value = witness_payload_json_value(&normalized)?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}

/// Computes the canonical `ken.coverage-witness/v1` SHA-256 hex digest of `witness`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or canonical JCS framing fails.
pub fn witness_digest_hex(witness: &CoverageWitness) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_witness(witness, &EvidenceLimits::DEFAULT)?;
    let value = witness_payload_json_value(&normalized)?;
    Ok(domain_digest_hex(COVERAGE_WITNESS_DOMAIN, &value)?)
}

fn normalize_and_validate_witness(
    witness: &CoverageWitness,
    limits: &EvidenceLimits,
) -> Result<CoverageWitness, EvidenceError> {
    if witness.format != COVERAGE_WITNESS_DOMAIN {
        return Err(EvidenceError::UnsupportedFormat {
            found: witness.format.clone(),
            expected: COVERAGE_WITNESS_DOMAIN,
        });
    }
    let mut budget = SortWorkBudget::new(limits.max_sort_work);

    validate_identifier(&witness.witness_id, "$.witnessId", limits)?;
    validate_subject(&witness.subject, "$.subject", limits)?;
    validate_identifier(&witness.relation, "$.relation", limits)?;
    let domain = canonicalize_domain(&witness.domain, "$.domain", limits, &mut budget)?;
    let covered_content_digests = canonicalize_digest_set(
        &witness.covered_content_digests,
        "contentDigest",
        "$.coveredContentDigests",
        true,
        limits.max_segments,
        &mut budget,
    )?;
    validate_identifier(&witness.check_version, "$.checkVersion", limits)?;
    validate_authority_ref(&witness.authority_ref, "$.authorityRef", limits)?;
    validate_optional_digest_hex(
        witness.instantiated_requirement_digest.as_deref(),
        "$.instantiatedRequirementDigest",
    )?;
    validate_optional_digest_hex(witness.derivation_digest.as_deref(), "$.derivationDigest")?;
    if witness.derivation_digest.is_some() && witness.instantiated_requirement_digest.is_none() {
        return Err(EvidenceError::InvalidValue {
            context: "$.derivationDigest".to_owned(),
            reason: "derivationDigest requires instantiatedRequirementDigest".to_owned(),
        });
    }
    validate_signatures(&witness.signatures, "$.signatures", limits)?;
    validate_metadata(witness.metadata.as_ref(), "$.metadata", limits)?;

    let normalized = CoverageWitness {
        format: witness.format.clone(),
        witness_id: witness.witness_id.clone(),
        subject: witness.subject.clone(),
        layer: witness.layer,
        relation: witness.relation.clone(),
        claim_kind: witness.claim_kind,
        domain,
        check_result: witness.check_result,
        covered_content_digests,
        check_version: witness.check_version.clone(),
        authority_ref: witness.authority_ref.clone(),
        instantiated_requirement_digest: witness.instantiated_requirement_digest.clone(),
        derivation_digest: witness.derivation_digest.clone(),
        witness_digest: witness.witness_digest.clone(),
        signatures: witness.signatures.clone(),
        metadata: witness.metadata.clone(),
    };

    let value = witness_payload_json_value(&normalized)?;
    let expected = domain_digest_hex(COVERAGE_WITNESS_DOMAIN, &value)?;
    verify_optional_self_digest(
        witness.witness_digest.as_deref(),
        &expected,
        "$.witnessDigest",
    )?;
    Ok(normalized)
}

fn validate_authority_ref(
    authority: &AuthorityRef,
    context: &str,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    validate_identifier(&authority.issuer_id, &format!("{context}.issuerId"), limits)?;
    validate_identifier(
        &authority.verifier_profile_id,
        &format!("{context}.verifierProfileId"),
        limits,
    )?;
    validate_optional_digest_hex(
        authority.trust_snapshot_digest.as_deref(),
        &format!("{context}.trustSnapshotDigest"),
    )?;
    validate_optional_utc_timestamp(
        authority.valid_from.as_deref(),
        &format!("{context}.validFrom"),
        limits,
    )?;
    validate_optional_utc_timestamp(
        authority.valid_until.as_deref(),
        &format!("{context}.validUntil"),
        limits,
    )?;
    Ok(())
}

fn validate_optional_utc_timestamp(
    value: Option<&str>,
    context: &str,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    validate_optional_identifier(value, context, limits)?;
    let Some(ts) = value else {
        return Ok(());
    };
    if !is_canonical_utc_timestamp(ts) {
        return Err(EvidenceError::InvalidValue {
            context: context.to_owned(),
            reason: format!("expected canonical ISO-8601 UTC timestamp, got {ts:?}"),
        });
    }
    Ok(())
}

fn is_canonical_utc_timestamp(ts: &str) -> bool {
    let bytes = ts.as_bytes();
    if bytes.len() < 20 || bytes.last() != Some(&b'Z') {
        return false;
    }
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_ascii_u32(bytes.get(0..4)),
        parse_ascii_u32(bytes.get(5..7)),
        parse_ascii_u32(bytes.get(8..10)),
        parse_ascii_u32(bytes.get(11..13)),
        parse_ascii_u32(bytes.get(14..16)),
        parse_ascii_u32(bytes.get(17..19)),
    ) else {
        return false;
    };
    let Some(max_day) = days_in_month(year, month) else {
        return false;
    };
    if day == 0 || day > max_day || hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    if bytes.len() == 20 {
        return true;
    }
    if bytes.get(19) != Some(&b'.') {
        return false;
    }
    let Some(frac) = bytes.get(20..bytes.len() - 1) else {
        return false;
    };
    (1..=9).contains(&frac.len()) && frac.iter().all(u8::is_ascii_digit)
}

fn parse_ascii_u32(slice: Option<&[u8]>) -> Option<u32> {
    let bytes = slice?;
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

const fn days_in_month(year: u32, month: u32) -> Option<u32> {
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap { 29 } else { 28 }),
        _ => None,
    }
}

fn witness_payload_json_value(witness: &CoverageWitness) -> Result<Value, EvidenceError> {
    let payload = CanonicalWitnessPayload {
        format: &witness.format,
        witness_id: &witness.witness_id,
        subject: &witness.subject,
        layer: witness.layer,
        relation: &witness.relation,
        claim_kind: witness.claim_kind,
        domain: &witness.domain,
        check_result: witness.check_result,
        covered_content_digests: &witness.covered_content_digests,
        check_version: &witness.check_version,
        authority_ref: &witness.authority_ref,
        instantiated_requirement_digest: &witness.instantiated_requirement_digest,
        derivation_digest: &witness.derivation_digest,
    };
    serde_json::to_value(&payload).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}
