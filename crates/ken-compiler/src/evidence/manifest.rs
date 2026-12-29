//! Canonical `ken.coverage-manifest/v1` record schema, validation, and identity digest.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::error::EvidenceError;
use crate::evidence::limits::{
    EvidenceLimits, SortWorkBudget, check_count_limit, precheck_json_bounds,
};
use crate::evidence::subject::{
    CompletenessKind, EvidenceSubject, OperationalMetadata, PopulationDomain, RecordSignature,
    TemporalAxis, TypedFieldRef, canonicalize_domain, canonicalize_field_refs, sort_named_set,
    validate_digest_hex, validate_identifier, validate_metadata, validate_optional_digest_hex,
    validate_ordered_unique_ids, validate_safe_u64, validate_signatures, validate_subject,
    verify_optional_self_digest,
};
use crate::ir::Layer;

/// Format tag and digest domain for canonical coverage manifest records.
pub const COVERAGE_MANIFEST_DOMAIN: &str = "ken.coverage-manifest/v1";

/// Content reference attached to a [`SegmentDescriptor`].
///
/// An unresolved external reference cannot supply an offline witness (`RFC 10 §2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum ContentRef {
    /// Local content-addressed bytes present inside the artifact.
    #[serde(rename_all = "camelCase")]
    Local {
        /// Lowercase 64-hex SHA-256 digest of the local segment payload.
        content_digest: String,
        /// Exact byte length of the local payload (`<= MAX_SAFE_INT`).
        byte_length: u64,
    },
    /// Unresolved external URI (cannot discharge offline reconstructed claims).
    #[serde(rename_all = "camelCase")]
    ExternalUnresolved {
        /// Non-empty external URI reference.
        uri: String,
    },
}

/// Typed segment descriptor inside a [`CoverageManifest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SegmentDescriptor {
    /// Unique segment identifier (UTF-8 sort key in `segments`).
    pub segment_id: String,
    /// Analytical data layer (`bronze`, `silver`, or `gold`).
    pub layer: Layer,
    /// Relation name covered by this segment.
    pub relation: String,
    /// Ordered grain dimensions (order preserved, non-empty, unique).
    pub grain: Vec<String>,
    /// Canonical named set of typed field references (sorted by UTF-8 `fieldId`).
    pub fields: Vec<TypedFieldRef>,
    /// Normalized row domain covered by this segment.
    pub domain: PopulationDomain,
    /// Optional declared temporal axis for temporal coverage intervals.
    pub temporal_axis: Option<TemporalAxis>,
    /// Completeness claim kind provided by this segment.
    pub completeness_kind: CompletenessKind,
    /// Local content reference or unresolved external pointer.
    pub content_ref: ContentRef,
}

/// How completeness of a segment claim was established (`RFC 10 §2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EstablishmentKind {
    /// Independently reconstructed from committed source history by a trusted adapter.
    Reconstructed,
    /// Authenticated by an explicitly trusted verifier for this provider, population, and claim.
    Attested,
    /// Not yet established; requires evidence before admission.
    Unestablished,
}

/// Coverage claim binding a manifest segment to its witness digest and establishment mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoverageClaim {
    /// Unique claim identifier (UTF-8 sort key in `coverageClaims`).
    pub claim_id: String,
    /// Segment identifier referencing an entry in [`CoverageManifest::segments`].
    pub segment_id: String,
    /// Lowercase 64-hex SHA-256 digest of the backing `ken.coverage-witness/v1` (required when established).
    pub witness_digest: Option<String>,
    /// Establishment classification for this claim.
    pub establishment_kind: EstablishmentKind,
}

/// Canonical `ken.coverage-manifest/v1` record declaring available segments and coverage claims.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoverageManifest {
    /// Format tag (must equal [`COVERAGE_MANIFEST_DOMAIN`]).
    pub format: String,
    /// Exact semantic subject covered by this manifest.
    pub subject: EvidenceSubject,
    /// Canonical named set of typed segment descriptors (sorted by UTF-8 `segmentId`).
    pub segments: Vec<SegmentDescriptor>,
    /// Canonical named set of coverage claims (sorted by UTF-8 `claimId`).
    pub coverage_claims: Vec<CoverageClaim>,
    /// Issuer identifier declaring the manifest inventory.
    pub issuer_id: String,
    /// Verifier profile identifier expected to interpret claims.
    pub verifier_profile_id: String,
    /// Optional self-digest (excluded from canonical digest; verified when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    /// Optional signature envelopes (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<RecordSignature>,
    /// Optional operational metadata (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OperationalMetadata>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalManifestPayload<'a> {
    format: &'a str,
    subject: &'a EvidenceSubject,
    segments: &'a [SegmentDescriptor],
    coverage_claims: &'a [CoverageClaim],
    issuer_id: &'a str,
    verifier_profile_id: &'a str,
}

/// Strictly decodes and validates a `ken.coverage-manifest/v1` JSON document using default limits.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or semantic violation.
pub fn decode_coverage_manifest_json(input: &str) -> Result<CoverageManifest, EvidenceError> {
    decode_coverage_manifest_json_with_limits(input, &EvidenceLimits::DEFAULT)
}

/// Strictly decodes and validates a `ken.coverage-manifest/v1` JSON document under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or semantic violation.
pub fn decode_coverage_manifest_json_with_limits(
    input: &str,
    limits: &EvidenceLimits,
) -> Result<CoverageManifest, EvidenceError> {
    precheck_json_bounds(input, limits)?;
    let value = decode_strict_json(input.as_bytes())?;
    let manifest: CoverageManifest = serde_json::from_value(value)
        .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
    normalize_and_validate_manifest(&manifest, limits)
}

/// Validates a [`CoverageManifest`] under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if any field, reference, limit, or self-digest check fails.
pub fn validate_coverage_manifest(
    manifest: &CoverageManifest,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    let _ = normalize_and_validate_manifest(manifest, limits)?;
    Ok(())
}

/// Returns the canonical RFC 8785 JCS JSON string of `manifest` excluding
/// `manifestDigest`, `signatures`, and `metadata`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or JCS serialization fails.
pub fn canonical_manifest_json(manifest: &CoverageManifest) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_manifest(manifest, &EvidenceLimits::DEFAULT)?;
    let value = manifest_payload_json_value(&normalized)?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}

/// Computes the canonical `ken.coverage-manifest/v1` SHA-256 hex digest of `manifest`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or canonical JCS framing fails.
pub fn manifest_digest_hex(manifest: &CoverageManifest) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_manifest(manifest, &EvidenceLimits::DEFAULT)?;
    let value = manifest_payload_json_value(&normalized)?;
    Ok(domain_digest_hex(COVERAGE_MANIFEST_DOMAIN, &value)?)
}

fn normalize_and_validate_manifest(
    manifest: &CoverageManifest,
    limits: &EvidenceLimits,
) -> Result<CoverageManifest, EvidenceError> {
    if manifest.format != COVERAGE_MANIFEST_DOMAIN {
        return Err(EvidenceError::UnsupportedFormat {
            found: manifest.format.clone(),
            expected: COVERAGE_MANIFEST_DOMAIN,
        });
    }
    let mut budget = SortWorkBudget::new(limits.max_sort_work);
    validate_subject(&manifest.subject, "$.subject", limits)?;
    validate_identifier(&manifest.issuer_id, "$.issuerId", limits)?;
    validate_identifier(&manifest.verifier_profile_id, "$.verifierProfileId", limits)?;

    let (segments, seg_local_map) = canonicalize_segments(&manifest.segments, limits, &mut budget)?;
    let coverage_claims = canonicalize_claims(
        &manifest.coverage_claims,
        &seg_local_map,
        limits,
        &mut budget,
    )?;

    validate_signatures(&manifest.signatures, "$.signatures", limits)?;
    validate_metadata(manifest.metadata.as_ref(), "$.metadata", limits)?;

    let normalized = CoverageManifest {
        format: manifest.format.clone(),
        subject: manifest.subject.clone(),
        segments,
        coverage_claims,
        issuer_id: manifest.issuer_id.clone(),
        verifier_profile_id: manifest.verifier_profile_id.clone(),
        manifest_digest: manifest.manifest_digest.clone(),
        signatures: manifest.signatures.clone(),
        metadata: manifest.metadata.clone(),
    };

    let value = manifest_payload_json_value(&normalized)?;
    let expected = domain_digest_hex(COVERAGE_MANIFEST_DOMAIN, &value)?;
    verify_optional_self_digest(
        manifest.manifest_digest.as_deref(),
        &expected,
        "$.manifestDigest",
    )?;
    Ok(normalized)
}

fn canonicalize_segments(
    segments: &[SegmentDescriptor],
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<(Vec<SegmentDescriptor>, BTreeMap<String, bool>), EvidenceError> {
    check_count_limit(
        "maxSegments",
        "$.segments",
        segments.len(),
        limits.max_segments,
    )?;
    let mut seg_local_map = BTreeMap::new();
    let mut out = Vec::with_capacity(segments.len());
    for (idx, seg) in segments.iter().enumerate() {
        let path = format!("$.segments[{idx}]");
        validate_identifier(&seg.segment_id, &format!("{path}.segmentId"), limits)?;
        validate_identifier(&seg.relation, &format!("{path}.relation"), limits)?;
        validate_ordered_unique_ids(
            &seg.grain,
            "grainDimension",
            &format!("{path}.grain"),
            true,
            limits.max_fields_per_record,
            limits,
        )?;
        let fields =
            canonicalize_field_refs(&seg.fields, &format!("{path}.fields"), limits, budget)?;
        let domain = canonicalize_domain(&seg.domain, &format!("{path}.domain"), limits, budget)?;
        if let Some(axis) = &seg.temporal_axis {
            validate_identifier(
                &axis.field_id,
                &format!("{path}.temporalAxis.fieldId"),
                limits,
            )?;
        }
        let is_local =
            validate_content_ref(&seg.content_ref, &format!("{path}.contentRef"), limits)?;
        if seg_local_map
            .insert(seg.segment_id.clone(), is_local)
            .is_some()
        {
            return Err(EvidenceError::DuplicateId {
                kind: "segmentId",
                id: seg.segment_id.clone(),
                context: "$.segments".to_owned(),
            });
        }
        out.push(SegmentDescriptor {
            segment_id: seg.segment_id.clone(),
            layer: seg.layer,
            relation: seg.relation.clone(),
            grain: seg.grain.clone(),
            fields,
            domain,
            temporal_axis: seg.temporal_axis.clone(),
            completeness_kind: seg.completeness_kind,
            content_ref: seg.content_ref.clone(),
        });
    }
    sort_named_set(&mut out, |s| s.segment_id.as_str(), "$.segments", budget)?;
    Ok((out, seg_local_map))
}

fn validate_content_ref(
    content_ref: &ContentRef,
    context: &str,
    limits: &EvidenceLimits,
) -> Result<bool, EvidenceError> {
    match content_ref {
        ContentRef::Local {
            content_digest,
            byte_length,
        } => {
            validate_digest_hex(content_digest, &format!("{context}.contentDigest"))?;
            validate_safe_u64(*byte_length, &format!("{context}.byteLength"))?;
            Ok(true)
        }
        ContentRef::ExternalUnresolved { uri } => {
            validate_identifier(uri, &format!("{context}.uri"), limits)?;
            Ok(false)
        }
    }
}

fn canonicalize_claims(
    claims: &[CoverageClaim],
    seg_local_map: &BTreeMap<String, bool>,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<CoverageClaim>, EvidenceError> {
    check_count_limit(
        "maxClaims",
        "$.coverageClaims",
        claims.len(),
        limits.max_claims,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(claims.len());
    for (idx, claim) in claims.iter().enumerate() {
        let path = format!("$.coverageClaims[{idx}]");
        validate_identifier(&claim.claim_id, &format!("{path}.claimId"), limits)?;
        validate_identifier(&claim.segment_id, &format!("{path}.segmentId"), limits)?;
        validate_optional_digest_hex(
            claim.witness_digest.as_deref(),
            &format!("{path}.witnessDigest"),
        )?;
        if !seen.insert(claim.claim_id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "claimId",
                id: claim.claim_id.clone(),
                context: "$.coverageClaims".to_owned(),
            });
        }
        let Some(&is_local) = seg_local_map.get(&claim.segment_id) else {
            return Err(EvidenceError::UnknownReference {
                kind: "segment",
                reference: claim.segment_id.clone(),
                context: format!("{path}.segmentId"),
            });
        };
        if matches!(
            claim.establishment_kind,
            EstablishmentKind::Reconstructed | EstablishmentKind::Attested
        ) && claim.witness_digest.is_none()
        {
            return Err(EvidenceError::UnestablishedClaim {
                claim_id: claim.claim_id.clone(),
                reason: "established claim must bind a witnessDigest",
            });
        }
        if claim.establishment_kind == EstablishmentKind::Reconstructed && !is_local {
            return Err(EvidenceError::UnestablishedClaim {
                claim_id: claim.claim_id.clone(),
                reason: "unresolved external segment reference cannot supply a reconstructed offline witness",
            });
        }
        out.push(claim.clone());
    }
    sort_named_set(
        &mut out,
        |c| c.claim_id.as_str(),
        "$.coverageClaims",
        budget,
    )?;
    Ok(out)
}

fn manifest_payload_json_value(manifest: &CoverageManifest) -> Result<Value, EvidenceError> {
    let payload = CanonicalManifestPayload {
        format: &manifest.format,
        subject: &manifest.subject,
        segments: &manifest.segments,
        coverage_claims: &manifest.coverage_claims,
        issuer_id: &manifest.issuer_id,
        verifier_profile_id: &manifest.verifier_profile_id,
    };
    serde_json::to_value(&payload).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}
