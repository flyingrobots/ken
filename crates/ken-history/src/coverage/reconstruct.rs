//! Authoritative Parley-vous segment coverage reconstruction and witness verification (`F04`).
//!
//! This module owns reconstructing resolved Silver segments from an authoritative
//! [`AuthoritativeInventory`] and [`CutManifest`], binding the resulting population
//! and typed fields into canonical `ken.coverage-witness/v1` and `ken.coverage-manifest/v1`
//! records while leaving native Parley-vous cut identity unchanged.

use std::collections::BTreeMap;

use ken_canon::{MAX_SAFE_INT, canonicalize_value_jcs};
use ken_compiler::Layer;
use ken_compiler::evidence::{
    AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN, CanonicalValue,
    CompletenessKind, ContentRef, CoverageClaim, CoverageManifest, CoverageWitness,
    EstablishmentKind, EvidenceLimits, EvidenceSubject, PopulationDomain, SegmentDescriptor,
    TemporalAxis, TypedFieldRef, WitnessCheckResult, manifest_digest_hex,
    validate_coverage_manifest, validate_coverage_witness, witness_digest_hex,
};
use parley_vous_core::digest::sha256_hex;
use parley_vous_core::port::Filesystem;
use serde::Serialize;

use crate::coverage::domain::{
    ValidatedDomainBinding, domain_matches, extract_typed_row_fields,
    validate_and_canonicalize_binding,
};
use crate::coverage::error::CoverageError;
use crate::coverage::inventory::{
    AuthoritativeInventory, compute_inventory_scope_digest, verify_cut_against_inventory,
};
use crate::manifest::{CutManifest, PARLEY_PROVIDER_KIND, VerifiedCut, verify_manifest};
use crate::resolve::{
    AssertionId, ResolutionEvidence, SilverRow, parse_assertion, resolve_assertions,
};
use crate::scan::scan_verified_cut;

/// Canonical format tag for serialized reconstructed Silver segment payloads.
pub const RECONSTRUCTED_SEGMENT_DOMAIN: &str = "ken.reconstructed-segment/v1";

/// Default Parley-vous Bronze-to-Silver resolver version identifier.
pub const PARLEY_RESOLVER_VERSION: &str = "ken.resolver/v1";

/// Default issuer identifier for the local Parley-vous coverage reconstruction adapter.
pub const PARLEY_ADAPTER_ISSUER_ID: &str = "ken.parley-vous-adapter/v1";

/// Default verifier profile identifier for reconstructed coverage witnesses.
pub const DEFAULT_VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";

/// Target Silver segment specification for authoritative coverage reconstruction.
#[derive(Debug, Clone, PartialEq)]
pub struct SegmentSpec {
    /// Stable segment identifier bound into the emitted [`SegmentDescriptor`].
    pub segment_id: String,
    /// Stable witness identifier bound into the emitted [`CoverageWitness`].
    pub witness_id: String,
    /// Analytical layer; must be [`Layer::Silver`] for resolved segment reconstruction.
    pub layer: Layer,
    /// Target relation name within the namespace.
    pub relation: String,
    /// Ordered non-empty unique grain field identifiers.
    pub grain: Vec<String>,
    /// Declared typed fields bound into the resolved segment.
    pub fields: Vec<TypedFieldRef>,
    /// Target logical population domain evaluated after resolution.
    pub domain: PopulationDomain,
    /// Optional declared temporal axis for interval coverage.
    pub temporal_axis: Option<TemporalAxis>,
}

/// Caller-supplied semantic subject bindings combined with the authoritative cut
/// identity and inventory scope digest to form [`EvidenceSubject`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectBinding {
    /// Resolver rule version identifier (e.g. [`PARLEY_RESOLVER_VERSION`]).
    pub resolver_version: String,
    /// Lowercase 64-hex SHA-256 digest of the base `wesley-data-catalog/v2`.
    pub catalog_digest: String,
    /// Optional lowercase 64-hex SHA-256 digest of `ken.evidence-catalog/v1`.
    pub evidence_catalog_digest: Option<String>,
    /// Ratified numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile_id: String,
    /// Lowercase 64-hex SHA-256 digest of the numeric profile semantics.
    pub numeric_profile_digest: String,
    /// Execution semantic profile identifier (e.g. `"ken.exec/v1"`).
    pub execution_profile: String,
    /// Population/authorization scope label bound together with the inventory digest.
    pub authorization_scope: String,
}

/// Authority metadata recorded on a locally reconstructed [`CoverageWitness`].
///
/// The adapter always pins [`AuthorityKind::Reconstructed`]; delegated attestation
/// validation belongs to a separate verifier authority (`#87`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconstructionAuthority {
    /// Issuer identifier for this reconstruction adapter.
    pub issuer_id: String,
    /// Verifier profile identifier.
    pub verifier_profile_id: String,
    /// Optional pinned trust snapshot digest (lowercase 64-hex).
    pub trust_snapshot_digest: Option<String>,
    /// Optional validity start timestamp (canonical ISO-8601 UTC).
    pub valid_from: Option<String>,
    /// Optional validity horizon timestamp (canonical ISO-8601 UTC).
    pub valid_until: Option<String>,
    /// Coverage check version identifier.
    pub check_version: String,
}

/// Complete request for reconstructing verified coverage over one resolved Silver segment.
#[derive(Debug, Clone, PartialEq)]
pub struct ReconstructionRequest {
    /// Target segment identity, grain, fields, and logical population domain.
    pub segment_spec: SegmentSpec,
    /// Semantic subject bindings excluding `native_cut_digest` and `scope_digest` (derived).
    pub subject_binding: SubjectBinding,
    /// Local reconstruction authority reference.
    pub authority: ReconstructionAuthority,
}

/// One resolved, typed Silver row included in a reconstructed segment.
#[derive(Debug, Clone, PartialEq)]
pub struct ReconstructedSilverRow {
    /// Logical fact identifier.
    pub fact_id: String,
    /// Canonical typed field values sorted by UTF-8 field identifier.
    pub values: BTreeMap<String, CanonicalValue>,
    /// Winning Bronze assertion `(run, seq)` identity.
    pub winner: AssertionId,
    /// Canonical SHA-256 digest of the winning Bronze record.
    pub evidence_sha256: String,
    /// Effective timestamp of the winning assertion.
    pub effective_at: i64,
    /// Observation timestamp of the winning assertion.
    pub observed_at: i64,
}

/// Complete verified coverage reconstruction output bound to an authoritative inventory
/// and native Parley-vous cut identity.
#[derive(Debug, Clone, PartialEq)]
pub struct ReconstructedCoverage {
    /// Relocation-invariant native Parley-vous cut identity (`ken-cut-identity/v1`, unchanged).
    pub cut_id: String,
    /// Canonical digest of the verified [`AuthoritativeInventory`].
    pub inventory_digest: String,
    /// Verified cut manifest receipt (including any `appended_bytes` beyond committed prefixes).
    pub verified_cut: VerifiedCut,
    /// Deterministically sorted resolved Silver rows matching the segment domain.
    pub rows: Vec<ReconstructedSilverRow>,
    /// Full resolution evidence retained across the authoritative inventory.
    pub resolution_evidence: Vec<ResolutionEvidence>,
    /// Canonical RFC 8785 JCS JSON payload of the reconstructed segment.
    pub segment_payload_jcs: String,
    /// Lowercase 64-hex SHA-256 digest of `segment_payload_jcs`.
    pub segment_content_digest: String,
    /// RFC 10 segment descriptor bound to `segment_content_digest`.
    pub segment: SegmentDescriptor,
    /// Verified RFC 10 `ken.coverage-witness/v1` record with verified `witness_digest`.
    pub witness: CoverageWitness,
    /// Canonical lowercase 64-hex SHA-256 digest of `witness`.
    pub witness_digest: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalSegmentRowPayload<'a> {
    fact_id: &'a str,
    values: &'a BTreeMap<String, CanonicalValue>,
    winner_run: &'a str,
    winner_seq: u64,
    evidence_sha256: &'a str,
    effective_at: i64,
    observed_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalSegmentPayload<'a> {
    format: &'static str,
    cut_id: &'a str,
    inventory_digest: &'a str,
    layer: Layer,
    relation: &'a str,
    grain: &'a [String],
    fields: &'a [TypedFieldRef],
    domain: &'a PopulationDomain,
    temporal_axis: Option<&'a TemporalAxis>,
    completeness_kind: CompletenessKind,
    rows: Vec<CanonicalSegmentRowPayload<'a>>,
}

/// Independently verifies an authoritative source inventory and Parley-vous cut manifest
/// against `fs` rooted at `root`, resolves all Bronze testimony before applying domain
/// and temporal filters, and emits a verified [`CoverageWitness`] (`ken.coverage-witness/v1`).
///
/// An empty complete day (zero matching rows after resolution) produces a verified
/// [`CompletenessKind::EmptyCompleteRange`] witness bound to the canonical empty segment
/// payload digest, native cut identity, and inventory scope.
///
/// # Errors
///
/// Returns [`CoverageError`] if the inventory or manifest is invalid, any required prefix
/// is omitted, truncated, partial, tampered, or extra, Bronze resolution fails, any row
/// violates declared field/grain types, or witness validation fails.
pub fn reconstruct_segment_coverage(
    fs: &impl Filesystem,
    root: &str,
    inventory: &AuthoritativeInventory,
    manifest: &CutManifest,
    request: &ReconstructionRequest,
) -> Result<ReconstructedCoverage, CoverageError> {
    let spec = &request.segment_spec;
    if spec.layer != Layer::Silver {
        return Err(CoverageError::UnsupportedLayer { layer: spec.layer });
    }
    let limits = &EvidenceLimits::DEFAULT;
    if spec.segment_id.trim().is_empty()
        || spec.segment_id.as_bytes().contains(&0)
        || spec.segment_id.len() > limits.max_identifier_bytes
    {
        return Err(CoverageError::InvalidSegmentSpec {
            reason: "segment_id must be non-empty, NUL-free, and within maxIdentifierBytes"
                .to_owned(),
        });
    }
    if request.subject_binding.resolver_version != PARLEY_RESOLVER_VERSION {
        return Err(CoverageError::InvalidSegmentSpec {
            reason: format!(
                "unsupported resolver_version `{}`; this adapter executes `{PARLEY_RESOLVER_VERSION}`",
                request.subject_binding.resolver_version
            ),
        });
    }
    let binding = validate_and_canonicalize_binding(
        &spec.grain,
        &spec.fields,
        &spec.domain,
        spec.temporal_axis.as_ref(),
    )?;

    verify_cut_against_inventory(inventory, manifest)?;
    let verified_cut = verify_manifest(fs, root, manifest)?;
    let scanned = scan_verified_cut(fs, root, manifest)?;

    // Resolve ALL candidates across the closed authoritative inventory BEFORE filtering.
    let mut assertions = Vec::with_capacity(scanned.records.len());
    for record in &scanned.records {
        assertions.push(parse_assertion(record)?);
    }
    let resolved = resolve_assertions(&scanned.cut_id, &assertions)?;

    let rows = filter_and_sort_rows(&resolved.rows, &spec.relation, &spec.grain, &binding)?;
    let completeness_kind = classify_completeness(rows.is_empty(), &binding.domain);

    let (segment_payload_jcs, segment_content_digest, byte_length) = encode_segment_payload(
        &scanned.cut_id,
        &inventory.digest,
        spec,
        &binding,
        completeness_kind,
        &rows,
    )?;

    let subject = build_evidence_subject(
        &inventory.namespace,
        &scanned.cut_id,
        &inventory.digest,
        &request.subject_binding,
    )?;

    let segment = SegmentDescriptor {
        segment_id: spec.segment_id.clone(),
        layer: Layer::Silver,
        relation: spec.relation.clone(),
        grain: spec.grain.clone(),
        fields: binding.fields.clone(),
        domain: binding.domain.clone(),
        temporal_axis: spec.temporal_axis.clone(),
        completeness_kind,
        content_ref: ContentRef::Local {
            content_digest: segment_content_digest.clone(),
            byte_length,
        },
    };

    let (witness, witness_digest) = build_verified_witness(
        spec,
        &subject,
        completeness_kind,
        &binding.domain,
        &segment_content_digest,
        &request.authority,
    )?;

    Ok(ReconstructedCoverage {
        cut_id: scanned.cut_id,
        inventory_digest: inventory.digest.clone(),
        verified_cut,
        rows,
        resolution_evidence: resolved.evidence,
        segment_payload_jcs,
        segment_content_digest,
        segment,
        witness,
        witness_digest,
    })
}

/// Independently reconstructs coverage from `inventory`, `manifest`, and `fs` and verifies
/// that `expected_witness` matches every semantic binding, domain, content digest, and
/// completeness claim of the freshly reconstructed segment.
///
/// Rejects stale witnesses after later corrections, delegated attestations (out of scope
/// for local reconstruction), non-verified witnesses, and any mutated subject or authority
/// binding (`EF04`).
///
/// # Errors
///
/// Returns [`CoverageError`] if `expected_witness` fails validation, uses delegated
/// attestation, is not verified, reconstruction fails, or any binding differs.
pub fn verify_reconstructed_witness(
    fs: &impl Filesystem,
    root: &str,
    inventory: &AuthoritativeInventory,
    manifest: &CutManifest,
    request: &ReconstructionRequest,
    expected_witness: &CoverageWitness,
) -> Result<ReconstructedCoverage, CoverageError> {
    validate_coverage_witness(expected_witness, &EvidenceLimits::DEFAULT)?;
    if expected_witness.authority_ref.authority_kind != AuthorityKind::Reconstructed {
        return Err(CoverageError::UnsupportedAuthorityKind);
    }
    if expected_witness.check_result != WitnessCheckResult::Verified {
        return Err(CoverageError::UnverifiedWitness {
            result: expected_witness.check_result,
        });
    }

    let actual = reconstruct_segment_coverage(fs, root, inventory, manifest, request)?;
    let candidate_digest = witness_digest_hex(expected_witness)?;

    if candidate_digest != actual.witness_digest {
        let reason = describe_witness_mismatch(expected_witness, &actual.witness);
        return Err(CoverageError::StaleWitness {
            reason,
            candidate_digest,
            reconstructed_digest: actual.witness_digest,
        });
    }

    Ok(actual)
}

/// Packages one or more [`ReconstructedCoverage`] results sharing the exact same
/// [`EvidenceSubject`] into a validated `ken.coverage-manifest/v1` record with
/// [`EstablishmentKind::Reconstructed`] claims.
///
/// # Errors
///
/// Returns [`CoverageError`] if `reconstructed` is empty, subjects differ across segments,
/// or RFC 10 manifest validation fails (for example duplicate segment IDs).
pub fn build_reconstructed_coverage_manifest(
    issuer_id: &str,
    verifier_profile_id: &str,
    reconstructed: &[ReconstructedCoverage],
) -> Result<CoverageManifest, CoverageError> {
    let Some(first) = reconstructed.first() else {
        return Err(CoverageError::ManifestAssembly {
            reason: "at least one reconstructed segment is required".to_owned(),
        });
    };
    let subject = first.witness.subject.clone();
    let mut segments = Vec::with_capacity(reconstructed.len());
    let mut claims = Vec::with_capacity(reconstructed.len());

    for item in reconstructed {
        if item.witness.subject != subject {
            return Err(CoverageError::ManifestAssembly {
                reason: format!(
                    "segment `{}` subject disagrees with first segment `{}`",
                    item.segment.segment_id, first.segment.segment_id
                ),
            });
        }
        segments.push(item.segment.clone());
        claims.push(CoverageClaim {
            claim_id: format!("claim:{}", item.segment.segment_id),
            segment_id: item.segment.segment_id.clone(),
            witness_digest: Some(item.witness_digest.clone()),
            establishment_kind: EstablishmentKind::Reconstructed,
        });
    }

    segments.sort_by(|a, b| a.segment_id.cmp(&b.segment_id));
    claims.sort_by(|a, b| a.claim_id.cmp(&b.claim_id));

    let mut manifest = CoverageManifest {
        format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
        subject,
        segments,
        coverage_claims: claims,
        issuer_id: issuer_id.to_owned(),
        verifier_profile_id: verifier_profile_id.to_owned(),
        manifest_digest: None,
        signatures: vec![],
        metadata: None,
    };
    let digest = manifest_digest_hex(&manifest)?;
    manifest.manifest_digest = Some(digest);
    validate_coverage_manifest(&manifest, &EvidenceLimits::DEFAULT)?;
    Ok(manifest)
}

fn filter_and_sort_rows(
    resolved_rows: &[SilverRow],
    relation: &str,
    grain: &[String],
    binding: &ValidatedDomainBinding,
) -> Result<Vec<ReconstructedSilverRow>, CoverageError> {
    let mut keyed_rows: Vec<(Vec<u8>, String, ReconstructedSilverRow)> = Vec::new();

    for row in resolved_rows {
        let obj = row
            .payload
            .as_object()
            .ok_or_else(|| CoverageError::InvalidRowPayload {
                fact_id: row.fact_id.clone(),
                reason: "Silver row payload must be a JSON object".to_owned(),
            })?;

        if let Some(rel_val) = obj.get("relation") {
            let rel_name = rel_val
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| CoverageError::InvalidRowPayload {
                    fact_id: row.fact_id.clone(),
                    reason: "`relation` discriminator must be a non-empty string".to_owned(),
                })?;
            if rel_name != relation {
                continue;
            }
        }

        let values = extract_typed_row_fields(&row.fact_id, obj, binding)?;
        if !domain_matches(&values, &binding.domain) {
            continue;
        }

        let grain_sort_key = encode_grain_sort_key(grain, &values)?;
        let reconstructed = ReconstructedSilverRow {
            fact_id: row.fact_id.clone(),
            values,
            winner: row.winner.clone(),
            evidence_sha256: row.evidence_sha256.clone(),
            effective_at: row.effective_at,
            observed_at: row.observed_at,
        };
        keyed_rows.push((grain_sort_key, row.fact_id.clone(), reconstructed));
    }

    keyed_rows.sort_by(|(ga, fa, _), (gb, fb, _)| ga.cmp(gb).then_with(|| fa.cmp(fb)));
    Ok(keyed_rows.into_iter().map(|(_, _, row)| row).collect())
}

fn encode_grain_sort_key(
    grain: &[String],
    values: &BTreeMap<String, CanonicalValue>,
) -> Result<Vec<u8>, CoverageError> {
    let mut tuple = Vec::with_capacity(grain.len());
    for dim in grain {
        let Some(val) = values.get(dim) else {
            return Err(CoverageError::InvalidSegmentSpec {
                reason: format!("missing validated grain field `{dim}`"),
            });
        };
        tuple.push(val.to_wire_json("segment.grain")?);
    }
    Ok(canonicalize_value_jcs(&serde_json::Value::Array(tuple))?)
}

fn classify_completeness(is_empty: bool, domain: &PopulationDomain) -> CompletenessKind {
    if domain.unrestricted {
        CompletenessKind::CompleteRelation
    } else if is_empty {
        CompletenessKind::EmptyCompleteRange
    } else if !domain.intervals.is_empty() {
        CompletenessKind::CompleteRange
    } else if !domain.key_sets.is_empty() {
        CompletenessKind::CompleteKeySet
    } else {
        CompletenessKind::CompleteRange
    }
}

fn encode_segment_payload(
    cut_id: &str,
    inventory_digest: &str,
    spec: &SegmentSpec,
    binding: &ValidatedDomainBinding,
    completeness_kind: CompletenessKind,
    rows: &[ReconstructedSilverRow],
) -> Result<(String, String, u64), CoverageError> {
    let row_payloads: Vec<CanonicalSegmentRowPayload<'_>> = rows
        .iter()
        .map(|r| CanonicalSegmentRowPayload {
            fact_id: &r.fact_id,
            values: &r.values,
            winner_run: &r.winner.run,
            winner_seq: r.winner.seq,
            evidence_sha256: &r.evidence_sha256,
            effective_at: r.effective_at,
            observed_at: r.observed_at,
        })
        .collect();

    let payload = CanonicalSegmentPayload {
        format: RECONSTRUCTED_SEGMENT_DOMAIN,
        cut_id,
        inventory_digest,
        layer: Layer::Silver,
        relation: &spec.relation,
        grain: &spec.grain,
        fields: &binding.fields,
        domain: &binding.domain,
        temporal_axis: spec.temporal_axis.as_ref(),
        completeness_kind,
        rows: row_payloads,
    };

    let value =
        serde_json::to_value(&payload).map_err(|e| CoverageError::Serialize(e.to_string()))?;
    let canonical_bytes = canonicalize_value_jcs(&value)?;
    let byte_length = u64::try_from(canonical_bytes.len())
        .map_err(|_| CoverageError::Serialize("segment payload length overflows u64".to_owned()))?;
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    if byte_length > max_safe {
        return Err(CoverageError::Serialize(
            "segment payload length exceeds MAX_SAFE_INT".to_owned(),
        ));
    }
    let content_digest = sha256_hex(&canonical_bytes);
    let payload_jcs =
        String::from_utf8(canonical_bytes).map_err(|e| CoverageError::Serialize(e.to_string()))?;
    Ok((payload_jcs, content_digest, byte_length))
}

fn build_evidence_subject(
    namespace: &str,
    cut_id: &str,
    inventory_digest: &str,
    binding: &SubjectBinding,
) -> Result<EvidenceSubject, CoverageError> {
    let scope_digest =
        compute_inventory_scope_digest(inventory_digest, &binding.authorization_scope)?;
    Ok(EvidenceSubject {
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: namespace.to_owned(),
        native_cut_digest: cut_id.to_owned(),
        resolver_version: binding.resolver_version.clone(),
        catalog_digest: binding.catalog_digest.clone(),
        evidence_catalog_digest: binding.evidence_catalog_digest.clone(),
        numeric_profile_id: binding.numeric_profile_id.clone(),
        numeric_profile_digest: binding.numeric_profile_digest.clone(),
        execution_profile: binding.execution_profile.clone(),
        scope_digest,
    })
}

fn build_verified_witness(
    spec: &SegmentSpec,
    subject: &EvidenceSubject,
    claim_kind: CompletenessKind,
    domain: &PopulationDomain,
    segment_content_digest: &str,
    authority: &ReconstructionAuthority,
) -> Result<(CoverageWitness, String), CoverageError> {
    let mut witness = CoverageWitness {
        format: COVERAGE_WITNESS_DOMAIN.to_owned(),
        witness_id: spec.witness_id.clone(),
        subject: subject.clone(),
        layer: Layer::Silver,
        relation: spec.relation.clone(),
        claim_kind,
        domain: domain.clone(),
        check_result: WitnessCheckResult::Verified,
        covered_content_digests: vec![segment_content_digest.to_owned()],
        check_version: authority.check_version.clone(),
        authority_ref: AuthorityRef {
            authority_kind: AuthorityKind::Reconstructed,
            issuer_id: authority.issuer_id.clone(),
            verifier_profile_id: authority.verifier_profile_id.clone(),
            trust_snapshot_digest: authority.trust_snapshot_digest.clone(),
            valid_from: authority.valid_from.clone(),
            valid_until: authority.valid_until.clone(),
        },
        instantiated_requirement_digest: None,
        derivation_digest: None,
        witness_digest: None,
        signatures: vec![],
        metadata: None,
    };
    let digest = witness_digest_hex(&witness)?;
    witness.witness_digest = Some(digest.clone());
    validate_coverage_witness(&witness, &EvidenceLimits::DEFAULT)?;
    Ok((witness, digest))
}

fn describe_witness_mismatch(candidate: &CoverageWitness, actual: &CoverageWitness) -> String {
    if candidate.subject != actual.subject {
        "subject binding mismatch".to_owned()
    } else if candidate.claim_kind != actual.claim_kind {
        format!(
            "claim kind mismatch (candidate {:?}, reconstructed {:?})",
            candidate.claim_kind, actual.claim_kind
        )
    } else if candidate.covered_content_digests != actual.covered_content_digests {
        "covered content digest mismatch".to_owned()
    } else if candidate.domain != actual.domain {
        "population domain mismatch".to_owned()
    } else if candidate.authority_ref != actual.authority_ref {
        "authority reference mismatch".to_owned()
    } else {
        "witness field mismatch".to_owned()
    }
}
