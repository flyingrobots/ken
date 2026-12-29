//! Canonical `ken.evidence-requirement/v1` record schema, ID derivation, and validation.

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::error::EvidenceError;
use crate::evidence::limits::{EvidenceLimits, SortWorkBudget, precheck_json_bounds};
use crate::evidence::subject::{
    CompletenessKind, OperationalMetadata, PopulationDomain, RecordSignature, TypedFieldRef,
    canonicalize_domain, canonicalize_field_refs, validate_digest_hex, validate_identifier,
    validate_metadata, validate_ordered_unique_ids, validate_signatures,
};
use crate::ir::Layer;

/// Format tag and digest domain for canonical evidence requirement records.
pub const EVIDENCE_REQUIREMENT_DOMAIN: &str = "ken.evidence-requirement/v1";

/// Qualifiers pinning semantic obligations required of a discharged requirement.
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent orthogonal wire boolean qualifiers pinned by RFC 10"
)]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequirementQualifiers {
    /// Whether bag row multiplicity must be preserved.
    pub requires_multiplicity: bool,
    /// Whether nullability distinctions (e.g. `COUNT(x)` vs `COUNT(*)`) are required.
    pub requires_nullability: bool,
    /// Whether native evidence lineage references are required.
    pub requires_lineage: bool,
    /// Whether underlying Bronze/source assertion history is required (`WHY`/rehearsal).
    pub requires_resolution_history: bool,
    /// Ordered executor tie-breaking / sort fields (order preserved; unique).
    pub tie_fields: Vec<String>,
}

/// Canonical `ken.evidence-requirement/v1` record naming a single normalized evidence demand.
///
/// The requirement [`id`](Self::id) is derived from its canonical content excluding
/// `id`, `signatures`, and `metadata` under [`EVIDENCE_REQUIREMENT_DOMAIN`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceRequirement {
    /// Format tag (must equal [`EVIDENCE_REQUIREMENT_DOMAIN`]).
    pub format: String,
    /// Lowercase 64-hex SHA-256 requirement identifier derived from canonical content.
    pub id: String,
    /// Stable IR node path that produced this requirement.
    pub ir_path: String,
    /// Completeness requirement kind (e.g. `CompleteRange`).
    pub kind: CompletenessKind,
    /// Catalog relation name.
    pub relation: String,
    /// Analytical data layer (`bronze`, `silver`, or `gold`).
    pub layer: Layer,
    /// Ordered grain dimensions (order preserved, non-empty, unique).
    pub grain: Vec<String>,
    /// Canonical named set of typed field references (sorted by UTF-8 `fieldId`).
    pub fields: Vec<TypedFieldRef>,
    /// Normalized population domain over `relation`.
    pub domain: PopulationDomain,
    /// Semantic qualifiers (multiplicity, nullability, lineage, resolution, tie fields).
    pub qualifiers: RequirementQualifiers,
    /// Optional signature envelopes (excluded from canonical ID).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<RecordSignature>,
    /// Optional operational metadata (excluded from canonical ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OperationalMetadata>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalRequirementContent<'a> {
    format: &'a str,
    ir_path: &'a str,
    kind: CompletenessKind,
    relation: &'a str,
    layer: Layer,
    grain: &'a [String],
    fields: &'a [TypedFieldRef],
    domain: &'a PopulationDomain,
    qualifiers: &'a RequirementQualifiers,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CanonicalEmbeddedRequirement<'a> {
    format: &'a str,
    id: &'a str,
    ir_path: &'a str,
    kind: CompletenessKind,
    relation: &'a str,
    layer: Layer,
    grain: &'a [String],
    fields: &'a [TypedFieldRef],
    domain: &'a PopulationDomain,
    qualifiers: &'a RequirementQualifiers,
}

impl EvidenceRequirement {
    pub(crate) fn as_embedded_canonical(&self) -> CanonicalEmbeddedRequirement<'_> {
        CanonicalEmbeddedRequirement {
            format: &self.format,
            id: &self.id,
            ir_path: &self.ir_path,
            kind: self.kind,
            relation: &self.relation,
            layer: self.layer,
            grain: &self.grain,
            fields: &self.fields,
            domain: &self.domain,
            qualifiers: &self.qualifiers,
        }
    }
}

/// Strictly decodes and validates a `ken.evidence-requirement/v1` JSON document using default limits.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or ID-mismatch failure.
pub fn decode_evidence_requirement_json(input: &str) -> Result<EvidenceRequirement, EvidenceError> {
    decode_evidence_requirement_json_with_limits(input, &EvidenceLimits::DEFAULT)
}

/// Strictly decodes and validates a `ken.evidence-requirement/v1` JSON document under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, or ID-mismatch failure.
pub fn decode_evidence_requirement_json_with_limits(
    input: &str,
    limits: &EvidenceLimits,
) -> Result<EvidenceRequirement, EvidenceError> {
    precheck_json_bounds(input, limits)?;
    let value = decode_strict_json(input.as_bytes())?;
    let req: EvidenceRequirement = serde_json::from_value(value)
        .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
    let mut budget = SortWorkBudget::new(limits.max_sort_work);
    normalize_and_validate_requirement(&req, "$", limits, &mut budget, true)
}

/// Validates an [`EvidenceRequirement`] including verifying that `req.id` equals its derived digest.
///
/// # Errors
///
/// Returns [`EvidenceError`] if any field, named set, domain, limit, or derived ID check fails.
pub fn validate_evidence_requirement(
    req: &EvidenceRequirement,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    let mut budget = SortWorkBudget::new(limits.max_sort_work);
    let _ = normalize_and_validate_requirement(req, "$", limits, &mut budget, true)?;
    Ok(())
}

/// Derives the canonical requirement identifier (`SHA256(UTF8(domain) || 0x00 || JCS(content))`)
/// excluding `id`, `signatures`, and `metadata`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or canonical JCS framing fails.
pub fn derive_requirement_id(req: &EvidenceRequirement) -> Result<String, EvidenceError> {
    let mut budget = SortWorkBudget::new(EvidenceLimits::DEFAULT.max_sort_work);
    let normalized =
        normalize_and_validate_requirement(req, "$", &EvidenceLimits::DEFAULT, &mut budget, false)?;
    Ok(normalized.id)
}

/// Returns the canonical RFC 8785 JCS JSON string of `req`'s hashed content
/// (excluding `id`, `signatures`, and `metadata`).
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or JCS serialization fails.
pub fn canonical_requirement_json(req: &EvidenceRequirement) -> Result<String, EvidenceError> {
    let mut budget = SortWorkBudget::new(EvidenceLimits::DEFAULT.max_sort_work);
    let normalized =
        normalize_and_validate_requirement(req, "$", &EvidenceLimits::DEFAULT, &mut budget, false)?;
    let value = requirement_content_json_value(&normalized)?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}

pub(crate) fn normalize_and_validate_requirement(
    req: &EvidenceRequirement,
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
    verify_claimed_id: bool,
) -> Result<EvidenceRequirement, EvidenceError> {
    if req.format != EVIDENCE_REQUIREMENT_DOMAIN {
        return Err(EvidenceError::UnsupportedFormat {
            found: req.format.clone(),
            expected: EVIDENCE_REQUIREMENT_DOMAIN,
        });
    }
    validate_identifier(&req.ir_path, &format!("{context}.irPath"), limits)?;
    validate_identifier(&req.relation, &format!("{context}.relation"), limits)?;
    validate_ordered_unique_ids(
        &req.grain,
        "grainDimension",
        &format!("{context}.grain"),
        true,
        limits.max_fields_per_record,
        limits,
    )?;
    let fields =
        canonicalize_field_refs(&req.fields, &format!("{context}.fields"), limits, budget)?;
    let domain = canonicalize_domain(&req.domain, &format!("{context}.domain"), limits, budget)?;
    validate_ordered_unique_ids(
        &req.qualifiers.tie_fields,
        "tieField",
        &format!("{context}.qualifiers.tieFields"),
        false,
        limits.max_fields_per_record,
        limits,
    )?;
    validate_signatures(&req.signatures, &format!("{context}.signatures"), limits)?;
    validate_metadata(
        req.metadata.as_ref(),
        &format!("{context}.metadata"),
        limits,
    )?;

    let mut normalized = EvidenceRequirement {
        format: req.format.clone(),
        id: String::new(),
        ir_path: req.ir_path.clone(),
        kind: req.kind,
        relation: req.relation.clone(),
        layer: req.layer,
        grain: req.grain.clone(),
        fields,
        domain,
        qualifiers: req.qualifiers.clone(),
        signatures: req.signatures.clone(),
        metadata: req.metadata.clone(),
    };
    let value = requirement_content_json_value(&normalized)?;
    let derived_id = domain_digest_hex(EVIDENCE_REQUIREMENT_DOMAIN, &value)?;

    if verify_claimed_id {
        validate_digest_hex(&req.id, &format!("{context}.id"))?;
        if req.id != derived_id {
            return Err(EvidenceError::SelfDigestMismatch {
                context: format!("{context}.id"),
                claimed: req.id.clone(),
                expected: derived_id,
            });
        }
    }

    normalized.id = derived_id;
    Ok(normalized)
}

fn requirement_content_json_value(req: &EvidenceRequirement) -> Result<Value, EvidenceError> {
    let content = CanonicalRequirementContent {
        format: &req.format,
        ir_path: &req.ir_path,
        kind: req.kind,
        relation: &req.relation,
        layer: req.layer,
        grain: &req.grain,
        fields: &req.fields,
        domain: &req.domain,
        qualifiers: &req.qualifiers,
    };
    serde_json::to_value(&content).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}
