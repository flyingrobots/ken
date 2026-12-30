//! Shared semantic subject, typed field references, population domains,
//! operational metadata, and canonical named-set helpers for RFC 10 records.

use std::collections::BTreeSet;

use ken_canon::{MAX_SAFE_INT, canonicalize_value_jcs};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};
use serde::{Deserialize, Serialize};

use crate::evidence::error::EvidenceError;
use crate::evidence::limits::{EvidenceLimits, SortWorkBudget, check_count_limit};
use crate::evidence::value::CanonicalValue;
use crate::ir::SemanticType;
use crate::typecheck::TemporalRole;

/// Non-semantic operational metadata attached to an RFC 10 record.
///
/// Explicitly excluded from canonical digest computation so machine-specific
/// timestamps, hosts, invocation IDs, or timings never alter record identity.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperationalMetadata {
    /// Optional invocation correlation identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    /// Optional ISO-8601 generation timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<String>,
    /// Optional host or worker identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_host: Option<String>,
    /// Optional elapsed duration in milliseconds (`<= MAX_SAFE_INT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// Optional operator or diagnostic notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Cryptographic signature envelope attached to an RFC 10 record.
///
/// Excluded from the record's canonical semantic digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordSignature {
    /// Signing key identifier.
    pub key_id: String,
    /// Signature algorithm identifier (e.g. `"ed25519"`).
    pub algorithm: String,
    /// Encoded signature bytes (e.g. base64url or hex).
    pub signature: String,
}

/// Complete semantic subject bound by RFC 10 footprints, manifests, and witnesses.
///
/// Altering any field changes the canonical identity of the enclosing record (`EF04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceSubject {
    /// History provider kind (e.g. `"parley-vous"`).
    pub provider_kind: String,
    /// Provider namespace or tenant isolation scope.
    pub namespace: String,
    /// Lowercase 64-hex SHA-256 digest of the native provider cut.
    pub native_cut_digest: String,
    /// Historical resolution rule version identifier.
    pub resolver_version: String,
    /// Lowercase 64-hex SHA-256 digest of the base `wesley-data-catalog/v2`.
    pub catalog_digest: String,
    /// Optional lowercase 64-hex SHA-256 digest of the `ken.evidence-catalog/v1` companion.
    pub evidence_catalog_digest: Option<String>,
    /// Ratified numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile_id: String,
    /// Lowercase 64-hex SHA-256 digest of the numeric profile semantics.
    pub numeric_profile_digest: String,
    /// Execution semantic profile identifier (e.g. `"ken.exec/v1"`).
    pub execution_profile: String,
    /// Lowercase 64-hex SHA-256 digest binding the population/authorization scope.
    pub scope_digest: String,
}

/// Typed field reference included in a requirement or segment field set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TypedFieldRef {
    /// Resolved catalog field identifier (UTF-8 sort key in named sets).
    pub field_id: String,
    /// Declared semantic value type.
    pub semantic_type: SemanticType,
    /// Optional physical or logical unit.
    pub unit: Option<String>,
    /// Optional 3-letter uppercase ISO-4217 currency code.
    pub currency: Option<String>,
    /// Optional temporal role (`EVENT_TIME` or `OBSERVATION_TIME`).
    pub temporal_role: Option<TemporalRole>,
}

/// Declared temporal axis on a coverage segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemporalAxis {
    /// Temporal field identifier.
    pub field_id: String,
    /// Temporal role (`EVENT_TIME` or `OBSERVATION_TIME`).
    pub temporal_role: TemporalRole,
}

/// Equality constraint `fieldId = value` inside a [`PopulationDomain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldEquality {
    /// Target field identifier (UTF-8 sort key in `equalities`).
    pub field_id: String,
    /// Exact canonical scalar value.
    pub value: CanonicalValue,
}

/// Finite key-set membership constraint `fieldId IN values` inside a [`PopulationDomain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldKeySet {
    /// Target field identifier (UTF-8 sort key in `keySets`).
    pub field_id: String,
    /// Non-empty set of unique canonical values (sorted by canonical JCS bytes).
    pub values: Vec<CanonicalValue>,
}

/// Half-open interval constraint `[lowerInclusive, upperExclusive)` inside a [`PopulationDomain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldInterval {
    /// Target field identifier (UTF-8 sort key in `intervals`).
    pub field_id: String,
    /// Optional inclusive lower bound (must not be `Null`).
    pub lower_inclusive: Option<CanonicalValue>,
    /// Optional exclusive upper bound (must not be `Null`).
    pub upper_exclusive: Option<CanonicalValue>,
}

/// Explicit nullness constraint kind for a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NullConstraintKind {
    /// Field must be `NULL`.
    IsNull,
    /// Field must be `NOT NULL`.
    IsNotNull,
}

/// Typed NULL constraint inside a [`PopulationDomain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldNullConstraint {
    /// Target field identifier (UTF-8 sort key in `nullConstraints`).
    pub field_id: String,
    /// Required nullness condition.
    pub constraint: NullConstraintKind,
}

/// Normalized logical population domain over a relation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PopulationDomain {
    /// Canonical named set of field equality constraints (sorted by UTF-8 `fieldId`).
    pub equalities: Vec<FieldEquality>,
    /// Canonical named set of finite key-set constraints (sorted by UTF-8 `fieldId`).
    pub key_sets: Vec<FieldKeySet>,
    /// Canonical named set of half-open interval constraints (sorted by UTF-8 `fieldId`).
    pub intervals: Vec<FieldInterval>,
    /// Canonical named set of explicit NULL constraints (sorted by UTF-8 `fieldId`).
    pub null_constraints: Vec<FieldNullConstraint>,
    /// Optional temporal role pinned for temporal predicates.
    pub temporal_role: Option<TemporalRole>,
    /// When `true`, demands the full unrestricted input (all constraint arrays must be empty).
    pub unrestricted: bool,
}

/// Completeness claim or requirement kind defined by RFC 10.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum CompletenessKind {
    /// Complete rows over a normalized predicate/interval domain.
    CompleteRange,
    /// Complete rows over the entire relation at the bound cut.
    CompleteRelation,
    /// Complete rows for every key in a finite demanded key set.
    CompleteKeySet,
    /// Complete non-overlapping exact sufficient statistics (partial sums/counts).
    SufficientStatistics,
    /// Resolution history (considered, winning, excluded, retracted, tombstoned assertions).
    ResolutionHistory,
    /// Closed empty range establishing absence of qualifying rows.
    EmptyCompleteRange,
}

/// Requested analytical operation covered by an [`crate::evidence::EvidenceFootprint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OperationKind {
    /// Ordinary logical query execution.
    Query,
    /// Provenance and resolution explanation (`WHY`).
    Why,
    /// Ordered before/after comparison (`EXPLAIN DELTA`).
    ExplainDelta,
    /// Hypothetical source assertion retraction rehearsal.
    SourceRehearsal,
    /// Bounded opt-in equijoin (`data-query-ir/v2`).
    Join,
}

/// Independently identifiable observation demanded by an operation (`ADR 0001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ObservationKind {
    /// Logical result row values.
    Values,
    /// Exact bag row multiplicity.
    RowMultiplicity,
    /// Deterministic output row ordering.
    RowOrder,
    /// Native evidence lineage references.
    Lineage,
    /// Per-grain delta attribution.
    PerGrainExplanation,
    /// Underlying historical assertion resolution trace.
    ResolutionHistory,
}

impl ObservationKind {
    /// Returns the canonical wire string used for UTF-8 named-set ordering.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Values => "values",
            Self::RowMultiplicity => "rowMultiplicity",
            Self::RowOrder => "rowOrder",
            Self::Lineage => "lineage",
            Self::PerGrainExplanation => "perGrainExplanation",
            Self::ResolutionHistory => "resolutionHistory",
        }
    }
}

/// Validates a non-empty identifier without NUL bytes and within `max_identifier_bytes`.
pub(crate) fn validate_identifier(
    value: &str,
    context: &str,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    if value.trim().is_empty() || value.as_bytes().contains(&0) {
        return Err(EvidenceError::EmptyIdentifier {
            context: context.to_owned(),
        });
    }
    check_count_limit(
        "maxIdentifierBytes",
        context,
        value.len(),
        limits.max_identifier_bytes,
    )
}

/// Validates an optional non-empty string field.
pub(crate) fn validate_optional_identifier(
    value: Option<&str>,
    context: &str,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    if let Some(v) = value {
        validate_identifier(v, context, limits)?;
    }
    Ok(())
}

/// Validates a lowercase 64-character ASCII hex SHA-256 digest string.
pub(crate) fn validate_digest_hex(value: &str, context: &str) -> Result<(), EvidenceError> {
    let valid = value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid {
        return Err(EvidenceError::InvalidDigestHex {
            context: context.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(())
}

/// Validates an optional lowercase 64-character hex SHA-256 digest string.
pub(crate) fn validate_optional_digest_hex(
    value: Option<&str>,
    context: &str,
) -> Result<(), EvidenceError> {
    if let Some(v) = value {
        validate_digest_hex(v, context)?;
    }
    Ok(())
}

/// Validates a ratified KEN numeric profile identifier.
pub(crate) fn validate_numeric_profile_id(
    profile_id: &str,
    context: &str,
) -> Result<(), EvidenceError> {
    if profile_id != EXACT_PROFILE_ID && profile_id != KEN_BINARY64_PROFILE_ID {
        return Err(EvidenceError::UnsupportedNumericProfile {
            context: context.to_owned(),
            found: profile_id.to_owned(),
        });
    }
    Ok(())
}

/// Validates an optional 3-letter uppercase ASCII ISO-4217 currency code.
pub(crate) fn validate_optional_currency(
    currency: Option<&str>,
    context: &str,
) -> Result<(), EvidenceError> {
    if let Some(code) = currency {
        let valid = code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase());
        if !valid {
            return Err(EvidenceError::InvalidCurrency {
                context: context.to_owned(),
                currency: code.to_owned(),
            });
        }
    }
    Ok(())
}

/// Validates a `u64` integer against IEEE-754 `MAX_SAFE_INT` (`2^53 - 1`).
pub(crate) fn validate_safe_u64(value: u64, context: &str) -> Result<(), EvidenceError> {
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    if value > max_safe {
        return Err(EvidenceError::InvalidValue {
            context: context.to_owned(),
            reason: format!("integer {value} exceeds MAX_SAFE_INT ({MAX_SAFE_INT})"),
        });
    }
    Ok(())
}

/// Validates optional operational metadata without including it in canonical output.
pub(crate) fn validate_metadata(
    metadata: Option<&OperationalMetadata>,
    context: &str,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    let Some(meta) = metadata else {
        return Ok(());
    };
    validate_optional_identifier(
        meta.invocation_id.as_deref(),
        &format!("{context}.invocationId"),
        limits,
    )?;
    validate_optional_identifier(
        meta.generated_at.as_deref(),
        &format!("{context}.generatedAt"),
        limits,
    )?;
    validate_optional_identifier(
        meta.producer_host.as_deref(),
        &format!("{context}.producerHost"),
        limits,
    )?;
    if let Some(elapsed) = meta.elapsed_ms {
        validate_safe_u64(elapsed, &format!("{context}.elapsedMs"))?;
    }
    if let Some(notes) = &meta.notes
        && notes.as_bytes().contains(&0)
    {
        return Err(EvidenceError::InvalidValue {
            context: format!("{context}.notes"),
            reason: "notes must not contain NUL".to_owned(),
        });
    }
    Ok(())
}

/// Validates signature envelopes without including them in canonical output.
pub(crate) fn validate_signatures(
    signatures: &[RecordSignature],
    context: &str,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    for (idx, sig) in signatures.iter().enumerate() {
        let base = format!("{context}[{idx}]");
        validate_identifier(&sig.key_id, &format!("{base}.keyId"), limits)?;
        validate_identifier(&sig.algorithm, &format!("{base}.algorithm"), limits)?;
        validate_identifier(&sig.signature, &format!("{base}.signature"), limits)?;
    }
    Ok(())
}

/// Validates an [`EvidenceSubject`].
pub(crate) fn validate_subject(
    subject: &EvidenceSubject,
    context: &str,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    validate_identifier(
        &subject.provider_kind,
        &format!("{context}.providerKind"),
        limits,
    )?;
    validate_identifier(&subject.namespace, &format!("{context}.namespace"), limits)?;
    validate_digest_hex(
        &subject.native_cut_digest,
        &format!("{context}.nativeCutDigest"),
    )?;
    validate_identifier(
        &subject.resolver_version,
        &format!("{context}.resolverVersion"),
        limits,
    )?;
    validate_digest_hex(&subject.catalog_digest, &format!("{context}.catalogDigest"))?;
    validate_optional_digest_hex(
        subject.evidence_catalog_digest.as_deref(),
        &format!("{context}.evidenceCatalogDigest"),
    )?;
    validate_numeric_profile_id(
        &subject.numeric_profile_id,
        &format!("{context}.numericProfileId"),
    )?;
    validate_digest_hex(
        &subject.numeric_profile_digest,
        &format!("{context}.numericProfileDigest"),
    )?;
    validate_identifier(
        &subject.execution_profile,
        &format!("{context}.executionProfile"),
        limits,
    )?;
    validate_digest_hex(&subject.scope_digest, &format!("{context}.scopeDigest"))?;
    Ok(())
}

/// Validates an ordered list of unique non-empty identifiers (e.g. `grain`, `tieFields`).
pub(crate) fn validate_ordered_unique_ids(
    ids: &[String],
    kind: &'static str,
    context: &str,
    require_non_empty: bool,
    max_len: usize,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    if require_non_empty && ids.is_empty() {
        return Err(EvidenceError::EmptyIdentifier {
            context: context.to_owned(),
        });
    }
    check_count_limit("maxFieldsPerRecord", context, ids.len(), max_len)?;
    let mut seen = BTreeSet::new();
    for (idx, id) in ids.iter().enumerate() {
        validate_identifier(id, &format!("{context}[{idx}]"), limits)?;
        if !seen.insert(id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind,
                id: id.clone(),
                context: context.to_owned(),
            });
        }
    }
    Ok(())
}

/// Validates and sorts a canonical named set of [`TypedFieldRef`] entries by UTF-8 `fieldId`.
pub(crate) fn canonicalize_field_refs(
    fields: &[TypedFieldRef],
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<TypedFieldRef>, EvidenceError> {
    if fields.is_empty() {
        return Err(EvidenceError::EmptyIdentifier {
            context: context.to_owned(),
        });
    }
    check_count_limit(
        "maxFieldsPerRecord",
        context,
        fields.len(),
        limits.max_fields_per_record,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(fields.len());
    for (idx, f) in fields.iter().enumerate() {
        let path = format!("{context}[{idx}]");
        validate_identifier(&f.field_id, &format!("{path}.fieldId"), limits)?;
        validate_optional_identifier(f.unit.as_deref(), &format!("{path}.unit"), limits)?;
        validate_optional_currency(f.currency.as_deref(), &format!("{path}.currency"))?;
        if !seen.insert(f.field_id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "fieldId",
                id: f.field_id.clone(),
                context: context.to_owned(),
            });
        }
        out.push(f.clone());
    }
    sort_named_set(&mut out, |f| f.field_id.as_str(), context, budget)?;
    Ok(out)
}

/// Validates and canonicalizes a [`PopulationDomain`].
pub(crate) fn canonicalize_domain(
    domain: &PopulationDomain,
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<PopulationDomain, EvidenceError> {
    if domain.unrestricted
        && (!domain.equalities.is_empty()
            || !domain.key_sets.is_empty()
            || !domain.intervals.is_empty()
            || !domain.null_constraints.is_empty())
    {
        return Err(EvidenceError::InvalidDomain {
            context: context.to_owned(),
            reason: "unrestricted domain must not also declare predicates",
        });
    }

    let equalities = canonicalize_equalities(
        &domain.equalities,
        &format!("{context}.equalities"),
        limits,
        budget,
    )?;
    let key_sets = canonicalize_key_sets(
        &domain.key_sets,
        &format!("{context}.keySets"),
        limits,
        budget,
    )?;
    let intervals = canonicalize_intervals(
        &domain.intervals,
        &format!("{context}.intervals"),
        limits,
        budget,
    )?;
    let null_constraints = canonicalize_null_constraints(
        &domain.null_constraints,
        &format!("{context}.nullConstraints"),
        limits,
        budget,
    )?;

    Ok(PopulationDomain {
        equalities,
        key_sets,
        intervals,
        null_constraints,
        temporal_role: domain.temporal_role,
        unrestricted: domain.unrestricted,
    })
}

fn canonicalize_equalities(
    items: &[FieldEquality],
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<FieldEquality>, EvidenceError> {
    check_count_limit(
        "maxFieldsPerRecord",
        context,
        items.len(),
        limits.max_fields_per_record,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let path = format!("{context}[{idx}]");
        validate_identifier(&item.field_id, &format!("{path}.fieldId"), limits)?;
        let _ = item.value.to_wire_json(&format!("{path}.value"))?;
        if !seen.insert(item.field_id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "fieldId",
                id: item.field_id.clone(),
                context: context.to_owned(),
            });
        }
        out.push(item.clone());
    }
    sort_named_set(&mut out, |e| e.field_id.as_str(), context, budget)?;
    Ok(out)
}

fn canonicalize_key_sets(
    items: &[FieldKeySet],
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<FieldKeySet>, EvidenceError> {
    check_count_limit(
        "maxFieldsPerRecord",
        context,
        items.len(),
        limits.max_fields_per_record,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let path = format!("{context}[{idx}]");
        validate_identifier(&item.field_id, &format!("{path}.fieldId"), limits)?;
        if !seen.insert(item.field_id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "fieldId",
                id: item.field_id.clone(),
                context: context.to_owned(),
            });
        }
        if item.values.is_empty() {
            return Err(EvidenceError::InvalidDomain {
                context: path,
                reason: "keySet values must not be empty",
            });
        }
        check_count_limit(
            "maxKeySetMembers",
            &path,
            item.values.len(),
            limits.max_key_set_members,
        )?;
        let sorted_vals = canonicalize_value_set(&item.values, &format!("{path}.values"), budget)?;
        out.push(FieldKeySet {
            field_id: item.field_id.clone(),
            values: sorted_vals,
        });
    }
    sort_named_set(&mut out, |k| k.field_id.as_str(), context, budget)?;
    Ok(out)
}

fn canonicalize_value_set(
    values: &[CanonicalValue],
    context: &str,
    budget: &mut SortWorkBudget,
) -> Result<Vec<CanonicalValue>, EvidenceError> {
    budget.charge(values.len(), context)?;
    let mut keyed: Vec<(Vec<u8>, CanonicalValue)> = Vec::with_capacity(values.len());
    let mut seen = BTreeSet::new();
    for (idx, val) in values.iter().enumerate() {
        let bytes = val.canonical_jcs_bytes(&format!("{context}[{idx}]"))?;
        if !seen.insert(bytes.clone()) {
            let rendered = String::from_utf8_lossy(&bytes).into_owned();
            return Err(EvidenceError::DuplicateId {
                kind: "keySetValue",
                id: rendered,
                context: context.to_owned(),
            });
        }
        keyed.push((bytes, val.clone()));
    }
    keyed.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(keyed.into_iter().map(|(_, v)| v).collect())
}

fn canonicalize_intervals(
    items: &[FieldInterval],
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<FieldInterval>, EvidenceError> {
    check_count_limit(
        "maxFieldsPerRecord",
        context,
        items.len(),
        limits.max_fields_per_record,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let path = format!("{context}[{idx}]");
        validate_identifier(&item.field_id, &format!("{path}.fieldId"), limits)?;
        if !seen.insert(item.field_id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "fieldId",
                id: item.field_id.clone(),
                context: context.to_owned(),
            });
        }
        if item.lower_inclusive.is_none() && item.upper_exclusive.is_none() {
            return Err(EvidenceError::InvalidDomain {
                context: path,
                reason: "interval must declare lowerInclusive or upperExclusive",
            });
        }
        validate_interval_bound(
            item.lower_inclusive.as_ref(),
            &format!("{path}.lowerInclusive"),
        )?;
        validate_interval_bound(
            item.upper_exclusive.as_ref(),
            &format!("{path}.upperExclusive"),
        )?;
        out.push(item.clone());
    }
    sort_named_set(&mut out, |i| i.field_id.as_str(), context, budget)?;
    Ok(out)
}

fn validate_interval_bound(
    bound: Option<&CanonicalValue>,
    context: &str,
) -> Result<(), EvidenceError> {
    let Some(val) = bound else {
        return Ok(());
    };
    if matches!(val, CanonicalValue::Null) {
        return Err(EvidenceError::InvalidDomain {
            context: context.to_owned(),
            reason: "interval bound must not be NULL; use nullConstraints",
        });
    }
    let _ = val.to_wire_json(context)?;
    Ok(())
}

fn canonicalize_null_constraints(
    items: &[FieldNullConstraint],
    context: &str,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<FieldNullConstraint>, EvidenceError> {
    check_count_limit(
        "maxFieldsPerRecord",
        context,
        items.len(),
        limits.max_fields_per_record,
    )?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let path = format!("{context}[{idx}]");
        validate_identifier(&item.field_id, &format!("{path}.fieldId"), limits)?;
        if !seen.insert(item.field_id.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "fieldId",
                id: item.field_id.clone(),
                context: context.to_owned(),
            });
        }
        out.push(item.clone());
    }
    sort_named_set(&mut out, |n| n.field_id.as_str(), context, budget)?;
    Ok(out)
}

/// Sorts a canonical named set by UTF-8 identifier bytes, then canonical JCS bytes,
/// charging `budget` before sorting.
pub(crate) fn sort_named_set<T, F>(
    items: &mut Vec<T>,
    id_of: F,
    context: &str,
    budget: &mut SortWorkBudget,
) -> Result<(), EvidenceError>
where
    T: Serialize,
    F: Fn(&T) -> &str,
{
    budget.charge(items.len(), context)?;
    let mut keyed: Vec<(Vec<u8>, Vec<u8>, T)> = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        let id_bytes = id_of(&item).as_bytes().to_vec();
        let val = serde_json::to_value(&item)
            .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
        let jcs = canonicalize_value_jcs(&val)?;
        keyed.push((id_bytes, jcs, item));
    }
    keyed.sort_by(|(id_a, jcs_a, _), (id_b, jcs_b, _)| {
        id_a.cmp(id_b).then_with(|| jcs_a.cmp(jcs_b))
    });
    items.extend(keyed.into_iter().map(|(_, _, item)| item));
    Ok(())
}

/// Validates and sorts a canonical set of unique digest strings by UTF-8 byte order.
pub(crate) fn canonicalize_digest_set(
    digests: &[String],
    kind: &'static str,
    context: &str,
    require_non_empty: bool,
    max_len: usize,
    budget: &mut SortWorkBudget,
) -> Result<Vec<String>, EvidenceError> {
    if require_non_empty && digests.is_empty() {
        return Err(EvidenceError::EmptyIdentifier {
            context: context.to_owned(),
        });
    }
    check_count_limit("maxProofSteps", context, digests.len(), max_len)?;
    budget.charge(digests.len(), context)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(digests.len());
    for (idx, d) in digests.iter().enumerate() {
        validate_digest_hex(d, &format!("{context}[{idx}]"))?;
        if !seen.insert(d.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind,
                id: d.clone(),
                context: context.to_owned(),
            });
        }
        out.push(d.clone());
    }
    out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(out)
}

/// Verifies an optional self-digest field against the freshly computed canonical digest.
pub(crate) fn verify_optional_self_digest(
    claimed: Option<&str>,
    expected: &str,
    context: &str,
) -> Result<(), EvidenceError> {
    if let Some(c) = claimed {
        validate_digest_hex(c, context)?;
        if c != expected {
            return Err(EvidenceError::SelfDigestMismatch {
                context: context.to_owned(),
                claimed: c.to_owned(),
                expected: expected.to_owned(),
            });
        }
    }
    Ok(())
}
