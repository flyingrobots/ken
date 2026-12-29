//! Canonical `ken.observed-values/v1` record schema, validation, and identity digest.
//!
//! Enables values-only equivalence comparisons excluding native evidence references
//! (`RFC 10 §4`). Preserves row order for [`OrderSemantics::Ordered`] and sorts rows
//! by canonical JCS row bytes for [`OrderSemantics::UnorderedBag`].

use std::collections::BTreeSet;

use ken_canon::{MAX_SAFE_INT, canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::error::EvidenceError;
use crate::evidence::limits::{
    EvidenceLimits, SortWorkBudget, check_count_limit, precheck_json_bounds,
};
use crate::evidence::subject::{
    OperationalMetadata, RecordSignature, validate_digest_hex, validate_identifier,
    validate_metadata, validate_numeric_profile_id, validate_optional_currency,
    validate_optional_identifier, validate_signatures, verify_optional_self_digest,
};
use crate::evidence::value::CanonicalValue;
use crate::ir::SemanticType;
use crate::typecheck::TemporalRole;

/// Format tag and digest domain for canonical observed-values records.
pub const OBSERVED_VALUES_DOMAIN: &str = "ken.observed-values/v1";

/// Declared output ordering semantics for [`ObservedValues`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderSemantics {
    /// Declared row order is semantically significant and preserved.
    Ordered,
    /// Rows form an unordered bag and are sorted by canonical row bytes before hashing.
    UnorderedBag,
}

/// Typed output column descriptor inside [`ObservedValues::schema`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedColumn {
    /// Output column name (unique across `schema`; column order is preserved).
    pub name: String,
    /// Declared semantic type of values in this column.
    pub semantic_type: SemanticType,
    /// Whether `NULL` is permitted in this column.
    pub nullable: bool,
    /// Optional physical or logical unit.
    pub unit: Option<String>,
    /// Optional 3-letter uppercase ISO-4217 currency code.
    pub currency: Option<String>,
    /// Optional temporal role (`EVENT_TIME` or `OBSERVATION_TIME`).
    pub temporal_role: Option<TemporalRole>,
}

/// A single observed value row with explicit positive bag multiplicity and zero evidence references.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedRow {
    /// Ordered column values matching [`ObservedValues::schema`].
    pub values: Vec<CanonicalValue>,
    /// Positive bag multiplicity (`1..=MAX_SAFE_INT`).
    pub multiplicity: u64,
}

/// Canonical `ken.observed-values/v1` record hashing typed output values and multiplicity
/// without evidence references (`RFC 10 §4`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedValues {
    /// Format tag (must equal [`OBSERVED_VALUES_DOMAIN`]).
    pub format: String,
    /// Ordered output schema (non-empty, unique column names).
    pub schema: Vec<ObservedColumn>,
    /// Ordering semantics (`ordered` vs `unorderedBag`).
    pub order_semantics: OrderSemantics,
    /// Ratified numeric profile identifier.
    pub numeric_profile_id: String,
    /// Lowercase 64-hex SHA-256 digest of the numeric profile semantics.
    pub numeric_profile_digest: String,
    /// Execution semantic profile identifier.
    pub execution_profile: String,
    /// Observed value rows (order preserved if `Ordered`, sorted by canonical row bytes if `UnorderedBag`).
    pub rows: Vec<ObservedRow>,
    /// Optional self-digest (excluded from canonical digest; verified when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_values_digest: Option<String>,
    /// Optional signature envelopes (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<RecordSignature>,
    /// Optional operational metadata (excluded from canonical digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OperationalMetadata>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalObservedValuesPayload<'a> {
    format: &'a str,
    schema: &'a [ObservedColumn],
    order_semantics: OrderSemantics,
    numeric_profile_id: &'a str,
    numeric_profile_digest: &'a str,
    execution_profile: &'a str,
    rows: &'a [ObservedRow],
}

/// Strictly decodes and validates a `ken.observed-values/v1` JSON document using default limits.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, type, or self-digest failure.
pub fn decode_observed_values_json(input: &str) -> Result<ObservedValues, EvidenceError> {
    decode_observed_values_json_with_limits(input, &EvidenceLimits::DEFAULT)
}

/// Strictly decodes and validates a `ken.observed-values/v1` JSON document under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] on any lexical, structural, limit, type, or self-digest failure.
pub fn decode_observed_values_json_with_limits(
    input: &str,
    limits: &EvidenceLimits,
) -> Result<ObservedValues, EvidenceError> {
    precheck_json_bounds(input, limits)?;
    let value = decode_strict_json(input.as_bytes())?;
    let obs: ObservedValues = serde_json::from_value(value)
        .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
    normalize_and_validate_observed_values(&obs, limits)
}

/// Validates an [`ObservedValues`] record under `limits`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if any schema, value, multiplicity, limit, or self-digest check fails.
pub fn validate_observed_values(
    observed: &ObservedValues,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    let _ = normalize_and_validate_observed_values(observed, limits)?;
    Ok(())
}

/// Returns the canonical RFC 8785 JCS JSON string of `observed` excluding
/// `observedValuesDigest`, `signatures`, and `metadata`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or JCS serialization fails.
pub fn canonical_observed_values_json(observed: &ObservedValues) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_observed_values(observed, &EvidenceLimits::DEFAULT)?;
    let value = observed_payload_json_value(&normalized)?;
    let bytes = canonicalize_value_jcs(&value)?;
    String::from_utf8(bytes).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}

/// Computes the canonical `ken.observed-values/v1` SHA-256 hex digest of `observed`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if validation or canonical JCS framing fails.
pub fn observed_values_digest_hex(observed: &ObservedValues) -> Result<String, EvidenceError> {
    let normalized = normalize_and_validate_observed_values(observed, &EvidenceLimits::DEFAULT)?;
    let value = observed_payload_json_value(&normalized)?;
    Ok(domain_digest_hex(OBSERVED_VALUES_DOMAIN, &value)?)
}

fn normalize_and_validate_observed_values(
    obs: &ObservedValues,
    limits: &EvidenceLimits,
) -> Result<ObservedValues, EvidenceError> {
    if obs.format != OBSERVED_VALUES_DOMAIN {
        return Err(EvidenceError::UnsupportedFormat {
            found: obs.format.clone(),
            expected: OBSERVED_VALUES_DOMAIN,
        });
    }
    let mut budget = SortWorkBudget::new(limits.max_sort_work);

    validate_schema(&obs.schema, limits)?;
    validate_numeric_profile_id(&obs.numeric_profile_id, "$.numericProfileId")?;
    validate_digest_hex(&obs.numeric_profile_digest, "$.numericProfileDigest")?;
    validate_identifier(&obs.execution_profile, "$.executionProfile", limits)?;

    let rows = canonicalize_rows(
        &obs.rows,
        &obs.schema,
        obs.order_semantics,
        limits,
        &mut budget,
    )?;

    validate_signatures(&obs.signatures, "$.signatures", limits)?;
    validate_metadata(obs.metadata.as_ref(), "$.metadata", limits)?;

    let normalized = ObservedValues {
        format: obs.format.clone(),
        schema: obs.schema.clone(),
        order_semantics: obs.order_semantics,
        numeric_profile_id: obs.numeric_profile_id.clone(),
        numeric_profile_digest: obs.numeric_profile_digest.clone(),
        execution_profile: obs.execution_profile.clone(),
        rows,
        observed_values_digest: obs.observed_values_digest.clone(),
        signatures: obs.signatures.clone(),
        metadata: obs.metadata.clone(),
    };

    let value = observed_payload_json_value(&normalized)?;
    let expected = domain_digest_hex(OBSERVED_VALUES_DOMAIN, &value)?;
    verify_optional_self_digest(
        obs.observed_values_digest.as_deref(),
        &expected,
        "$.observedValuesDigest",
    )?;
    Ok(normalized)
}

fn validate_schema(
    schema: &[ObservedColumn],
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    if schema.is_empty() {
        return Err(EvidenceError::EmptyIdentifier {
            context: "$.schema".to_owned(),
        });
    }
    check_count_limit(
        "maxFieldsPerRecord",
        "$.schema",
        schema.len(),
        limits.max_fields_per_record,
    )?;
    let mut seen = BTreeSet::new();
    for (idx, col) in schema.iter().enumerate() {
        let path = format!("$.schema[{idx}]");
        validate_identifier(&col.name, &format!("{path}.name"), limits)?;
        validate_optional_identifier(col.unit.as_deref(), &format!("{path}.unit"), limits)?;
        validate_optional_currency(col.currency.as_deref(), &format!("{path}.currency"))?;
        if !seen.insert(col.name.as_str()) {
            return Err(EvidenceError::DuplicateId {
                kind: "columnName",
                id: col.name.clone(),
                context: "$.schema".to_owned(),
            });
        }
    }
    Ok(())
}

fn canonicalize_rows(
    rows: &[ObservedRow],
    schema: &[ObservedColumn],
    order_semantics: OrderSemantics,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<Vec<ObservedRow>, EvidenceError> {
    check_count_limit(
        "maxObservedRows",
        "$.rows",
        rows.len(),
        limits.max_observed_rows,
    )?;
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
    let mut normalized_rows = Vec::with_capacity(rows.len());
    for (r_idx, row) in rows.iter().enumerate() {
        if row.values.len() != schema.len() {
            return Err(EvidenceError::InvalidRowArity {
                row_index: r_idx,
                found: row.values.len(),
                expected: schema.len(),
            });
        }
        if row.multiplicity == 0 || row.multiplicity > max_safe {
            return Err(EvidenceError::InvalidMultiplicity {
                row_index: r_idx,
                multiplicity: row.multiplicity,
            });
        }
        let mut norm_vals = Vec::with_capacity(row.values.len());
        for (c_idx, (val, col)) in row.values.iter().zip(schema.iter()).enumerate() {
            let ctx = format!("$.rows[{r_idx}].values[{c_idx}]");
            val.validate_against_schema(col.semantic_type, col.nullable, &ctx)?;
            norm_vals.push(normalize_canonical_value(val));
        }
        normalized_rows.push(ObservedRow {
            values: norm_vals,
            multiplicity: row.multiplicity,
        });
    }

    if order_semantics == OrderSemantics::UnorderedBag {
        budget.charge(normalized_rows.len(), "$.rows")?;
        let mut seen_values: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut keyed: Vec<(Vec<u8>, ObservedRow)> = Vec::with_capacity(normalized_rows.len());
        for row in normalized_rows {
            let values_val = serde_json::to_value(&row.values)
                .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
            let values_jcs = canonicalize_value_jcs(&values_val)?;
            if !seen_values.insert(values_jcs.clone()) {
                let id = String::from_utf8(values_jcs)
                    .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
                return Err(EvidenceError::DuplicateId {
                    kind: "observedRowValues",
                    id,
                    context: "$.rows".to_owned(),
                });
            }
            let val = serde_json::to_value(&row)
                .map_err(|err| EvidenceError::InvalidShape(err.to_string()))?;
            let bytes = canonicalize_value_jcs(&val)?;
            keyed.push((bytes, row));
        }
        keyed.sort_by(|(a, _), (b, _)| a.cmp(b));
        return Ok(keyed.into_iter().map(|(_, r)| r).collect());
    }

    Ok(normalized_rows)
}

fn normalize_canonical_value(val: &CanonicalValue) -> CanonicalValue {
    match val {
        CanonicalValue::Binary64Finite(f) if *f == 0.0 => CanonicalValue::Binary64Finite(0.0),
        other => other.clone(),
    }
}

fn observed_payload_json_value(obs: &ObservedValues) -> Result<Value, EvidenceError> {
    let payload = CanonicalObservedValuesPayload {
        format: &obs.format,
        schema: &obs.schema,
        order_semantics: obs.order_semantics,
        numeric_profile_id: &obs.numeric_profile_id,
        numeric_profile_digest: &obs.numeric_profile_digest,
        execution_profile: &obs.execution_profile,
        rows: &obs.rows,
    };
    serde_json::to_value(&payload).map_err(|err| EvidenceError::InvalidShape(err.to_string()))
}
