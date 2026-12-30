//! Typed observation builder and values-vs-derivation comparator for `ken.observed-values/v1` (`F09`: `EF05`).
//!
//! This module owns:
//! - Building canonical, validated `ken.observed-values/v1` records ([`build_observed_values`])
//!   from executed [`Row`]s using an explicit typed [`ObservedColumn`] schema, [`OrderSemantics`],
//!   numeric profile digest, and execution profile — **explicitly excluding native evidence
//!   references**.
//! - Comparing two [`ObservedValues`] records ([`compare_observed_values`]) with exact first
//!   difference reporting.
//! - Comparing both `ken.observed-values/v1` (values-only) and `ken.derivation-result/v1` /
//!   [`DerivationReceipt`] (evidence-bound) side by side ([`compare_rows_values_and_derivation`],
//!   [`compare_receipts_values_and_derivation`]) so equal observed values are **never** confused
//!   with or advertised as identical source derivation receipts (`RFC 10 §4`, `EF05`).

use std::collections::BTreeMap;

use ken_canon::{ExactInt, ExactRational, MAX_SAFE_INT, canonicalize_value_jcs};
use ken_compiler::evidence::{
    CanonicalValue, EvidenceLimits, OBSERVED_VALUES_DOMAIN, ObservedColumn, ObservedRow,
    ObservedValues, OrderSemantics, observed_values_digest_hex, validate_observed_values,
};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex};

use crate::exec::{ExecError, Row, Value};
use crate::receipt::{DerivationReceipt, canonical_result_digest_hex, verify_derivation_receipt};

/// Exact first semantic difference observed between two [`ObservedValues`] records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedValueDiff {
    /// Output schemas disagreed (column names, types, nullability, units, currencies, or temporal roles).
    SchemaMismatch,
    /// Declared ordering semantics (`Ordered` vs `UnorderedBag`) disagreed.
    OrderSemanticsMismatch {
        /// Left record ordering semantics.
        left: OrderSemantics,
        /// Right record ordering semantics.
        right: OrderSemantics,
    },
    /// Ratified numeric profile ID or digest disagreed.
    NumericProfileMismatch {
        /// Left numeric profile identifier.
        left_profile_id: String,
        /// Right numeric profile identifier.
        right_profile_id: String,
    },
    /// Execution profile identifier disagreed.
    ExecutionProfileMismatch {
        /// Left execution profile identifier.
        left_profile: String,
        /// Right execution profile identifier.
        right_profile: String,
    },
    /// Number of canonical rows disagreed.
    RowCountMismatch {
        /// Left row count.
        left_rows: usize,
        /// Right row count.
        right_rows: usize,
    },
    /// Row values or bag multiplicity disagreed at `row_index`.
    RowMismatch {
        /// Zero-based index of the first differing canonical row.
        row_index: usize,
        /// Canonical JCS rendering of the left row.
        left_row_jcs: String,
        /// Canonical JCS rendering of the right row.
        right_row_jcs: String,
    },
}

/// Values-only comparison verdict over `ken.observed-values/v1` (excluding evidence references).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedValuesComparison {
    /// `true` iff both records share the exact same canonical `ken.observed-values/v1` digest.
    pub values_equal: bool,
    /// Lowercase 64-hex `ken.observed-values/v1` digest of the left observation.
    pub left_observed_values_digest: String,
    /// Lowercase 64-hex `ken.observed-values/v1` digest of the right observation.
    pub right_observed_values_digest: String,
    /// First semantic difference when `values_equal` is `false`.
    pub first_difference: Option<ObservedValueDiff>,
}

/// Explicit classification separating values-only equivalence from evidence/receipt equivalence.
///
/// Prevents equal values from ever being advertised as identical source receipts (`EF05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObservationEquivalenceClaim {
    /// Both `ken.observed-values/v1` and evidence-bound v1 result/derivation digests match.
    ValuesAndEvidenceEqual,
    /// `ken.observed-values/v1` matches, but evidence-bound v1 result or derivation digests differ.
    /// Does **not** claim identical source receipts or lineage.
    ValuesOnlyEqualDistinctEvidence,
    /// Typed observed values themselves differ.
    ValuesDiffer,
}

/// Combined values-only (`ken.observed-values/v1`) and evidence-bound (`ken.derivation-result/v1`)
/// comparison report (`F09`: `EF05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValuesAndDerivationComparison {
    /// Separate values-only comparison (`ken.observed-values/v1`, excluding evidence references).
    pub values_comparison: ObservedValuesComparison,
    /// Left v1 evidence-bound result digest (`ken.derivation-result/v1`).
    pub left_result_digest: String,
    /// Right v1 evidence-bound result digest (`ken.derivation-result/v1`).
    pub right_result_digest: String,
    /// `true` iff v1 evidence-bound result digests are identical.
    pub result_digests_equal: bool,
    /// `Some(bool)` when two full [`DerivationReceipt`]s were compared; `None` for row-only comparison.
    pub derivation_receipts_equal: Option<bool>,
    /// Explicit claim summary separating values-only equality from receipt/evidence equality.
    pub claim_summary: ObservationEquivalenceClaim,
}

/// Converts executed [`Row`]s into a validated canonical `ken.observed-values/v1` record
/// excluding native `evidence_refs` (`RFC 10 §4`, `EF05`).
///
/// - For [`OrderSemantics::Ordered`], preserves exact row order with `multiplicity = 1`.
/// - For [`OrderSemantics::UnorderedBag`], aggregates identical canonical row tuples into
///   positive bag multiplicities sorted by canonical JCS bytes.
///
/// # Errors
///
/// Returns [`ExecError`] if a profile is unrecognized, a required schema column is missing,
/// a value fails schema/finiteness checks, multiplicity exceeds `MAX_SAFE_INT`, or canonical
/// validation fails.
pub fn build_observed_values(
    rows: &[Row],
    schema: &[ObservedColumn],
    order_semantics: OrderSemantics,
    numeric_profile_id: &str,
    execution_profile: &str,
) -> Result<ObservedValues, ExecError> {
    let profile = parse_numeric_profile(numeric_profile_id)?;
    let numeric_profile_digest = profile_digest_hex(profile)?;
    let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);

    let canonical_rows = match order_semantics {
        OrderSemantics::Ordered => {
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let values = extract_canonical_row_values(row, schema)?;
                out.push(ObservedRow {
                    values,
                    multiplicity: 1,
                });
            }
            out
        }
        OrderSemantics::UnorderedBag => {
            let mut counts: BTreeMap<Vec<u8>, (Vec<CanonicalValue>, u64)> = BTreeMap::new();
            for row in rows {
                let values = extract_canonical_row_values(row, schema)?;
                let json_val =
                    serde_json::to_value(&values).map_err(|err| ExecError::TypeMismatch {
                        detail: format!("failed to serialize observed row values: {err}"),
                    })?;
                let jcs_key = canonicalize_value_jcs(&json_val)?;
                if let Some((_, mult)) = counts.get_mut(&jcs_key) {
                    let next = mult.checked_add(1).ok_or_else(|| ExecError::TypeMismatch {
                        detail: "observed row multiplicity overflowed u64".to_owned(),
                    })?;
                    if next > max_safe {
                        return Err(ExecError::TypeMismatch {
                            detail: format!(
                                "observed row multiplicity {next} exceeds MAX_SAFE_INT ({MAX_SAFE_INT})"
                            ),
                        });
                    }
                    *mult = next;
                } else {
                    counts.insert(jcs_key, (values, 1));
                }
            }
            counts
                .into_values()
                .map(|(values, multiplicity)| ObservedRow {
                    values,
                    multiplicity,
                })
                .collect()
        }
    };

    let mut observed = ObservedValues {
        format: OBSERVED_VALUES_DOMAIN.to_owned(),
        schema: schema.to_vec(),
        order_semantics,
        numeric_profile_id: profile.id().to_owned(),
        numeric_profile_digest,
        execution_profile: execution_profile.to_owned(),
        rows: canonical_rows,
        observed_values_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    let digest = observed_values_digest_hex(&observed).map_err(|err| ExecError::TypeMismatch {
        detail: format!("ken.observed-values/v1 validation failed: {err}"),
    })?;
    observed.observed_values_digest = Some(digest);
    validate_observed_values(&observed, &EvidenceLimits::DEFAULT).map_err(|err| {
        ExecError::TypeMismatch {
            detail: format!("ken.observed-values/v1 validation failed: {err}"),
        }
    })?;
    Ok(observed)
}

/// Compares two validated `ken.observed-values/v1` records, verifying both canonical digests
/// and returning the exact first semantic difference if they disagree (`EF05`).
///
/// # Errors
///
/// Returns [`ExecError`] if either record fails `ken.observed-values/v1` validation.
pub fn compare_observed_values(
    left: &ObservedValues,
    right: &ObservedValues,
) -> Result<ObservedValuesComparison, ExecError> {
    validate_observed_values(left, &EvidenceLimits::DEFAULT).map_err(|err| {
        ExecError::TypeMismatch {
            detail: format!("left ken.observed-values/v1 invalid: {err}"),
        }
    })?;
    validate_observed_values(right, &EvidenceLimits::DEFAULT).map_err(|err| {
        ExecError::TypeMismatch {
            detail: format!("right ken.observed-values/v1 invalid: {err}"),
        }
    })?;

    let left_digest = observed_values_digest_hex(left).map_err(|err| ExecError::TypeMismatch {
        detail: format!("left observed-values digest failed: {err}"),
    })?;
    let right_digest =
        observed_values_digest_hex(right).map_err(|err| ExecError::TypeMismatch {
            detail: format!("right observed-values digest failed: {err}"),
        })?;

    let values_equal = left_digest == right_digest;
    let first_difference = if values_equal {
        None
    } else {
        Some(find_first_observed_diff(left, right)?)
    };

    Ok(ObservedValuesComparison {
        values_equal,
        left_observed_values_digest: left_digest,
        right_observed_values_digest: right_digest,
        first_difference,
    })
}

/// Compares two row sets under **both** `ken.observed-values/v1` (values-only, excluding
/// evidence references) and `ken.derivation-result/v1` (binding evidence references) (`EF05`).
///
/// # Errors
///
/// Returns [`ExecError`] if either row set fails schema extraction, finiteness, or digesting.
pub fn compare_rows_values_and_derivation(
    left_rows: &[Row],
    right_rows: &[Row],
    schema: &[ObservedColumn],
    order_semantics: OrderSemantics,
    numeric_profile_id: &str,
    execution_profile: &str,
) -> Result<ValuesAndDerivationComparison, ExecError> {
    let left_obs = build_observed_values(
        left_rows,
        schema,
        order_semantics,
        numeric_profile_id,
        execution_profile,
    )?;
    let right_obs = build_observed_values(
        right_rows,
        schema,
        order_semantics,
        numeric_profile_id,
        execution_profile,
    )?;
    let values_comparison = compare_observed_values(&left_obs, &right_obs)?;

    let left_result_digest = canonical_result_digest_hex(left_rows)?;
    let right_result_digest = canonical_result_digest_hex(right_rows)?;
    let result_digests_equal = left_result_digest == right_result_digest;

    let claim_summary = if !values_comparison.values_equal {
        ObservationEquivalenceClaim::ValuesDiffer
    } else if result_digests_equal {
        ObservationEquivalenceClaim::ValuesAndEvidenceEqual
    } else {
        ObservationEquivalenceClaim::ValuesOnlyEqualDistinctEvidence
    };

    Ok(ValuesAndDerivationComparison {
        values_comparison,
        left_result_digest,
        right_result_digest,
        result_digests_equal,
        derivation_receipts_equal: None,
        claim_summary,
    })
}

/// Compares two executed row sets together with their full [`DerivationReceipt`]s, keeping
/// `ken.observed-values/v1` equivalence strictly separate from receipt/evidence equivalence (`EF05`).
///
/// Verifies both `(left_receipt, left_rows)` and `(right_receipt, right_rows)` via
/// [`verify_derivation_receipt`] before constructing the comparison.
///
/// # Errors
///
/// Returns [`ExecError`] if either row set or receipt fails validation or digesting.
pub fn compare_receipts_values_and_derivation(
    left_rows: &[Row],
    left_receipt: &DerivationReceipt,
    right_rows: &[Row],
    right_receipt: &DerivationReceipt,
    schema: &[ObservedColumn],
    order_semantics: OrderSemantics,
) -> Result<ValuesAndDerivationComparison, ExecError> {
    verify_derivation_receipt(left_receipt, left_rows)?;
    verify_derivation_receipt(right_receipt, right_rows)?;

    let left_obs = build_observed_values(
        left_rows,
        schema,
        order_semantics,
        &left_receipt.numeric_profile_id,
        &left_receipt.execution_profile,
    )?;
    let right_obs = build_observed_values(
        right_rows,
        schema,
        order_semantics,
        &right_receipt.numeric_profile_id,
        &right_receipt.execution_profile,
    )?;
    let values_comparison = compare_observed_values(&left_obs, &right_obs)?;

    let left_result_digest = left_receipt.result_digest.clone();
    let right_result_digest = right_receipt.result_digest.clone();
    let result_digests_equal = left_result_digest == right_result_digest;
    let receipts_equal = left_receipt.derivation_digest == right_receipt.derivation_digest;

    let claim_summary = if !values_comparison.values_equal {
        ObservationEquivalenceClaim::ValuesDiffer
    } else if result_digests_equal && receipts_equal {
        ObservationEquivalenceClaim::ValuesAndEvidenceEqual
    } else {
        ObservationEquivalenceClaim::ValuesOnlyEqualDistinctEvidence
    };

    Ok(ValuesAndDerivationComparison {
        values_comparison,
        left_result_digest,
        right_result_digest,
        result_digests_equal,
        derivation_receipts_equal: Some(receipts_equal),
        claim_summary,
    })
}

// ---------------------------------------------------------------------------
// Internal value conversion and canonical diff helpers
// ---------------------------------------------------------------------------

fn extract_canonical_row_values(
    row: &Row,
    schema: &[ObservedColumn],
) -> Result<Vec<CanonicalValue>, ExecError> {
    let mut out = Vec::with_capacity(schema.len());
    for col in schema {
        let val = row
            .fields
            .get(&col.name)
            .ok_or_else(|| ExecError::MissingField {
                field_id: col.name.clone(),
            })?;
        let canon = exec_value_to_canonical(val)?;
        canon
            .validate_against_schema(col.semantic_type, col.nullable, &col.name)
            .map_err(|err| ExecError::TypeMismatch {
                detail: format!(
                    "column {:?} failed observed-values schema check: {err}",
                    col.name
                ),
            })?;
        out.push(canon);
    }
    Ok(out)
}

pub(crate) fn exec_value_to_canonical(value: &Value) -> Result<CanonicalValue, ExecError> {
    match value {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        Value::String(s) => Ok(CanonicalValue::String(s.clone())),
        Value::ExactInt(i) => Ok(CanonicalValue::ExactInt(ExactInt::parse(
            &i.to_canonical_string(),
        )?)),
        Value::ExactRational(r) => {
            let num_int = ExactInt::parse(&r.num_string())?;
            let den_int = ExactInt::parse(&r.den_string())?;
            let wire = serde_json::json!({
                "$type": ken_canon::EXACT_RATIONAL_TAG,
                "num": num_int.as_str(),
                "den": den_int.as_str(),
            });
            let rat: ExactRational = ken_canon::decode_exact_rational(&wire)?;
            Ok(CanonicalValue::ExactRational(rat))
        }
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(ExecError::NonFinite);
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Ok(CanonicalValue::Binary64Finite(normalized))
        }
    }
}

fn find_first_observed_diff(
    left: &ObservedValues,
    right: &ObservedValues,
) -> Result<ObservedValueDiff, ExecError> {
    if left.schema != right.schema {
        return Ok(ObservedValueDiff::SchemaMismatch);
    }
    if left.order_semantics != right.order_semantics {
        return Ok(ObservedValueDiff::OrderSemanticsMismatch {
            left: left.order_semantics,
            right: right.order_semantics,
        });
    }
    if left.numeric_profile_id != right.numeric_profile_id
        || left.numeric_profile_digest != right.numeric_profile_digest
    {
        return Ok(ObservedValueDiff::NumericProfileMismatch {
            left_profile_id: left.numeric_profile_id.clone(),
            right_profile_id: right.numeric_profile_id.clone(),
        });
    }
    if left.execution_profile != right.execution_profile {
        return Ok(ObservedValueDiff::ExecutionProfileMismatch {
            left_profile: left.execution_profile.clone(),
            right_profile: right.execution_profile.clone(),
        });
    }
    let left_rows = canonical_ordered_rows(left)?;
    let right_rows = canonical_ordered_rows(right)?;
    if left_rows.len() != right_rows.len() {
        return Ok(ObservedValueDiff::RowCountMismatch {
            left_rows: left_rows.len(),
            right_rows: right_rows.len(),
        });
    }
    for (idx, (l, r)) in left_rows.iter().zip(right_rows.iter()).enumerate() {
        if l != r {
            return Ok(ObservedValueDiff::RowMismatch {
                row_index: idx,
                left_row_jcs: String::from_utf8_lossy(l).into_owned(),
                right_row_jcs: String::from_utf8_lossy(r).into_owned(),
            });
        }
    }
    Ok(ObservedValueDiff::SchemaMismatch)
}

fn canonical_ordered_rows(obs: &ObservedValues) -> Result<Vec<Vec<u8>>, ExecError> {
    let mut rows = Vec::with_capacity(obs.rows.len());
    for row in &obs.rows {
        let val = serde_json::to_value(row).map_err(|err| ExecError::TypeMismatch {
            detail: format!("failed to serialize ObservedRow: {err}"),
        })?;
        rows.push(canonicalize_value_jcs(&val)?);
    }
    if obs.order_semantics == OrderSemantics::UnorderedBag {
        rows.sort();
    }
    Ok(rows)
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
