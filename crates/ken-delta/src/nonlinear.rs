//! Nonlinear measure delta reporting and unsupported decomposition refusal (`X3`: `X03`, `E20`).
//!
//! - `AVG`: reports changed exact numerator and denominator and recomputes both
//!   final reduced rationals (`None` when denominator is zero). Never fabricates
//!   unique per-row causal attribution.
//! - `MEDIAN` / `MIN` / `MAX`: reports before/after order statistics and
//!   added/removed/changed contributor grain keys (`has_unique_per_row_attribution: false`, `E20`),
//!   enforcing [`ExactTracker`] retention budgets.
//! - `LIMIT` / ranking: reports membership (`entered`, `exited`) and `reordered`
//!   rank changes at the boundary.
//! - Unsupported decompositions return [`UnsupportedDecomposition`] with code
//!   [`CODE_DECOMPOSITION_UNSUPPORTED`] carrying both valid derivation digests.

use std::collections::{BTreeMap, BTreeSet};

use ken_exec::{DerivationReceipt, Row, Value};
use ken_numeric::{ExactBigInt, ExactBigRational, ExactTracker, even_median_ints};

use crate::diff::{DeltaError, index_by_grain};

/// Structured diagnostic code returned when a measure cannot be decomposed into
/// unique per-row contributions (`X03`).
pub const CODE_DECOMPOSITION_UNSUPPORTED: &str = "DECOMPOSITION_UNSUPPORTED";

/// Exact numerator/denominator delta summary for `AVG` (`X03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvgDelta {
    /// Exact integer sum on the `from` cut.
    pub before_numerator: ExactBigInt,
    /// Exact integer non-null count on the `from` cut.
    pub before_denominator: ExactBigInt,
    /// Exact integer sum on the `to` cut.
    pub after_numerator: ExactBigInt,
    /// Exact integer non-null count on the `to` cut.
    pub after_denominator: ExactBigInt,
    /// Exact `after_numerator - before_numerator`.
    pub numerator_delta: ExactBigInt,
    /// Exact `after_denominator - before_denominator`.
    pub denominator_delta: ExactBigInt,
    /// Recomputed `AVG` on the `from` cut (`None` if denominator is zero).
    pub before_avg: Option<ExactBigRational>,
    /// Recomputed `AVG` on the `to` cut (`None` if denominator is zero).
    pub after_avg: Option<ExactBigRational>,
    /// Always `false` for `AVG`: no unique per-row causal allocation is claimed.
    pub has_unique_per_row_attribution: bool,
}

/// Nonlinear order-statistic measure kind (`X03`, `E20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OrderStatKind {
    /// Exact median (rational for even cardinality).
    Median,
    /// Minimum non-null value.
    Min,
    /// Maximum non-null value.
    Max,
}

/// Delta summary for `MEDIAN`, `MIN`, or `MAX` (`X03`, `E20`).
#[derive(Debug, Clone, PartialEq)]
pub struct OrderStatDelta {
    /// Measure kind evaluated.
    pub stat: OrderStatKind,
    /// Order statistic on the `from` cut (`None` if empty/all-NULL).
    pub before_value: Option<Value>,
    /// Order statistic on the `to` cut (`None` if empty/all-NULL).
    pub after_value: Option<Value>,
    /// Grain keys added to the contributor set.
    pub added_contributors: Vec<String>,
    /// Grain keys removed from the contributor set.
    pub removed_contributors: Vec<String>,
    /// Grain keys present on both sides with changed value.
    pub changed_contributors: Vec<String>,
    /// Always `false`: no fabricated unique per-row attribution (`E20`).
    pub has_unique_per_row_attribution: bool,
}

/// Membership and ordering delta at a `LIMIT` / ranking boundary (`X03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankBoundaryDelta {
    /// Configured `LIMIT` boundary.
    pub limit: usize,
    /// Keys entering the top-`limit` set (sorted).
    pub entered: Vec<String>,
    /// Keys exiting the top-`limit` set (sorted).
    pub exited: Vec<String>,
    /// Keys remaining in top-`limit` whose position changed (sorted).
    pub reordered: Vec<String>,
    /// Truncated `from` ranking (up to `limit`).
    pub before_ranking: Vec<String>,
    /// Truncated `to` ranking (up to `limit`).
    pub after_ranking: Vec<String>,
}

/// Structured refusal for measures without a lawful per-row decomposition (`X03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedDecomposition {
    /// Always [`CODE_DECOMPOSITION_UNSUPPORTED`].
    pub code: &'static str,
    /// Measure identifier requested for decomposition.
    pub measure: String,
    /// Valid `from` derivation digest preserved for the reader.
    pub from_derivation_digest: String,
    /// Valid `to` derivation digest preserved for the reader.
    pub to_derivation_digest: String,
    /// Human-readable reason decomposition is unsupported.
    pub reason: String,
}

/// Explains an exact-integer `AVG` change by reporting numerator and denominator
/// deltas and recomputing both reduced rationals (`X03`).
///
/// # Errors
///
/// Returns [`DeltaError`] on missing fields, non-integer values, or budget exhaustion.
pub fn explain_avg_delta(
    before_rows: &[Row],
    after_rows: &[Row],
    measure_field: &str,
    tracker: &mut ExactTracker,
) -> Result<AvgDelta, DeltaError> {
    let (before_numerator, before_denominator, before_avg) =
        compute_avg_parts("from", before_rows, measure_field, tracker)?;
    let (after_numerator, after_denominator, after_avg) =
        compute_avg_parts("to", after_rows, measure_field, tracker)?;
    let numerator_delta = after_numerator.sub(&before_numerator, tracker)?;
    let denominator_delta = after_denominator.sub(&before_denominator, tracker)?;

    Ok(AvgDelta {
        before_numerator,
        before_denominator,
        after_numerator,
        after_denominator,
        numerator_delta,
        denominator_delta,
        before_avg,
        after_avg,
        has_unique_per_row_attribution: false,
    })
}

/// Explains a `MEDIAN`, `MIN`, or `MAX` change with contributor diffs and no
/// fabricated unique per-row attribution (`X03`, `E20`).
///
/// # Errors
///
/// Returns [`DeltaError`] on duplicate/missing grains, missing/non-integer values,
/// or retention/operation budget exhaustion.
pub fn explain_order_stat_delta(
    stat: OrderStatKind,
    before_rows: &[Row],
    after_rows: &[Row],
    grain_fields: &[&str],
    measure_field: &str,
    tracker: &mut ExactTracker,
) -> Result<OrderStatDelta, DeltaError> {
    let before_map = index_by_grain("from", before_rows, grain_fields)?;
    let after_map = index_by_grain("to", after_rows, grain_fields)?;

    let mut before_vals = Vec::new();
    let mut after_vals = Vec::new();
    let mut added_contributors = Vec::new();
    let mut removed_contributors = Vec::new();
    let mut changed_contributors = Vec::new();

    let all_keys: BTreeSet<&str> = before_map
        .keys()
        .chain(after_map.keys())
        .map(String::as_str)
        .collect();

    for key in all_keys {
        let bv = match before_map.get(key) {
            Some((row, _)) => extract_opt_int("from", row, measure_field)?,
            None => None,
        };
        let av = match after_map.get(key) {
            Some((row, _)) => extract_opt_int("to", row, measure_field)?,
            None => None,
        };
        match (&bv, &av) {
            (None, Some(_)) => added_contributors.push(key.to_owned()),
            (Some(_), None) => removed_contributors.push(key.to_owned()),
            (Some(b), Some(a)) if b != a => changed_contributors.push(key.to_owned()),
            _ => {}
        }
        if let Some(b) = bv {
            if stat == OrderStatKind::Median {
                tracker.charge_retained()?;
            }
            before_vals.push(b);
        }
        if let Some(a) = av {
            if stat == OrderStatKind::Median {
                tracker.charge_retained()?;
            }
            after_vals.push(a);
        }
    }

    let before_value = compute_order_stat(stat, &mut before_vals, tracker)?;
    let after_value = compute_order_stat(stat, &mut after_vals, tracker)?;

    Ok(OrderStatDelta {
        stat,
        before_value,
        after_value,
        added_contributors,
        removed_contributors,
        changed_contributors,
        has_unique_per_row_attribution: false,
    })
}

/// Computes membership and ordering changes at a `LIMIT` / ranking boundary (`X03`).
#[must_use]
pub fn explain_rank_boundary_delta(
    before_ranked: &[String],
    after_ranked: &[String],
    limit: usize,
) -> RankBoundaryDelta {
    let before_ranking: Vec<String> = before_ranked.iter().take(limit).cloned().collect();
    let after_ranking: Vec<String> = after_ranked.iter().take(limit).cloned().collect();

    let before_pos: BTreeMap<&str, usize> = before_ranking
        .iter()
        .enumerate()
        .map(|(i, k)| (k.as_str(), i))
        .collect();
    let after_pos: BTreeMap<&str, usize> = after_ranking
        .iter()
        .enumerate()
        .map(|(i, k)| (k.as_str(), i))
        .collect();

    let mut entered = Vec::new();
    let mut exited = Vec::new();
    let mut reordered = Vec::new();

    for (k, &bp) in &before_pos {
        match after_pos.get(k) {
            None => exited.push((*k).to_owned()),
            Some(&ap) if ap != bp => reordered.push((*k).to_owned()),
            Some(_) => {}
        }
    }
    for k in after_pos.keys() {
        if !before_pos.contains_key(k) {
            entered.push((*k).to_owned());
        }
    }
    entered.sort();
    exited.sort();
    reordered.sort();

    RankBoundaryDelta {
        limit,
        entered,
        exited,
        reordered,
        before_ranking,
        after_ranking,
    }
}

/// Constructs a structured [`CODE_DECOMPOSITION_UNSUPPORTED`] refusal retaining
/// both valid derivation digests instead of fabricating attribution (`X03`).
#[must_use]
pub fn refuse_unsupported_decomposition(
    measure: &str,
    from: &DerivationReceipt,
    to: &DerivationReceipt,
    reason: &str,
) -> UnsupportedDecomposition {
    UnsupportedDecomposition {
        code: CODE_DECOMPOSITION_UNSUPPORTED,
        measure: measure.to_owned(),
        from_derivation_digest: from.derivation_digest.clone(),
        to_derivation_digest: to.derivation_digest.clone(),
        reason: reason.to_owned(),
    }
}

fn compute_avg_parts(
    side: &'static str,
    rows: &[Row],
    measure_field: &str,
    tracker: &mut ExactTracker,
) -> Result<(ExactBigInt, ExactBigInt, Option<ExactBigRational>), DeltaError> {
    let mut sum = ExactBigInt::zero();
    let mut count: i128 = 0;
    for row in rows {
        if let Some(val) = extract_opt_int(side, row, measure_field)? {
            sum = sum.add(&val, tracker)?;
            count += 1;
        }
    }
    let denom = ExactBigInt::from_i128(count, tracker)?;
    let avg = if count == 0 {
        None
    } else {
        Some(sum.div_rational(&denom, tracker)?)
    };
    Ok((sum, denom, avg))
}

fn extract_opt_int(
    side: &'static str,
    row: &Row,
    measure_field: &str,
) -> Result<Option<ExactBigInt>, DeltaError> {
    let val = row
        .fields
        .get(measure_field)
        .ok_or_else(|| DeltaError::MissingField {
            side,
            field_id: measure_field.to_owned(),
        })?;
    match val {
        Value::Null => Ok(None),
        Value::ExactInt(i) => Ok(Some(i.clone())),
        other => Err(DeltaError::TypeMismatch {
            detail: format!(
                "expected ExactInt for nonlinear field {measure_field:?}, found {other:?}"
            ),
        }),
    }
}

fn compute_order_stat(
    stat: OrderStatKind,
    vals: &mut [ExactBigInt],
    tracker: &mut ExactTracker,
) -> Result<Option<Value>, DeltaError> {
    if vals.is_empty() {
        return Ok(None);
    }
    vals.sort();
    match stat {
        OrderStatKind::Min => Ok(Some(Value::ExactInt(vals[0].clone()))),
        OrderStatKind::Max => Ok(Some(Value::ExactInt(vals[vals.len() - 1].clone()))),
        OrderStatKind::Median => {
            let n = vals.len();
            if n % 2 == 1 {
                Ok(Some(Value::ExactInt(vals[n / 2].clone())))
            } else {
                let mid = even_median_ints(&vals[n / 2 - 1], &vals[n / 2], tracker)?;
                Ok(Some(Value::ExactRational(mid)))
            }
        }
    }
}
