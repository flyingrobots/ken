//! Exact (`bunny.exact/v1`) and finite binary64 (`ken.binary64.finite/v1`) `Group`
//! aggregations with enforced resource budgets (`G4b`: `Q06`–`Q08`, `E12`–`E14`, `E21`).
//!
//! Guarantees:
//! - Deterministic group ordering via canonical key serialization (`E16`).
//! - Merged, sorted, deduplicated native `evidence_refs` per output group.
//! - Exact arbitrary-precision `SUM`, `COUNT`, `AVG` (reduced rational), `MIN`/`MAX`,
//!   and `MEDIAN` (exact rational for even cardinality) in `bunny.exact/v1` (`E13`, `E14`).
//! - Canonical left-to-right finite IEEE-754 binary64 arithmetic with `-0.0` normalization
//!   and nonfinite rejection in `ken.binary64.finite/v1`.
//! - Gold sufficient-statistic ratio rollup (`sum(num) / sum(den)`) returning `Value::Null`
//!   on zero total denominator (`E12`).
//! - Strict fail-closed budget enforcement via [`ExactTracker`]: exhausting ops, bit length,
//!   or retained values mid-query yields a typed error, never a complete result (`E21`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::{
    AdmittedPlan, AggregateOp, GroupKey, Measure, QueryIr, RatioCohort, TypeCheckError,
    ZeroDenominatorPolicy, rollup_ratio_cohorts,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactBudget, ExactTracker,
    KEN_BINARY64_PROFILE_ID, binary64, even_median_ints, require_supported_statistic,
};

use crate::exec::{
    CutProvider, ExecContext, ExecError, Row, Value, cmp_non_null, eval_expr, eval_node,
    value_debug_key,
};

/// Executes a full admitted query (including `Group` and `AggregateRef`) with the default
/// [`ExactBudget`].
///
/// # Errors
///
/// Returns [`ExecError`] on denied scope, unavailable history, cancellation,
/// unratified statistics, unsupported profiles, budget exhaustion, or runtime type errors.
pub fn execute_query(
    plan: &AdmittedPlan,
    ir: &QueryIr,
    provider: &dyn CutProvider,
    ctx: &ExecContext,
) -> Result<Vec<Row>, ExecError> {
    execute_with_budget(plan, ir, provider, ctx, ExactBudget::default())
}

/// Executes a full admitted query enforcing the caller-supplied [`ExactBudget`].
///
/// # Errors
///
/// Returns [`ExecError::Exact`] on budget exhaustion mid-query (never a complete result),
/// or any other [`ExecError`] on failure.
pub fn execute_with_budget(
    plan: &AdmittedPlan,
    ir: &QueryIr,
    provider: &dyn CutProvider,
    ctx: &ExecContext,
    budget: ExactBudget,
) -> Result<Vec<Row>, ExecError> {
    let mut tracker = ExactTracker::new(budget);
    eval_node(
        &ir.root,
        &plan.cut_digest,
        &ir.numeric_profile,
        provider,
        ctx,
        &mut tracker,
        true,
    )
}

/// Evaluates a [`ken_compiler::QueryNode::Group`] operator over `rows`.
///
/// # Errors
///
/// Returns [`ExecError`] on unsupported numeric profile, unratified statistic,
/// cooperative cancellation, budget exhaustion, or runtime type mismatch.
pub fn eval_group(
    rows: Vec<Row>,
    keys: &[GroupKey],
    measures: &[Measure],
    numeric_profile: &str,
    tracker: &mut ExactTracker,
    ctx: &ExecContext,
) -> Result<Vec<Row>, ExecError> {
    let profile = NumericMode::parse(numeric_profile)?;
    for measure in measures {
        require_supported_statistic(measure.op.into())?;
    }

    if rows.is_empty() {
        return if keys.is_empty() {
            let mut fields = BTreeMap::new();
            for measure in measures {
                let empty_val = match measure.op {
                    AggregateOp::Count => Value::ExactInt(ExactBigInt::zero()),
                    _ => Value::Null,
                };
                fields.insert(measure.alias.clone(), empty_val);
            }
            Ok(vec![Row::new(fields)])
        } else {
            Ok(Vec::new())
        };
    }

    let mut groups: BTreeMap<String, GroupBucket> = BTreeMap::new();
    for row in rows {
        ctx.check_cancelled()?;
        let mut key_vals = Vec::with_capacity(keys.len());
        let mut canonical_parts = Vec::with_capacity(keys.len());
        for key in keys {
            let val = eval_expr(&key.expr, &row, tracker, true)?;
            canonical_parts.push(format!("{}={}", key.alias, value_debug_key(&val)));
            key_vals.push(val);
        }
        let bucket_key = canonical_parts.join("\0");
        let bucket = groups
            .entry(bucket_key)
            .or_insert_with(|| GroupBucket::new(key_vals));
        bucket
            .evidence_refs
            .extend(row.evidence_refs.iter().cloned());
        bucket.rows.push(row);
    }

    let mut out = Vec::with_capacity(groups.len());
    for (_, bucket) in groups {
        ctx.check_cancelled()?;
        let mut fields = BTreeMap::new();
        for (key, val) in keys.iter().zip(bucket.key_vals) {
            fields.insert(key.alias.clone(), val);
        }
        for measure in measures {
            let val = eval_measure(measure, &bucket.rows, profile, tracker, ctx)?;
            fields.insert(measure.alias.clone(), val);
        }
        let evidence: Vec<String> = bucket.evidence_refs.into_iter().collect();
        out.push(Row::with_evidence(fields, evidence));
    }
    Ok(out)
}

/// Evaluates a Gold-layer sufficient-statistic ratio rollup (`sum(num) / sum(den)`)
/// across `rows` under [`ZeroDenominatorPolicy::Null`] (`E12`).
///
/// # Errors
///
/// Returns [`ExecError`] if a field is missing, non-integer, has a negative denominator,
/// or exhausts the exact resource budget.
pub fn eval_gold_ratio(
    rows: &[Row],
    numerator_field: &str,
    denominator_field: &str,
    tracker: &mut ExactTracker,
) -> Result<Value, ExecError> {
    let mut cohorts = Vec::with_capacity(rows.len());
    for row in rows {
        let num_val = row
            .fields
            .get(numerator_field)
            .ok_or_else(|| ExecError::MissingField {
                field_id: numerator_field.to_owned(),
            })?;
        let den_val = row
            .fields
            .get(denominator_field)
            .ok_or_else(|| ExecError::MissingField {
                field_id: denominator_field.to_owned(),
            })?;
        if matches!(num_val, Value::Null) || matches!(den_val, Value::Null) {
            continue;
        }
        let (Value::ExactInt(numerator), Value::ExactInt(denominator)) = (num_val, den_val) else {
            return Err(ExecError::TypeMismatch {
                detail: "gold ratio requires ExactInt numerator and denominator".to_owned(),
            });
        };
        cohorts.push(RatioCohort {
            numerator: numerator.clone(),
            denominator: denominator.clone(),
        });
    }

    match rollup_ratio_cohorts(&cohorts, ZeroDenominatorPolicy::Null, tracker) {
        Ok(Some(ratio)) => Ok(Value::ExactRational(ratio)),
        Ok(None) => Ok(Value::Null),
        Err(TypeCheckError::Numeric(e)) => Err(ExecError::Exact(e)),
        Err(other) => Err(ExecError::TypeMismatch {
            detail: other.to_string(),
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumericMode {
    Exact,
    Binary64Finite,
}

impl NumericMode {
    fn parse(profile: &str) -> Result<Self, ExecError> {
        match profile {
            EXACT_PROFILE_ID => Ok(Self::Exact),
            KEN_BINARY64_PROFILE_ID => Ok(Self::Binary64Finite),
            other => Err(ExecError::UnsupportedNumericProfile {
                found: other.to_owned(),
            }),
        }
    }
}

struct GroupBucket {
    key_vals: Vec<Value>,
    rows: Vec<Row>,
    evidence_refs: BTreeSet<String>,
}

impl GroupBucket {
    const fn new(key_vals: Vec<Value>) -> Self {
        Self {
            key_vals,
            rows: Vec::new(),
            evidence_refs: BTreeSet::new(),
        }
    }
}

fn eval_measure(
    measure: &Measure,
    rows: &[Row],
    mode: NumericMode,
    tracker: &mut ExactTracker,
    ctx: &ExecContext,
) -> Result<Value, ExecError> {
    match measure.op {
        AggregateOp::Count => eval_count(measure.expr.as_ref(), rows, tracker, ctx),
        AggregateOp::Sum => {
            let values = collect_non_null(measure, rows, tracker, ctx, false)?;
            eval_sum(&values, mode, tracker)
        }
        AggregateOp::Avg => {
            let values = collect_non_null(measure, rows, tracker, ctx, false)?;
            eval_avg(&values, mode, tracker)
        }
        AggregateOp::Min => {
            let values = collect_non_null(measure, rows, tracker, ctx, false)?;
            eval_extremum(&values, Ordering::Less, tracker)
        }
        AggregateOp::Max => {
            let values = collect_non_null(measure, rows, tracker, ctx, false)?;
            eval_extremum(&values, Ordering::Greater, tracker)
        }
        AggregateOp::Median => {
            let values = collect_non_null(measure, rows, tracker, ctx, true)?;
            eval_median(&values, mode, tracker)
        }
        other => {
            require_supported_statistic(other.into())?;
            Err(ExecError::UnsupportedOperator { op: "aggregate" })
        }
    }
}

fn eval_count(
    expr: Option<&ken_compiler::Expr>,
    rows: &[Row],
    tracker: &mut ExactTracker,
    ctx: &ExecContext,
) -> Result<Value, ExecError> {
    let mut count: i128 = 0;
    for row in rows {
        ctx.check_cancelled()?;
        tracker.charge_op()?;
        let include = match expr {
            None => true,
            Some(e) => !matches!(eval_expr(e, row, tracker, true)?, Value::Null),
        };
        if include {
            count += 1;
        }
    }
    Ok(Value::ExactInt(ExactBigInt::from_i128(count, tracker)?))
}

fn collect_non_null(
    measure: &Measure,
    rows: &[Row],
    tracker: &mut ExactTracker,
    ctx: &ExecContext,
    charge_retained: bool,
) -> Result<Vec<Value>, ExecError> {
    let expr = measure
        .expr
        .as_ref()
        .ok_or_else(|| ExecError::TypeMismatch {
            detail: format!("measure {:?} requires an input expression", measure.alias),
        })?;
    let mut out = Vec::new();
    for row in rows {
        ctx.check_cancelled()?;
        let val = eval_expr(expr, row, tracker, true)?;
        if !matches!(val, Value::Null) {
            if charge_retained {
                tracker.charge_retained()?;
            }
            out.push(val);
        }
    }
    Ok(out)
}

fn eval_sum(
    values: &[Value],
    mode: NumericMode,
    tracker: &mut ExactTracker,
) -> Result<Value, ExecError> {
    if values.is_empty() {
        return Ok(Value::Null);
    }
    match mode {
        NumericMode::Exact => match &values[0] {
            Value::ExactInt(_) => {
                let mut acc = ExactBigInt::zero();
                for v in values {
                    let Value::ExactInt(i) = v else {
                        return Err(ExecError::TypeMismatch {
                            detail: format!("mixed types in exact SUM: {v:?}"),
                        });
                    };
                    acc = acc.add(i, tracker)?;
                }
                Ok(Value::ExactInt(acc))
            }
            Value::ExactRational(_) => {
                let zero = ExactBigInt::zero();
                let one = ExactBigInt::from_i128(1, tracker)?;
                let mut acc = ExactBigRational::from_ints(&zero, &one, tracker)?;
                for v in values {
                    let Value::ExactRational(r) = v else {
                        return Err(ExecError::TypeMismatch {
                            detail: format!("mixed types in exact rational SUM: {v:?}"),
                        });
                    };
                    acc = acc.add(r, tracker)?;
                }
                Ok(Value::ExactRational(acc))
            }
            other => Err(ExecError::TypeMismatch {
                detail: format!("exact SUM does not accept {other:?}"),
            }),
        },
        NumericMode::Binary64Finite => {
            let mut acc = binary64::from_f64_normalized(0.0, "sum_init")?;
            for v in values {
                tracker.charge_op()?;
                let Value::Binary64Finite(f) = v else {
                    return Err(ExecError::TypeMismatch {
                        detail: format!("binary64 SUM does not accept {v:?}"),
                    });
                };
                let rhs = binary64::from_f64_normalized(*f, "sum_operand")?;
                acc = binary64::add(acc, rhs)?;
            }
            Ok(Value::Binary64Finite(
                binary64::normalize_zero(acc).to_f64(),
            ))
        }
    }
}

fn eval_avg(
    values: &[Value],
    mode: NumericMode,
    tracker: &mut ExactTracker,
) -> Result<Value, ExecError> {
    if values.is_empty() {
        return Ok(Value::Null);
    }
    let count_i128 = i128::try_from(values.len()).map_err(|_| ExecError::TypeMismatch {
        detail: "group count exceeds i128".to_owned(),
    })?;
    match mode {
        NumericMode::Exact => match eval_sum(values, mode, tracker)? {
            Value::ExactInt(sum) => {
                let denom = ExactBigInt::from_i128(count_i128, tracker)?;
                Ok(Value::ExactRational(sum.div_rational(&denom, tracker)?))
            }
            Value::ExactRational(sum) => {
                let num = ExactBigInt::from_i128(count_i128, tracker)?;
                let one = ExactBigInt::from_i128(1, tracker)?;
                let denom = ExactBigRational::from_ints(&num, &one, tracker)?;
                Ok(Value::ExactRational(sum.div(&denom, tracker)?))
            }
            other => Err(ExecError::TypeMismatch {
                detail: format!("exact AVG received unexpected sum {other:?}"),
            }),
        },
        NumericMode::Binary64Finite => {
            let Value::Binary64Finite(sum_f) = eval_sum(values, mode, tracker)? else {
                return Err(ExecError::TypeMismatch {
                    detail: "binary64 AVG expected Binary64Finite sum".to_owned(),
                });
            };
            let sum = binary64::from_f64_normalized(sum_f, "avg_sum")?;
            #[allow(clippy::cast_precision_loss)]
            let count = binary64::from_f64_normalized(values.len() as f64, "avg_count")?;
            let avg = binary64::div(sum, count)?;
            Ok(Value::Binary64Finite(
                binary64::normalize_zero(avg).to_f64(),
            ))
        }
    }
}

fn eval_extremum(
    values: &[Value],
    target: Ordering,
    tracker: &mut ExactTracker,
) -> Result<Value, ExecError> {
    let Some((first, rest)) = values.split_first() else {
        return Ok(Value::Null);
    };
    let mut best = first;
    for candidate in rest {
        tracker.charge_op()?;
        if cmp_non_null(candidate, best)? == target {
            best = candidate;
        }
    }
    Ok(best.clone())
}

fn eval_median(
    values: &[Value],
    mode: NumericMode,
    tracker: &mut ExactTracker,
) -> Result<Value, ExecError> {
    if values.is_empty() {
        return Ok(Value::Null);
    }
    let mut sorted = values.to_vec();
    let mut sort_err: Option<ExecError> = None;
    sorted.sort_by(|a, b| match cmp_non_null(a, b) {
        Ok(ord) => ord,
        Err(err) => {
            if sort_err.is_none() {
                sort_err = Some(err);
            }
            Ordering::Equal
        }
    });
    if let Some(err) = sort_err {
        return Err(err);
    }
    let n = sorted.len();
    if n % 2 == 1 {
        return Ok(sorted[n / 2].clone());
    }
    let low = &sorted[n / 2 - 1];
    let high = &sorted[n / 2];
    match (mode, low, high) {
        (NumericMode::Exact, Value::ExactInt(lo), Value::ExactInt(hi)) => {
            Ok(Value::ExactRational(even_median_ints(lo, hi, tracker)?))
        }
        (NumericMode::Exact, Value::ExactRational(lo), Value::ExactRational(hi)) => {
            let sum = lo.add(hi, tracker)?;
            let two_i = ExactBigInt::from_i128(2, tracker)?;
            let one_i = ExactBigInt::from_i128(1, tracker)?;
            let two = ExactBigRational::from_ints(&two_i, &one_i, tracker)?;
            Ok(Value::ExactRational(sum.div(&two, tracker)?))
        }
        (NumericMode::Binary64Finite, Value::Binary64Finite(lo), Value::Binary64Finite(hi)) => {
            tracker.charge_op()?;
            let a = binary64::from_f64_normalized(*lo, "median_lo")?;
            let b = binary64::from_f64_normalized(*hi, "median_hi")?;
            let sum = binary64::add(a, b)?;
            let two = binary64::from_f64_normalized(2.0, "median_two")?;
            let mid = binary64::div(sum, two)?;
            Ok(Value::Binary64Finite(
                binary64::normalize_zero(mid).to_f64(),
            ))
        }
        _ => Err(ExecError::TypeMismatch {
            detail: format!("cannot compute MEDIAN for {low:?} and {high:?} under {mode:?}"),
        }),
    }
}
