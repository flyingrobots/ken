//! Post-join `QueryNodeV2` evaluation (`Filter`, `Project`, `Group`, `Sort`, `Limit`)
//! preserving hidden left grains, explicit match state, and contributing row lineages
//! (`V04`: `RFC-11` §J05, §J08).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::{
    AggregateOp, BooleanOp, ExprV2, GroupKeyV2, JoinSide, MeasureV2, NullsOrder, ProjectedFieldV2,
    QueryNodeV2, SortDirection, SortKeyV2,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactTracker, KEN_BINARY64_PROFILE_ID,
    binary64, even_median_ints, require_supported_statistic,
};

use crate::exec::{ExecError, Value, cmp_non_null, value_debug_key};
use crate::forward_join::index::{
    BudgetTracker, PipelineRow, apply_compare_op, estimate_pipeline_row_bytes, eval_literal_value,
    sql_like_exact,
};
use crate::forward_join::{
    ForwardJoinDispatchRequest, ForwardJoinError, ForwardJoinPhase, ForwardJoinTracer, GrainKey,
    JoinMatchState, JoinRowLineage, check_cancelled,
};

/// Evaluates the post-join operator chain rooted at `node` starting from `joined_rows`.
pub(crate) fn eval_post_join_node(
    node: &QueryNodeV2,
    joined_rows: Vec<PipelineRow>,
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<PipelineRow>, ForwardJoinError> {
    check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
    match node {
        QueryNodeV2::Join(_) => Ok(joined_rows),
        QueryNodeV2::Filter { input, predicate } => {
            let rows = eval_post_join_node(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            eval_post_filter(rows, predicate, request, exact_tracker, accounting, tracer)
        }
        QueryNodeV2::Project { input, fields } => {
            let rows = eval_post_join_node(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            eval_post_project(rows, fields, request, exact_tracker, accounting, tracer)
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            let rows = eval_post_join_node(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            eval_post_group(
                rows,
                keys,
                measures,
                request,
                exact_tracker,
                accounting,
                tracer,
            )
        }
        QueryNodeV2::Sort { input, keys } => {
            let rows = eval_post_join_node(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            eval_post_sort(rows, keys, request, exact_tracker, accounting, tracer)
        }
        QueryNodeV2::Limit { input, count } => {
            let rows = eval_post_join_node(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            let limit = usize::try_from(*count).unwrap_or(usize::MAX);
            Ok(rows.into_iter().take(limit).collect())
        }
    }
}

fn eval_post_filter(
    rows: Vec<PipelineRow>,
    predicate: &ExprV2,
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<PipelineRow>, ForwardJoinError> {
    let mut out = Vec::new();
    for row in rows {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        match eval_expr_v2(predicate, &row, exact_tracker, accounting)? {
            Value::Bool(true) => out.push(row),
            Value::Bool(false) | Value::Null => {}
            other => {
                return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("expected boolean post-join predicate, found {other:?}"),
                }));
            }
        }
    }
    Ok(out)
}

fn eval_post_project(
    rows: Vec<PipelineRow>,
    fields: &[ProjectedFieldV2],
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<PipelineRow>, ForwardJoinError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        let mut projected = BTreeMap::new();
        for field in fields {
            let val = eval_expr_v2(&field.expr, &row, exact_tracker, accounting)?;
            projected.insert(field.alias.clone(), val);
        }
        let next_row = PipelineRow {
            left_fields: BTreeMap::new(),
            right_fields: BTreeMap::new(),
            alias_fields: projected,
            raw_join_in_scope: false,
            is_grouped: row.is_grouped,
            preserved_left_grains: row.preserved_left_grains,
            match_state: row.match_state,
            lineage: row.lineage,
            evidence_refs: row.evidence_refs,
        };
        accounting
            .check_output_rows(out.len().saturating_add(1), ForwardJoinPhase::PostJoinEval)?;
        accounting.charge_memory(
            estimate_pipeline_row_bytes(&next_row),
            ForwardJoinPhase::PostJoinEval,
        )?;
        out.push(next_row);
    }
    Ok(out)
}

fn eval_post_sort(
    rows: Vec<PipelineRow>,
    keys: &[SortKeyV2],
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<PipelineRow>, ForwardJoinError> {
    let mut keyed = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        let mut sort_vals = Vec::with_capacity(keys.len());
        for key in keys {
            sort_vals.push(eval_expr_v2(&key.expr, &row, exact_tracker, accounting)?);
        }
        let tie = row.canonical_tie_key();
        keyed.push((sort_vals, tie, row));
    }

    keyed.sort_by(|(a_vals, a_tie, a_row), (b_vals, b_tie, b_row)| {
        compare_sort_tuples_v2(a_vals, b_vals, keys)
            .then_with(|| {
                a_row
                    .preserved_left_grains
                    .cmp(&b_row.preserved_left_grains)
            })
            .then_with(|| a_row.match_state.cmp(&b_row.match_state))
            .then_with(|| a_tie.cmp(b_tie))
    });

    Ok(keyed.into_iter().map(|(_, _, row)| row).collect())
}

fn eval_post_group(
    rows: Vec<PipelineRow>,
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<PipelineRow>, ForwardJoinError> {
    let mode = NumericMode::parse(&request.ir.numeric_profile)?;
    validate_group_measures(measures)?;

    if rows.is_empty() {
        return Ok(empty_group_output(keys, measures));
    }

    let groups = partition_group_buckets(rows, keys, request, exact_tracker, accounting, tracer)?;
    let mut out = Vec::with_capacity(groups.len());
    for (_, bucket) in groups {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        let grouped_row = finalize_group_bucket(
            bucket,
            keys,
            measures,
            mode,
            request,
            exact_tracker,
            accounting,
            tracer,
        )?;
        out.push(grouped_row);
    }

    Ok(out)
}

fn validate_group_measures(measures: &[MeasureV2]) -> Result<(), ForwardJoinError> {
    for measure in measures {
        require_supported_statistic(measure.op.into()).map_err(ExecError::from)?;
        if let Some(ref expr) = measure.expr
            && expr_references_right_side(expr)
        {
            return Err(ForwardJoinError::UnsupportedExpression {
                detail: format!(
                    "right-side measure rollup {:?} is forbidden under forward MANY_TO_ONE join",
                    measure.alias
                ),
            });
        }
    }
    Ok(())
}

fn empty_group_output(keys: &[GroupKeyV2], measures: &[MeasureV2]) -> Vec<PipelineRow> {
    if !keys.is_empty() {
        return Vec::new();
    }
    let mut alias_fields = BTreeMap::new();
    for measure in measures {
        let empty_val = match measure.op {
            AggregateOp::Count => Value::ExactInt(ExactBigInt::zero()),
            _ => Value::Null,
        };
        alias_fields.insert(measure.alias.clone(), empty_val);
    }
    vec![PipelineRow {
        left_fields: BTreeMap::new(),
        right_fields: BTreeMap::new(),
        alias_fields,
        raw_join_in_scope: false,
        is_grouped: true,
        preserved_left_grains: Vec::new(),
        match_state: None,
        lineage: Vec::new(),
        evidence_refs: Vec::new(),
    }]
}

fn partition_group_buckets(
    rows: Vec<PipelineRow>,
    keys: &[GroupKeyV2],
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<BTreeMap<String, JoinGroupBucket>, ForwardJoinError> {
    let mut groups: BTreeMap<String, JoinGroupBucket> = BTreeMap::new();
    for row in rows {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        let mut key_vals = Vec::with_capacity(keys.len());
        let mut canonical_parts = Vec::with_capacity(keys.len());
        for key in keys {
            let val = eval_expr_v2(&key.expr, &row, exact_tracker, accounting)?;
            canonical_parts.push(format!("{}={}", key.alias, value_debug_key(&val)));
            key_vals.push(val);
        }
        let bucket_key = canonical_parts.join("\0");
        if !groups.contains_key(&bucket_key) {
            let next_groups = groups.len().saturating_add(1);
            if next_groups > accounting.max_output_rows() {
                return Err(ForwardJoinError::BudgetExceeded {
                    limit: "maxOutputRows",
                    phase: ForwardJoinPhase::PostJoinEval,
                    observed: next_groups,
                    max: accounting.max_output_rows(),
                });
            }
        }
        let bucket = groups
            .entry(bucket_key)
            .or_insert_with(|| JoinGroupBucket::new(key_vals));
        bucket.push_row(row);
    }
    Ok(groups)
}

#[allow(clippy::too_many_arguments)]
fn finalize_group_bucket(
    mut bucket: JoinGroupBucket,
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
    mode: NumericMode,
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<PipelineRow, ForwardJoinError> {
    bucket.sort_canonically();

    let mut alias_fields = BTreeMap::new();
    for (key, val) in keys.iter().zip(bucket.key_vals) {
        alias_fields.insert(key.alias.clone(), val);
    }
    for measure in measures {
        let val = eval_measure_v2(
            measure,
            &bucket.rows,
            mode,
            request,
            exact_tracker,
            accounting,
            tracer,
        )?;
        alias_fields.insert(measure.alias.clone(), val);
    }

    let mut preserved_left_grains: Vec<GrainKey> = Vec::new();
    let mut lineage: Vec<JoinRowLineage> = Vec::new();
    let mut evidence_set: BTreeSet<String> = BTreeSet::new();
    for row in bucket.rows {
        preserved_left_grains.extend(row.preserved_left_grains);
        lineage.extend(row.lineage);
        evidence_set.extend(row.evidence_refs);
    }
    preserved_left_grains.sort();
    lineage.sort();

    let grouped_row = PipelineRow {
        left_fields: BTreeMap::new(),
        right_fields: BTreeMap::new(),
        alias_fields,
        raw_join_in_scope: false,
        is_grouped: true,
        preserved_left_grains,
        match_state: None,
        lineage,
        evidence_refs: evidence_set.into_iter().collect(),
    };
    accounting.charge_memory(
        estimate_pipeline_row_bytes(&grouped_row),
        ForwardJoinPhase::PostJoinEval,
    )?;
    Ok(grouped_row)
}

struct JoinGroupBucket {
    key_vals: Vec<Value>,
    rows: Vec<PipelineRow>,
}

impl JoinGroupBucket {
    const fn new(key_vals: Vec<Value>) -> Self {
        Self {
            key_vals,
            rows: Vec::new(),
        }
    }

    fn push_row(&mut self, row: PipelineRow) {
        self.rows.push(row);
    }

    fn sort_canonically(&mut self) {
        self.rows.sort_by(|a, b| {
            a.preserved_left_grains
                .cmp(&b.preserved_left_grains)
                .then_with(|| a.match_state.cmp(&b.match_state))
                .then_with(|| a.canonical_tie_key().cmp(&b.canonical_tie_key()))
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumericMode {
    Exact,
    Binary64Finite,
}

impl NumericMode {
    fn parse(profile: &str) -> Result<Self, ForwardJoinError> {
        match profile {
            EXACT_PROFILE_ID => Ok(Self::Exact),
            KEN_BINARY64_PROFILE_ID => Ok(Self::Binary64Finite),
            other => Err(ForwardJoinError::Exec(
                ExecError::UnsupportedNumericProfile {
                    found: other.to_owned(),
                },
            )),
        }
    }
}

fn expr_references_right_side(expr: &ExprV2) -> bool {
    match expr {
        ExprV2::JoinField { side, .. } => *side == JoinSide::Right,
        ExprV2::AliasRef { .. } | ExprV2::AggregateRef { .. } | ExprV2::Literal { .. } => false,
        ExprV2::Compare { left, right, .. } => {
            expr_references_right_side(left) || expr_references_right_side(right)
        }
        ExprV2::Boolean { args, .. } => args.iter().any(expr_references_right_side),
        ExprV2::IsNull { input, .. } | ExprV2::Like { input, .. } => {
            expr_references_right_side(input)
        }
        ExprV2::In { input, values, .. } => {
            expr_references_right_side(input) || values.iter().any(expr_references_right_side)
        }
    }
}

fn eval_measure_v2(
    measure: &MeasureV2,
    rows: &[PipelineRow],
    mode: NumericMode,
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Value, ForwardJoinError> {
    match measure.op {
        AggregateOp::Count => {
            let mut count: i128 = 0;
            for row in rows {
                check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
                exact_tracker.charge_op().map_err(ExecError::from)?;
                let include = match measure.expr.as_ref() {
                    None => true,
                    Some(e) => !matches!(
                        eval_expr_v2(e, row, exact_tracker, accounting)?,
                        Value::Null
                    ),
                };
                if include {
                    count = count.checked_add(1).ok_or_else(|| {
                        ForwardJoinError::Exec(ExecError::TypeMismatch {
                            detail: "COUNT overflowed i128".to_owned(),
                        })
                    })?;
                }
            }
            Ok(Value::ExactInt(
                ExactBigInt::from_i128(count, exact_tracker).map_err(ExecError::from)?,
            ))
        }
        AggregateOp::Sum => {
            let values = collect_non_null_v2(
                measure,
                rows,
                request,
                exact_tracker,
                accounting,
                tracer,
                false,
            )?;
            eval_sum_v2(&values, mode, exact_tracker)
        }
        AggregateOp::Avg => {
            let values = collect_non_null_v2(
                measure,
                rows,
                request,
                exact_tracker,
                accounting,
                tracer,
                false,
            )?;
            eval_avg_v2(&values, mode, exact_tracker)
        }
        AggregateOp::Min => {
            let values = collect_non_null_v2(
                measure,
                rows,
                request,
                exact_tracker,
                accounting,
                tracer,
                false,
            )?;
            eval_extremum_v2(&values, Ordering::Less, exact_tracker, accounting)
        }
        AggregateOp::Max => {
            let values = collect_non_null_v2(
                measure,
                rows,
                request,
                exact_tracker,
                accounting,
                tracer,
                false,
            )?;
            eval_extremum_v2(&values, Ordering::Greater, exact_tracker, accounting)
        }
        AggregateOp::Median => {
            let values = collect_non_null_v2(
                measure,
                rows,
                request,
                exact_tracker,
                accounting,
                tracer,
                true,
            )?;
            eval_median_v2(&values, mode, exact_tracker)
        }
        other => {
            require_supported_statistic(other.into()).map_err(ExecError::from)?;
            Err(ForwardJoinError::Exec(ExecError::UnsupportedOperator {
                op: "aggregate",
            }))
        }
    }
}

fn collect_non_null_v2(
    measure: &MeasureV2,
    rows: &[PipelineRow],
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
    charge_retained: bool,
) -> Result<Vec<Value>, ForwardJoinError> {
    let expr = measure.expr.as_ref().ok_or_else(|| {
        ForwardJoinError::Exec(ExecError::TypeMismatch {
            detail: format!("measure {:?} requires an input expression", measure.alias),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        let val = eval_expr_v2(expr, row, exact_tracker, accounting)?;
        if !matches!(val, Value::Null) {
            if charge_retained {
                exact_tracker.charge_retained().map_err(ExecError::from)?;
            }
            out.push(val);
        }
    }
    Ok(out)
}

fn eval_sum_v2(
    values: &[Value],
    mode: NumericMode,
    tracker: &mut ExactTracker,
) -> Result<Value, ForwardJoinError> {
    let Some(first) = values.first() else {
        return Ok(Value::Null);
    };
    match mode {
        NumericMode::Exact => match first {
            Value::ExactInt(_) => {
                let mut acc = ExactBigInt::zero();
                for v in values {
                    let Value::ExactInt(i) = v else {
                        return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                            detail: format!("mixed types in exact SUM: {v:?}"),
                        }));
                    };
                    acc = acc.add(i, tracker).map_err(ExecError::from)?;
                }
                Ok(Value::ExactInt(acc))
            }
            Value::ExactRational(_) => {
                let zero = ExactBigInt::zero();
                let one = ExactBigInt::from_i128(1, tracker).map_err(ExecError::from)?;
                let mut acc =
                    ExactBigRational::from_ints(&zero, &one, tracker).map_err(ExecError::from)?;
                for v in values {
                    let Value::ExactRational(r) = v else {
                        return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                            detail: format!("mixed types in exact rational SUM: {v:?}"),
                        }));
                    };
                    acc = acc.add(r, tracker).map_err(ExecError::from)?;
                }
                Ok(Value::ExactRational(acc))
            }
            other => Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                detail: format!("exact SUM does not accept {other:?}"),
            })),
        },
        NumericMode::Binary64Finite => {
            let mut acc =
                binary64::from_f64_normalized(0.0, "sum_init").map_err(ExecError::from)?;
            for v in values {
                tracker.charge_op().map_err(ExecError::from)?;
                let Value::Binary64Finite(f) = v else {
                    return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                        detail: format!("binary64 SUM does not accept {v:?}"),
                    }));
                };
                let rhs =
                    binary64::from_f64_normalized(*f, "sum_operand").map_err(ExecError::from)?;
                acc = binary64::add(acc, rhs).map_err(ExecError::from)?;
            }
            Ok(Value::Binary64Finite(
                binary64::normalize_zero(acc).to_f64(),
            ))
        }
    }
}

fn eval_avg_v2(
    values: &[Value],
    mode: NumericMode,
    tracker: &mut ExactTracker,
) -> Result<Value, ForwardJoinError> {
    if values.is_empty() {
        return Ok(Value::Null);
    }
    let count_i128 = i128::try_from(values.len()).map_err(|_| {
        ForwardJoinError::Exec(ExecError::TypeMismatch {
            detail: "group count exceeds i128".to_owned(),
        })
    })?;
    match mode {
        NumericMode::Exact => match eval_sum_v2(values, mode, tracker)? {
            Value::ExactInt(sum) => {
                let denom = ExactBigInt::from_i128(count_i128, tracker).map_err(ExecError::from)?;
                Ok(Value::ExactRational(
                    sum.div_rational(&denom, tracker).map_err(ExecError::from)?,
                ))
            }
            Value::ExactRational(sum) => {
                let num = ExactBigInt::from_i128(count_i128, tracker).map_err(ExecError::from)?;
                let one = ExactBigInt::from_i128(1, tracker).map_err(ExecError::from)?;
                let denom =
                    ExactBigRational::from_ints(&num, &one, tracker).map_err(ExecError::from)?;
                Ok(Value::ExactRational(
                    sum.div(&denom, tracker).map_err(ExecError::from)?,
                ))
            }
            other => Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                detail: format!("exact AVG received unexpected sum {other:?}"),
            })),
        },
        NumericMode::Binary64Finite => {
            let Value::Binary64Finite(sum_f) = eval_sum_v2(values, mode, tracker)? else {
                return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: "binary64 AVG expected Binary64Finite sum".to_owned(),
                }));
            };
            let sum = binary64::from_f64_normalized(sum_f, "avg_sum").map_err(ExecError::from)?;
            #[allow(clippy::cast_precision_loss)]
            let count = binary64::from_f64_normalized(values.len() as f64, "avg_count")
                .map_err(ExecError::from)?;
            let avg = binary64::div(sum, count).map_err(ExecError::from)?;
            Ok(Value::Binary64Finite(
                binary64::normalize_zero(avg).to_f64(),
            ))
        }
    }
}

fn eval_extremum_v2(
    values: &[Value],
    target: Ordering,
    tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
) -> Result<Value, ForwardJoinError> {
    let Some((first, rest)) = values.split_first() else {
        return Ok(Value::Null);
    };
    let mut best = first;
    for candidate in rest {
        tracker.charge_op().map_err(ExecError::from)?;
        accounting.charge_comparison(ForwardJoinPhase::PostJoinEval)?;
        if cmp_non_null(candidate, best)? == target {
            best = candidate;
        }
    }
    Ok(best.clone())
}

fn eval_median_v2(
    values: &[Value],
    mode: NumericMode,
    tracker: &mut ExactTracker,
) -> Result<Value, ForwardJoinError> {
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
        return Err(ForwardJoinError::Exec(err));
    }
    let n = sorted.len();
    let mid = n / 2;
    if n % 2 == 1 {
        return sorted.get(mid).cloned().ok_or_else(|| {
            ForwardJoinError::Exec(ExecError::TypeMismatch {
                detail: "median index out of range".to_owned(),
            })
        });
    }
    let Some(low) = sorted.get(mid.saturating_sub(1)) else {
        return Ok(Value::Null);
    };
    let Some(high) = sorted.get(mid) else {
        return Ok(Value::Null);
    };
    match (mode, low, high) {
        (NumericMode::Exact, Value::ExactInt(lo), Value::ExactInt(hi)) => Ok(Value::ExactRational(
            even_median_ints(lo, hi, tracker).map_err(ExecError::from)?,
        )),
        (NumericMode::Exact, Value::ExactRational(lo), Value::ExactRational(hi)) => {
            let sum = lo.add(hi, tracker).map_err(ExecError::from)?;
            let two_i = ExactBigInt::from_i128(2, tracker).map_err(ExecError::from)?;
            let one_i = ExactBigInt::from_i128(1, tracker).map_err(ExecError::from)?;
            let two =
                ExactBigRational::from_ints(&two_i, &one_i, tracker).map_err(ExecError::from)?;
            Ok(Value::ExactRational(
                sum.div(&two, tracker).map_err(ExecError::from)?,
            ))
        }
        (NumericMode::Binary64Finite, Value::Binary64Finite(lo), Value::Binary64Finite(hi)) => {
            tracker.charge_op().map_err(ExecError::from)?;
            let a = binary64::from_f64_normalized(*lo, "median_lo").map_err(ExecError::from)?;
            let b = binary64::from_f64_normalized(*hi, "median_hi").map_err(ExecError::from)?;
            let sum = binary64::add(a, b).map_err(ExecError::from)?;
            let two = binary64::from_f64_normalized(2.0, "median_two").map_err(ExecError::from)?;
            let mid_val = binary64::div(sum, two).map_err(ExecError::from)?;
            Ok(Value::Binary64Finite(
                binary64::normalize_zero(mid_val).to_f64(),
            ))
        }
        _ => Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
            detail: format!("cannot compute MEDIAN for {low:?} and {high:?} under {mode:?}"),
        })),
    }
}

fn eval_expr_v2(
    expr: &ExprV2,
    row: &PipelineRow,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
) -> Result<Value, ForwardJoinError> {
    match expr {
        ExprV2::JoinField { side, field_id, .. } => resolve_join_field_value(*side, field_id, row),
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => row
            .alias_fields
            .get(alias)
            .cloned()
            .ok_or_else(|| ForwardJoinError::MissingField {
                side: None,
                field_id: alias.clone(),
            }),
        ExprV2::Literal { value } => eval_literal_value(value, exact_tracker),
        ExprV2::Compare { cmp, left, right } => {
            let l = eval_expr_v2(left, row, exact_tracker, accounting)?;
            let r = eval_expr_v2(right, row, exact_tracker, accounting)?;
            accounting.charge_comparison(ForwardJoinPhase::PostJoinEval)?;
            if matches!(l, Value::Null) || matches!(r, Value::Null) {
                return Ok(Value::Null);
            }
            let ord = cmp_non_null(&l, &r)?;
            Ok(Value::Bool(apply_compare_op(*cmp, ord)))
        }
        ExprV2::Boolean { bool_op, args } => {
            eval_boolean_v2(*bool_op, args, row, exact_tracker, accounting)
        }
        ExprV2::IsNull { input, negated } => {
            let val = eval_expr_v2(input, row, exact_tracker, accounting)?;
            let is_null = matches!(val, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        ExprV2::In {
            input,
            values,
            negated,
        } => eval_in_v2(input, values, *negated, row, exact_tracker, accounting),
        ExprV2::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => eval_like_v2(
            input,
            pattern,
            *case_insensitive,
            *negated,
            row,
            exact_tracker,
            accounting,
        ),
    }
}

fn resolve_join_field_value(
    side: JoinSide,
    field_id: &str,
    row: &PipelineRow,
) -> Result<Value, ForwardJoinError> {
    if !row.raw_join_in_scope {
        return Err(ForwardJoinError::MissingField {
            side: Some(side),
            field_id: field_id.to_owned(),
        });
    }
    match side {
        JoinSide::Left => {
            row.left_fields
                .get(field_id)
                .cloned()
                .ok_or_else(|| ForwardJoinError::MissingField {
                    side: Some(JoinSide::Left),
                    field_id: field_id.to_owned(),
                })
        }
        JoinSide::Right => {
            if matches!(row.match_state, Some(JoinMatchState::Unmatched { .. })) {
                return Ok(Value::Null);
            }
            row.right_fields
                .get(field_id)
                .cloned()
                .ok_or_else(|| ForwardJoinError::MissingField {
                    side: Some(JoinSide::Right),
                    field_id: field_id.to_owned(),
                })
        }
    }
}

fn eval_in_v2(
    input: &ExprV2,
    values: &[ExprV2],
    negated: bool,
    row: &PipelineRow,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
) -> Result<Value, ForwardJoinError> {
    let target = eval_expr_v2(input, row, exact_tracker, accounting)?;
    if matches!(target, Value::Null) {
        return Ok(Value::Null);
    }
    let mut saw_null = false;
    for v in values {
        let item = eval_expr_v2(v, row, exact_tracker, accounting)?;
        accounting.charge_comparison(ForwardJoinPhase::PostJoinEval)?;
        if matches!(item, Value::Null) {
            saw_null = true;
            continue;
        }
        if cmp_non_null(&target, &item)? == Ordering::Equal {
            return Ok(Value::Bool(!negated));
        }
    }
    Ok(if saw_null {
        Value::Null
    } else {
        Value::Bool(negated)
    })
}

fn eval_like_v2(
    input: &ExprV2,
    pattern: &str,
    case_insensitive: bool,
    negated: bool,
    row: &PipelineRow,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
) -> Result<Value, ForwardJoinError> {
    if case_insensitive {
        return Err(ForwardJoinError::UnsupportedExpression {
            detail: "case-insensitive LIKE (locale folding) is forbidden in v2 join queries"
                .to_owned(),
        });
    }
    let val = eval_expr_v2(input, row, exact_tracker, accounting)?;
    accounting.charge_comparison(ForwardJoinPhase::PostJoinEval)?;
    match val {
        Value::Null => Ok(Value::Null),
        Value::String(text) => {
            let matched = sql_like_exact(&text, pattern);
            Ok(Value::Bool(if negated { !matched } else { matched }))
        }
        other => Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
            detail: format!("LIKE expects string operand, found {other:?}"),
        })),
    }
}

fn eval_boolean_v2(
    op: BooleanOp,
    args: &[ExprV2],
    row: &PipelineRow,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
) -> Result<Value, ForwardJoinError> {
    match op {
        BooleanOp::Not => {
            let Some(first) = args.first() else {
                return Err(ForwardJoinError::UnsupportedExpression {
                    detail: "NOT requires one operand".to_owned(),
                });
            };
            match eval_expr_v2(first, row, exact_tracker, accounting)? {
                Value::Bool(b) => Ok(Value::Bool(!b)),
                Value::Null => Ok(Value::Null),
                other => Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("NOT expected boolean, found {other:?}"),
                })),
            }
        }
        BooleanOp::And => {
            let mut saw_null = false;
            for arg in args {
                match eval_expr_v2(arg, row, exact_tracker, accounting)? {
                    Value::Bool(false) => return Ok(Value::Bool(false)),
                    Value::Bool(true) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                            detail: format!("AND expected boolean, found {other:?}"),
                        }));
                    }
                }
            }
            Ok(if saw_null {
                Value::Null
            } else {
                Value::Bool(true)
            })
        }
        BooleanOp::Or => {
            let mut saw_null = false;
            for arg in args {
                match eval_expr_v2(arg, row, exact_tracker, accounting)? {
                    Value::Bool(true) => return Ok(Value::Bool(true)),
                    Value::Bool(false) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                            detail: format!("OR expected boolean, found {other:?}"),
                        }));
                    }
                }
            }
            Ok(if saw_null {
                Value::Null
            } else {
                Value::Bool(false)
            })
        }
    }
}

fn compare_sort_tuples_v2(a: &[Value], b: &[Value], keys: &[SortKeyV2]) -> Ordering {
    for ((av, bv), key) in a.iter().zip(b.iter()).zip(keys.iter()) {
        let ord = match (av, bv) {
            (Value::Null, Value::Null) => Ordering::Equal,
            (Value::Null, _) => match key.nulls {
                NullsOrder::First => Ordering::Less,
                NullsOrder::Last => Ordering::Greater,
            },
            (_, Value::Null) => match key.nulls {
                NullsOrder::First => Ordering::Greater,
                NullsOrder::Last => Ordering::Less,
            },
            _ => {
                let raw = cmp_non_null(av, bv)
                    .unwrap_or_else(|_| value_debug_key(av).cmp(&value_debug_key(bv)));
                match key.direction {
                    SortDirection::Asc => raw,
                    SortDirection::Desc => raw.reverse(),
                }
            }
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}
