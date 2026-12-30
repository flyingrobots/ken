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

use crate::exec::{ExecError, Value, cmp_non_null};
use crate::forward_join::index::{
    BudgetTracker, PipelineRow, apply_compare_op, estimate_pipeline_row_bytes,
    estimate_value_bytes, eval_literal_value, sql_like_exact,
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
    let (rows, _) = eval_post_join_with_provenance(
        node,
        joined_rows,
        request,
        exact_tracker,
        accounting,
        tracer,
    )?;
    Ok(rows)
}

fn eval_post_join_with_provenance(
    node: &QueryNodeV2,
    joined_rows: Vec<PipelineRow>,
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<(Vec<PipelineRow>, BTreeSet<String>), ForwardJoinError> {
    check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
    match node {
        QueryNodeV2::Join(_) => Ok((joined_rows, BTreeSet::new())),
        QueryNodeV2::Filter { input, predicate } => {
            let (rows, right_aliases) = eval_post_join_with_provenance(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            let filtered =
                eval_post_filter(rows, predicate, request, exact_tracker, accounting, tracer)?;
            Ok((filtered, right_aliases))
        }
        QueryNodeV2::Project { input, fields } => {
            let (rows, right_aliases) = eval_post_join_with_provenance(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            let next_right_aliases: BTreeSet<String> = fields
                .iter()
                .filter(|field| expr_references_right_side(&field.expr, &right_aliases))
                .map(|field| field.alias.clone())
                .collect();
            let projected =
                eval_post_project(rows, fields, request, exact_tracker, accounting, tracer)?;
            Ok((projected, next_right_aliases))
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            let (rows, right_aliases) = eval_post_join_with_provenance(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            let grouped = eval_post_group(
                rows,
                keys,
                measures,
                &right_aliases,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            let next_right_aliases: BTreeSet<String> = keys
                .iter()
                .filter(|key| expr_references_right_side(&key.expr, &right_aliases))
                .map(|key| key.alias.clone())
                .collect();
            Ok((grouped, next_right_aliases))
        }
        QueryNodeV2::Sort { input, keys } => {
            let (rows, right_aliases) = eval_post_join_with_provenance(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            let sorted = eval_post_sort(rows, keys, request, exact_tracker, accounting, tracer)?;
            Ok((sorted, right_aliases))
        }
        QueryNodeV2::Limit { input, count } => {
            let (rows, right_aliases) = eval_post_join_with_provenance(
                input,
                joined_rows,
                request,
                exact_tracker,
                accounting,
                tracer,
            )?;
            let limit = usize::try_from(*count).unwrap_or(usize::MAX);
            Ok((rows.into_iter().take(limit).collect(), right_aliases))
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
        let mut eval_ctx = PostEvalContext {
            request,
            exact_tracker,
            accounting,
            tracer,
        };
        match eval_expr_v2(predicate, &row, &mut eval_ctx)? {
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
        {
            let mut eval_ctx = PostEvalContext {
                request,
                exact_tracker,
                accounting,
                tracer,
            };
            for field in fields {
                let val = eval_expr_v2(&field.expr, &row, &mut eval_ctx)?;
                projected.insert(field.alias.clone(), val);
            }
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
        let mut sort_key_bytes = 24usize;
        {
            let mut eval_ctx = PostEvalContext {
                request,
                exact_tracker,
                accounting,
                tracer,
            };
            for key in keys {
                let val = eval_expr_v2(&key.expr, &row, &mut eval_ctx)?;
                sort_key_bytes = sort_key_bytes.saturating_add(estimate_value_bytes(&val));
                sort_vals.push(val);
            }
        }
        let tie = row.canonical_tie_key();
        sort_key_bytes = sort_key_bytes.saturating_add(tie.len()).saturating_add(24);
        accounting.charge_memory(sort_key_bytes, ForwardJoinPhase::PostJoinEval)?;
        keyed.push((sort_vals, tie, row));
    }

    let sorted = try_merge_sort(keyed, &mut |(a_vals, a_tie, a_row),
                                             (b_vals, b_tie, b_row)|
     -> Result<Ordering, ForwardJoinError> {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        let tuple_ord = if keys.is_empty() {
            accounting.charge_comparison(ForwardJoinPhase::PostJoinEval)?;
            Ordering::Equal
        } else {
            compare_sort_tuples_v2(a_vals, b_vals, keys, accounting)?
        };
        Ok(tuple_ord
            .then_with(|| {
                a_row
                    .preserved_left_grains
                    .cmp(&b_row.preserved_left_grains)
            })
            .then_with(|| a_row.match_state.cmp(&b_row.match_state))
            .then_with(|| a_tie.cmp(b_tie)))
    })?;

    Ok(sorted.into_iter().map(|(_, _, row)| row).collect())
}

#[allow(clippy::too_many_arguments)]
fn eval_post_group(
    rows: Vec<PipelineRow>,
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
    right_aliases: &BTreeSet<String>,
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<PipelineRow>, ForwardJoinError> {
    let mode = NumericMode::parse(&request.ir.numeric_profile)?;
    validate_group_measures(measures, right_aliases)?;

    if rows.is_empty() {
        return empty_group_output(keys, measures, accounting);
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

fn validate_group_measures(
    measures: &[MeasureV2],
    right_aliases: &BTreeSet<String>,
) -> Result<(), ForwardJoinError> {
    for measure in measures {
        require_supported_statistic(measure.op.into()).map_err(ExecError::from)?;
        if let Some(ref expr) = measure.expr
            && expr_references_right_side(expr, right_aliases)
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

fn empty_group_output(
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
    accounting: &mut BudgetTracker,
) -> Result<Vec<PipelineRow>, ForwardJoinError> {
    if !keys.is_empty() {
        return Ok(Vec::new());
    }
    accounting.check_output_rows(1, ForwardJoinPhase::PostJoinEval)?;
    let mut alias_fields = BTreeMap::new();
    for measure in measures {
        let empty_val = match measure.op {
            AggregateOp::Count => Value::ExactInt(ExactBigInt::zero()),
            _ => Value::Null,
        };
        alias_fields.insert(measure.alias.clone(), empty_val);
    }
    let row = PipelineRow {
        left_fields: BTreeMap::new(),
        right_fields: BTreeMap::new(),
        alias_fields,
        raw_join_in_scope: false,
        is_grouped: true,
        preserved_left_grains: Vec::new(),
        match_state: None,
        lineage: Vec::new(),
        evidence_refs: Vec::new(),
    };
    accounting.charge_memory(
        estimate_pipeline_row_bytes(&row),
        ForwardJoinPhase::PostJoinEval,
    )?;
    Ok(vec![row])
}

#[derive(Debug, Clone, Copy)]
struct OrderedFiniteF64(f64);

impl OrderedFiniteF64 {
    fn try_new(value: f64) -> Result<Self, ForwardJoinError> {
        if !value.is_finite() {
            return Err(ForwardJoinError::Exec(ExecError::NonFinite));
        }
        let normalized = if value == 0.0 { 0.0 } else { value };
        Ok(Self(normalized))
    }

    const fn get(self) -> f64 {
        self.0
    }
}

impl PartialEq for OrderedFiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.total_cmp(&other.0) == Ordering::Equal
    }
}

impl Eq for OrderedFiniteF64 {}

impl PartialOrd for OrderedFiniteF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrderedFiniteF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonicalGroupKey {
    Null,
    Bool(bool),
    String(String),
    ExactInt(ExactBigInt),
    ExactRational(ExactBigRational),
    Binary64Finite(OrderedFiniteF64),
}

fn canonicalize_group_key(val: Value) -> Result<(CanonicalGroupKey, Value), ForwardJoinError> {
    match val {
        Value::Null => Ok((CanonicalGroupKey::Null, Value::Null)),
        Value::Bool(b) => Ok((CanonicalGroupKey::Bool(b), Value::Bool(b))),
        Value::String(s) => Ok((CanonicalGroupKey::String(s.clone()), Value::String(s))),
        Value::ExactInt(i) => Ok((CanonicalGroupKey::ExactInt(i.clone()), Value::ExactInt(i))),
        Value::ExactRational(r) => Ok((
            CanonicalGroupKey::ExactRational(r.clone()),
            Value::ExactRational(r),
        )),
        Value::Binary64Finite(f) => {
            let ordered = OrderedFiniteF64::try_new(f)?;
            Ok((
                CanonicalGroupKey::Binary64Finite(ordered),
                Value::Binary64Finite(ordered.get()),
            ))
        }
    }
}

fn estimate_canonical_group_key_bytes(keys: &[CanonicalGroupKey]) -> usize {
    keys.iter().fold(24usize, |acc, k| {
        let item = match k {
            CanonicalGroupKey::Null
            | CanonicalGroupKey::Bool(_)
            | CanonicalGroupKey::Binary64Finite(_) => 16,
            CanonicalGroupKey::String(s) => 24usize.saturating_add(s.len()),
            CanonicalGroupKey::ExactInt(i) => 24usize.saturating_add(i.to_canonical_string().len()),
            CanonicalGroupKey::ExactRational(r) => 32usize
                .saturating_add(r.num_string().len())
                .saturating_add(r.den_string().len()),
        };
        acc.saturating_add(item)
    })
}

fn partition_group_buckets(
    rows: Vec<PipelineRow>,
    keys: &[GroupKeyV2],
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<BTreeMap<Vec<CanonicalGroupKey>, JoinGroupBucket>, ForwardJoinError> {
    let mut groups: BTreeMap<Vec<CanonicalGroupKey>, JoinGroupBucket> = BTreeMap::new();
    for row in rows {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        let mut key_vals = Vec::with_capacity(keys.len());
        let mut bucket_key = Vec::with_capacity(keys.len());
        {
            let mut eval_ctx = PostEvalContext {
                request,
                exact_tracker,
                accounting,
                tracer,
            };
            for key in keys {
                let val = eval_expr_v2(&key.expr, &row, &mut eval_ctx)?;
                let (canonical_key, normalized_val) = canonicalize_group_key(val)?;
                bucket_key.push(canonical_key);
                key_vals.push(normalized_val);
            }
        }
        if !groups.contains_key(&bucket_key) {
            let next_groups = groups.len().saturating_add(1);
            accounting.check_output_rows(next_groups, ForwardJoinPhase::PostJoinEval)?;
            let key_vals_bytes = key_vals.iter().fold(24usize, |acc, v| {
                acc.saturating_add(estimate_value_bytes(v))
            });
            let bucket_overhead = estimate_canonical_group_key_bytes(&bucket_key)
                .saturating_add(key_vals_bytes)
                .saturating_add(32);
            accounting.charge_memory(bucket_overhead, ForwardJoinPhase::PostJoinEval)?;
        }
        accounting.charge_memory(
            estimate_pipeline_row_bytes(&row),
            ForwardJoinPhase::PostJoinEval,
        )?;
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

fn expr_references_right_side(expr: &ExprV2, right_aliases: &BTreeSet<String>) -> bool {
    match expr {
        ExprV2::JoinField { side, .. } => *side == JoinSide::Right,
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            right_aliases.contains(alias)
        }
        ExprV2::Literal { .. } => false,
        ExprV2::Compare { left, right, .. } => {
            expr_references_right_side(left, right_aliases)
                || expr_references_right_side(right, right_aliases)
        }
        ExprV2::Boolean { args, .. } => args
            .iter()
            .any(|arg| expr_references_right_side(arg, right_aliases)),
        ExprV2::IsNull { input, .. } | ExprV2::Like { input, .. } => {
            expr_references_right_side(input, right_aliases)
        }
        ExprV2::In { input, values, .. } => {
            expr_references_right_side(input, right_aliases)
                || values
                    .iter()
                    .any(|val| expr_references_right_side(val, right_aliases))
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
                    Some(e) => {
                        let mut eval_ctx = PostEvalContext {
                            request,
                            exact_tracker,
                            accounting,
                            tracer,
                        };
                        !matches!(eval_expr_v2(e, row, &mut eval_ctx)?, Value::Null)
                    }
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
            eval_median_v2(&values, mode, request, exact_tracker, accounting, tracer)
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
        let val = {
            let mut eval_ctx = PostEvalContext {
                request,
                exact_tracker,
                accounting,
                tracer,
            };
            eval_expr_v2(expr, row, &mut eval_ctx)?
        };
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

fn validate_median_values(
    values: &[Value],
    mode: NumericMode,
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<Value>, ForwardJoinError> {
    let mut validated = Vec::with_capacity(values.len());
    for value in values {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        exact_tracker.charge_op().map_err(ExecError::from)?;
        match (mode, value) {
            (NumericMode::Exact, Value::ExactInt(_) | Value::ExactRational(_)) => {
                validated.push(value.clone());
            }
            (NumericMode::Binary64Finite, Value::Binary64Finite(f)) => {
                let normalized =
                    binary64::from_f64_normalized(*f, "median_operand").map_err(ExecError::from)?;
                validated.push(Value::Binary64Finite(normalized.to_f64()));
            }
            _ => {
                return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("cannot compute MEDIAN for {value:?} under {mode:?}"),
                }));
            }
        }
    }
    Ok(validated)
}

fn eval_median_v2(
    values: &[Value],
    mode: NumericMode,
    request: &ForwardJoinDispatchRequest<'_>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Value, ForwardJoinError> {
    if values.is_empty() {
        return Ok(Value::Null);
    }
    let validated = validate_median_values(values, mode, request, exact_tracker, tracer)?;
    let sorted = try_merge_sort(validated, &mut |a, b| {
        check_cancelled(request, ForwardJoinPhase::PostJoinEval, tracer)?;
        exact_tracker.charge_op().map_err(ExecError::from)?;
        accounting.charge_comparison(ForwardJoinPhase::PostJoinEval)?;
        cmp_non_null(a, b).map_err(ForwardJoinError::from)
    })?;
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
            even_median_ints(lo, hi, exact_tracker).map_err(ExecError::from)?,
        )),
        (NumericMode::Exact, Value::ExactRational(lo), Value::ExactRational(hi)) => {
            let sum = lo.add(hi, exact_tracker).map_err(ExecError::from)?;
            let two_i = ExactBigInt::from_i128(2, exact_tracker).map_err(ExecError::from)?;
            let one_i = ExactBigInt::from_i128(1, exact_tracker).map_err(ExecError::from)?;
            let two = ExactBigRational::from_ints(&two_i, &one_i, exact_tracker)
                .map_err(ExecError::from)?;
            Ok(Value::ExactRational(
                sum.div(&two, exact_tracker).map_err(ExecError::from)?,
            ))
        }
        (NumericMode::Binary64Finite, Value::Binary64Finite(lo), Value::Binary64Finite(hi)) => {
            exact_tracker.charge_op().map_err(ExecError::from)?;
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

struct PostEvalContext<'a, 'req> {
    request: &'a ForwardJoinDispatchRequest<'req>,
    exact_tracker: &'a mut ExactTracker,
    accounting: &'a mut BudgetTracker,
    tracer: Option<&'a ForwardJoinTracer>,
}

fn eval_expr_v2(
    expr: &ExprV2,
    row: &PipelineRow,
    ctx: &mut PostEvalContext<'_, '_>,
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
        ExprV2::Literal { value } => eval_literal_value(value, ctx.exact_tracker),
        ExprV2::Compare { cmp, left, right } => {
            let l = eval_expr_v2(left, row, ctx)?;
            let r = eval_expr_v2(right, row, ctx)?;
            ctx.accounting
                .charge_comparison(ForwardJoinPhase::PostJoinEval)?;
            if matches!(l, Value::Null) || matches!(r, Value::Null) {
                return Ok(Value::Null);
            }
            let ord = cmp_non_null(&l, &r)?;
            Ok(Value::Bool(apply_compare_op(*cmp, ord)))
        }
        ExprV2::Boolean { bool_op, args } => eval_boolean_v2(*bool_op, args, row, ctx),
        ExprV2::IsNull { input, negated } => {
            let val = eval_expr_v2(input, row, ctx)?;
            let is_null = matches!(val, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        ExprV2::In {
            input,
            values,
            negated,
        } => eval_in_v2(input, values, *negated, row, ctx),
        ExprV2::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => eval_like_v2(input, pattern, *case_insensitive, *negated, row, ctx),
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
    ctx: &mut PostEvalContext<'_, '_>,
) -> Result<Value, ForwardJoinError> {
    let target = eval_expr_v2(input, row, ctx)?;
    if matches!(target, Value::Null) {
        return Ok(Value::Null);
    }
    let mut saw_null = false;
    for v in values {
        let item = eval_expr_v2(v, row, ctx)?;
        ctx.accounting
            .charge_comparison(ForwardJoinPhase::PostJoinEval)?;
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
    ctx: &mut PostEvalContext<'_, '_>,
) -> Result<Value, ForwardJoinError> {
    if case_insensitive {
        return Err(ForwardJoinError::UnsupportedExpression {
            detail: "case-insensitive LIKE (locale folding) is forbidden in v2 join queries"
                .to_owned(),
        });
    }
    let val = eval_expr_v2(input, row, ctx)?;
    match val {
        Value::Null => {
            ctx.accounting
                .charge_comparison(ForwardJoinPhase::PostJoinEval)?;
            Ok(Value::Null)
        }
        Value::String(text) => {
            let matched = sql_like_exact(
                &text,
                pattern,
                ctx.request,
                ctx.accounting,
                ForwardJoinPhase::PostJoinEval,
                ctx.tracer,
            )?;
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
    ctx: &mut PostEvalContext<'_, '_>,
) -> Result<Value, ForwardJoinError> {
    match op {
        BooleanOp::Not => {
            let Some(first) = args.first() else {
                return Err(ForwardJoinError::UnsupportedExpression {
                    detail: "NOT requires one operand".to_owned(),
                });
            };
            match eval_expr_v2(first, row, ctx)? {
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
                match eval_expr_v2(arg, row, ctx)? {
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
                match eval_expr_v2(arg, row, ctx)? {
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

fn try_merge_sort<T, E, F>(mut items: Vec<T>, compare: &mut F) -> Result<Vec<T>, E>
where
    F: FnMut(&T, &T) -> Result<Ordering, E>,
{
    if items.len() <= 1 {
        return Ok(items);
    }
    let mid = items.len() / 2;
    let right = items.split_off(mid);
    let left_sorted = try_merge_sort(items, compare)?;
    let right_sorted = try_merge_sort(right, compare)?;

    let mut left_iter = left_sorted.into_iter().peekable();
    let mut right_iter = right_sorted.into_iter().peekable();
    let mut merged = Vec::with_capacity(left_iter.len().saturating_add(right_iter.len()));

    loop {
        match (left_iter.peek(), right_iter.peek()) {
            (Some(l), Some(r)) => {
                if compare(l, r)? == Ordering::Greater {
                    if let Some(item) = right_iter.next() {
                        merged.push(item);
                    }
                } else if let Some(item) = left_iter.next() {
                    merged.push(item);
                }
            }
            (Some(_), None) => {
                merged.extend(left_iter);
                break;
            }
            (None, Some(_)) => {
                merged.extend(right_iter);
                break;
            }
            (None, None) => break,
        }
    }
    Ok(merged)
}

fn compare_sort_tuples_v2(
    a: &[Value],
    b: &[Value],
    keys: &[SortKeyV2],
    accounting: &mut BudgetTracker,
) -> Result<Ordering, ForwardJoinError> {
    for ((av, bv), key) in a.iter().zip(b.iter()).zip(keys.iter()) {
        accounting.charge_comparison(ForwardJoinPhase::PostJoinEval)?;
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
                let raw = cmp_non_null(av, bv)?;
                match key.direction {
                    SortDirection::Asc => raw,
                    SortDirection::Desc => raw.reverse(),
                }
            }
        };
        if ord != Ordering::Equal {
            return Ok(ord);
        }
    }
    Ok(Ordering::Equal)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::AtomicBool;

    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::containment::SegmentRow;
    use ken_compiler::evidence::{
        AuthorityKind, CanonicalValue, CompletenessKind, ObservationKind,
    };
    use ken_compiler::join_coverage::{
        CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
        CheckedJoinExecutionContext, CountingJoinProvider, CutBoundJoinProvider,
        JoinCoverageBudget, JoinEvidenceProducerAuth, JoinMatchCoverageMode, JoinMatchWitness,
        JoinProducerRequest, JoinProducerSigningMode, JoinSubjectBinding, LeftInputEvidence,
        OfflineJoinWitnessVerifier, RightMatchEvidence, admit_join_checked, produce_join_evidence,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, PinnedCatalogPair,
        TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey, UtcTimestamp,
        trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AudienceGrant, CheckedAuthorization, DATA_QUERY_IR_V2_VERSION, DiagnosticDisclosurePolicy,
        JOIN_EXECUTION_PROFILE_V2, JoinAuthorizationPolicy, JoinDirection, JoinEqualityPair,
        JoinKind, JoinNode, JoinOperand, Layer, QueryIrV2, RelationRef, SemanticType,
    };
    use ken_numeric::ExactBudget;

    use super::*;
    use crate::exec::ExecContext;
    use crate::forward_join::{ForwardJoinBudget, GrainScalar};

    const BASE_CATALOG_JSON: &str =
        include_str!("../../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const COMPANION_CATALOG_JSON: &str =
        include_str!("../../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const CUT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const ADMISSION_POLICY_DIGEST: &str =
        "6666666666666666666666666666666666666666666666666666666666666666";
    const SECRET_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    struct UnitEvalFixture {
        checked: CheckedJoinExecutionContext,
        match_witness: JoinMatchWitness,
        catalog_pair: CheckedCatalogPair,
        ir: QueryIrV2,
        left_subject: JoinSubjectBinding,
        right_subject: JoinSubjectBinding,
        pinned: PinnedCatalogPair,
        join_auth: JoinAuthorizationPolicy,
        checked_auth: CheckedAuthorization,
        snapshot_digest: String,
        dispatch_time: UtcTimestamp,
        exec_ctx: ExecContext,
    }

    fn build_unit_trust_snapshot(
        verifier: &mut OfflineJoinWitnessVerifier,
    ) -> Result<(TrustSnapshot, String), Box<dyn std::error::Error>> {
        let key_digest = verifier.register_key("key-unit", KEN_HMAC_SHA256_ALG, SECRET_HEX)?;
        let snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "trust-unit".to_owned(),
            valid_from: "2026-01-01T00:00:00Z".to_owned(),
            valid_until: "2026-12-31T23:59:59Z".to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: "issuer-unit".to_owned(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![AuthorityKind::Attested],
                    allowed_verifier_profiles: vec!["ken.verifier/v1".to_owned()],
                    allowed_providers: vec!["parley-vous".to_owned()],
                    allowed_namespaces: vec!["storeA".to_owned()],
                    allowed_audiences: vec!["aud".to_owned()],
                    allowed_layers: vec![Layer::Silver],
                    allowed_relations: vec!["Customer".to_owned(), "Order".to_owned()],
                    allowed_claim_kinds: vec![
                        CompletenessKind::CompleteRelation,
                        CompletenessKind::CompleteKeySet,
                        CompletenessKind::EmptyCompleteRange,
                    ],
                    allowed_scope_digests: Vec::new(),
                },
                pinned_keys: vec![TrustedKey {
                    key_id: "key-unit".to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2026-12-31T23:59:59Z".to_owned()),
                revoked: false,
            }],
            revoked_issuers: Vec::new(),
            revoked_key_ids: Vec::new(),
            snapshot_digest: None,
        };
        let snapshot_digest = trust_snapshot_digest_hex(&snapshot)?;
        Ok((snapshot, snapshot_digest))
    }

    fn build_unit_checked_auth() -> CheckedAuthorization {
        CheckedAuthorization {
            audience: "aud".to_owned(),
            population_scope: "storeA".to_owned(),
            grant: AudienceGrant::Entitled,
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ]),
            authorized_relations: BTreeSet::from(["Customer".to_owned(), "Order".to_owned()]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        }
    }

    fn build_unit_seg_provider(
        ts_cut: UtcTimestamp,
    ) -> Result<CutBoundJoinProvider, Box<dyn std::error::Error>> {
        let mut seg_provider = CutBoundJoinProvider::new(
            "parley-vous",
            "storeA",
            CUT_A,
            ts_cut,
            "ken.resolver/v1",
            "branch:main",
        )?;
        seg_provider.insert_relation("Order", Vec::new())?;
        seg_provider.insert_relation(
            "Customer",
            vec![SegmentRow {
                values: BTreeMap::from([
                    ("id".to_owned(), CanonicalValue::String("A".to_owned())),
                    (
                        "region".to_owned(),
                        CanonicalValue::String("us-east".to_owned()),
                    ),
                ]),
            }],
        )?;
        Ok(seg_provider)
    }

    fn build_unit_producer_auth(
        snapshot_digest: &str,
        valid_from: UtcTimestamp,
        valid_until: UtcTimestamp,
    ) -> JoinEvidenceProducerAuth {
        JoinEvidenceProducerAuth {
            issuer_id: "issuer-unit".to_owned(),
            verifier_profile_id: "ken.verifier/v1".to_owned(),
            trust_snapshot_digest: snapshot_digest.to_owned(),
            valid_from,
            valid_until,
            signing_mode: JoinProducerSigningMode::Attested {
                key_id: "key-unit".to_owned(),
                algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                secret_hex: SECRET_HEX.to_owned(),
            },
        }
    }

    fn build_unit_subject(relation: &str, cut_timestamp: UtcTimestamp) -> JoinSubjectBinding {
        JoinSubjectBinding {
            relation: relation.to_owned(),
            layer: Layer::Silver,
            provider_kind: "parley-vous".to_owned(),
            namespace: "storeA".to_owned(),
            native_cut_digest: CUT_A.to_owned(),
            cut_timestamp,
            resolver_version: "ken.resolver/v1".to_owned(),
            branch_id: "branch:main".to_owned(),
        }
    }

    impl UnitEvalFixture {
        fn build() -> Result<Self, Box<dyn std::error::Error>> {
            let pair = load_checked_catalog_pair_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)?;
            let pinned = PinnedCatalogPair::new(pair.base_digest(), pair.companion_digest())?;
            let ts_valid_from = UtcTimestamp::parse("2026-01-01T00:00:00Z")?;
            let ts_cut = UtcTimestamp::parse("2026-06-15T12:00:00Z")?;
            let ts_dispatch = UtcTimestamp::parse("2026-06-15T12:05:00Z")?;
            let ts_valid_until = UtcTimestamp::parse("2026-12-31T23:59:59Z")?;

            let mut verifier = OfflineJoinWitnessVerifier::new();
            let (snapshot, snapshot_digest) = build_unit_trust_snapshot(&mut verifier)?;
            let checked_auth = build_unit_checked_auth();
            let join = dummy_join_node();
            let ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Join(join.clone()),
            };
            let left_subject = build_unit_subject("Order", ts_cut);
            let right_subject = build_unit_subject("Customer", ts_cut);
            let join_auth =
                JoinAuthorizationPolicy::allow(&join.relationship, join.kind, join.direction);
            let seg_provider = build_unit_seg_provider(ts_cut)?;
            let spy = CountingJoinProvider::new(&seg_provider);
            let prod_auth =
                build_unit_producer_auth(&snapshot_digest, ts_valid_from, ts_valid_until);
            let cancelled = AtomicBool::new(false);
            let produced = produce_join_evidence(
                &JoinProducerRequest {
                    ir: &ir,
                    catalog_pair: &pair,
                    left_subject: &left_subject,
                    right_subject: &right_subject,
                    join_authorization: &join_auth,
                    checked_authorization: &checked_auth,
                    desired_mode: JoinMatchCoverageMode::EmptyLeftNoScan,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &prod_auth,
                    cancelled: &cancelled,
                },
                &spy,
            )?;
            let outcome = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &ir,
                    catalog_pair: &pair,
                    left_subject: &left_subject,
                    right_subject: &right_subject,
                    join_authorization: &join_auth,
                    checked_authorization: &checked_auth,
                    trust_snapshot: &snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts_cut,
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &produced.left_witness,
                        proof: &produced.left_proof,
                        rows: &produced.left_rows,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &produced.match_witness,
                        proof: &produced.match_proof,
                        full_right_coverage: produced
                            .right_full_witness
                            .as_ref()
                            .map(|(w, p)| (w, p)),
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &verifier,
                &verifier,
            );
            let checked = match outcome {
                CheckedJoinAdmissionOutcome::Admitted(ctx) => *ctx,
                other => return Err(format!("expected Admitted, got {other:?}").into()),
            };
            Ok(Self {
                checked,
                match_witness: produced.match_witness,
                catalog_pair: pair,
                ir,
                left_subject,
                right_subject,
                pinned,
                join_auth,
                checked_auth,
                snapshot_digest,
                dispatch_time: ts_dispatch,
                exec_ctx: ExecContext::with_scopes(["Customer", "Order"]),
            })
        }

        fn eval(
            &self,
            node: &QueryNodeV2,
            rows: Vec<PipelineRow>,
            budget: ForwardJoinBudget,
        ) -> Result<Vec<PipelineRow>, ForwardJoinError> {
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &self.left_subject,
                right_subject: &self.right_subject,
                catalog_pair: &self.pinned,
                join_authorization: &self.join_auth,
                checked_authorization: &self.checked_auth,
                trust_snapshot_digest: &self.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: self.dispatch_time,
                cancelled: &self.exec_ctx.cancelled,
            };
            let request = ForwardJoinDispatchRequest {
                checked: &self.checked,
                match_witness: &self.match_witness,
                catalog_pair: &self.catalog_pair,
                ir: &self.ir,
                contracts: &contracts,
                exec_ctx: &self.exec_ctx,
                budget,
            };
            let mut exact_tracker = ExactTracker::new(budget.exact_budget);
            let mut accounting = BudgetTracker::new(budget);
            eval_post_join_node(
                node,
                rows,
                &request,
                &mut exact_tracker,
                &mut accounting,
                None,
            )
        }
    }

    fn dummy_join_node() -> JoinNode {
        JoinNode {
            kind: JoinKind::Inner,
            relationship: "purchase".to_owned(),
            direction: JoinDirection::Forward,
            left: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Order".to_owned(),
                    schema_digest: None,
                },
            },
            right: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Customer".to_owned(),
                    schema_digest: None,
                },
            },
            equality_pairs: vec![JoinEqualityPair {
                left_field: "buyer".to_owned(),
                right_field: "id".to_owned(),
            }],
        }
    }

    fn make_joined_row(id: &str, left_val: Value, right_val: Value) -> PipelineRow {
        let mut left_fields = BTreeMap::new();
        left_fields.insert("id".to_owned(), Value::String(id.to_owned()));
        left_fields.insert("cents".to_owned(), left_val);
        let mut right_fields = BTreeMap::new();
        right_fields.insert("amount".to_owned(), right_val);
        right_fields.insert("region".to_owned(), Value::String("us".to_owned()));
        PipelineRow {
            left_fields,
            right_fields,
            alias_fields: BTreeMap::new(),
            raw_join_in_scope: true,
            is_grouped: false,
            preserved_left_grains: vec![GrainKey {
                fields: vec!["id".to_owned()],
                values: vec![GrainScalar::String(id.to_owned())],
            }],
            match_state: None,
            lineage: Vec::new(),
            evidence_refs: Vec::new(),
        }
    }

    fn exact_int_val(v: i128) -> Result<Value, Box<dyn std::error::Error>> {
        let tracker = ExactTracker::new(ExactBudget::default());
        Ok(Value::ExactInt(ExactBigInt::from_i128(v, &tracker)?))
    }

    #[test]
    fn g12_project_alias_of_right_field_rejected_in_group_measure()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let rows = vec![make_joined_row(
            "o1",
            exact_int_val(10)?,
            exact_int_val(50)?,
        )];
        let node = QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Join(dummy_join_node())),
                fields: vec![ProjectedFieldV2 {
                    alias: "r_amt".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "amount".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                }],
            }),
            keys: Vec::new(),
            measures: vec![MeasureV2 {
                alias: "sum_right".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::AliasRef {
                    alias: "r_amt".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let result = fixture.eval(&node, rows, ForwardJoinBudget::DEFAULT);
        assert!(
            matches!(result, Err(ForwardJoinError::UnsupportedExpression { .. })),
            "expected UnsupportedExpression rejecting right-dependent AliasRef measure, got {result:?}"
        );
        Ok(())
    }

    #[test]
    fn g12_chained_project_alias_of_right_field_rejected_in_group_measure()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let rows = vec![make_joined_row(
            "o1",
            exact_int_val(10)?,
            exact_int_val(50)?,
        )];
        let node = QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Join(dummy_join_node())),
                    fields: vec![ProjectedFieldV2 {
                        alias: "a".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "amount".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    }],
                }),
                fields: vec![ProjectedFieldV2 {
                    alias: "b".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "a".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                }],
            }),
            keys: Vec::new(),
            measures: vec![MeasureV2 {
                alias: "cnt_right".to_owned(),
                op: AggregateOp::Count,
                expr: Some(ExprV2::AliasRef {
                    alias: "b".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let result = fixture.eval(&node, rows, ForwardJoinBudget::DEFAULT);
        assert!(
            matches!(result, Err(ForwardJoinError::UnsupportedExpression { .. })),
            "expected UnsupportedExpression rejecting transitively right-dependent AliasRef, got {result:?}"
        );
        Ok(())
    }

    #[test]
    fn g12_group_key_from_right_field_rejected_in_outer_group_measure()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let rows = vec![make_joined_row(
            "o1",
            exact_int_val(10)?,
            exact_int_val(50)?,
        )];
        let node = QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Join(dummy_join_node())),
                keys: vec![GroupKeyV2 {
                    alias: "rk".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![MeasureV2 {
                    alias: "left_sum".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            }),
            keys: Vec::new(),
            measures: vec![MeasureV2 {
                alias: "cnt_rk".to_owned(),
                op: AggregateOp::Count,
                expr: Some(ExprV2::AliasRef {
                    alias: "rk".to_owned(),
                    semantic_type: SemanticType::String,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let result = fixture.eval(&node, rows, ForwardJoinBudget::DEFAULT);
        assert!(
            matches!(result, Err(ForwardJoinError::UnsupportedExpression { .. })),
            "expected UnsupportedExpression rejecting right-derived group key in outer measure, got {result:?}"
        );
        Ok(())
    }

    #[test]
    fn g12_left_alias_shadowing_right_alias_name_remains_allowed()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let rows = vec![make_joined_row(
            "o1",
            exact_int_val(10)?,
            exact_int_val(50)?,
        )];
        let node = QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Join(dummy_join_node())),
                    fields: vec![
                        ProjectedFieldV2 {
                            alias: "x".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Right,
                                field_id: "amount".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                        ProjectedFieldV2 {
                            alias: "l".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                }),
                fields: vec![ProjectedFieldV2 {
                    alias: "x".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "l".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                }],
            }),
            keys: Vec::new(),
            measures: vec![MeasureV2 {
                alias: "sum_x".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::AliasRef {
                    alias: "x".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let out = fixture.eval(&node, rows, ForwardJoinBudget::DEFAULT)?;
        assert_eq!(out.len(), 1);
        assert_eq!(
            out.first().and_then(|r| r.alias_fields.get("sum_x")),
            Some(&exact_int_val(10)?)
        );
        Ok(())
    }

    #[test]
    fn g13_sort_many_mixed_type_rows_returns_type_mismatch_without_panicking()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let mut rows = Vec::new();
        for idx in 0..24usize {
            let val = if idx % 3 == 0 {
                Value::String(format!("s{idx}"))
            } else {
                exact_int_val(i128::try_from(idx)?)?
            };
            rows.push(make_joined_row(
                &format!("o{idx:02}"),
                val,
                exact_int_val(1)?,
            ));
        }
        let node = QueryNodeV2::Sort {
            input: Box::new(QueryNodeV2::Join(dummy_join_node())),
            keys: vec![SortKeyV2 {
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
                direction: SortDirection::Asc,
                nulls: NullsOrder::Last,
            }],
        };

        let result = fixture.eval(&node, rows, ForwardJoinBudget::DEFAULT);
        assert!(
            matches!(
                result,
                Err(ForwardJoinError::Exec(ExecError::TypeMismatch { .. }))
            ),
            "expected TypeMismatch on heterogeneous sort keys, got {result:?}"
        );
        Ok(())
    }

    #[test]
    fn g10_distinct_scalar_variants_never_collide_in_group_buckets()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let tracker = ExactTracker::new(ExactBudget::default());
        let zero = ExactBigInt::zero();
        let one = ExactBigInt::from_i128(1, &tracker)?;
        let rat_zero = ExactBigRational::from_ints(&zero, &one, &tracker)?;

        let rows = vec![
            make_joined_row("o1", Value::Null, exact_int_val(1)?),
            make_joined_row("o2", Value::Bool(false), exact_int_val(1)?),
            make_joined_row("o3", Value::String("0".to_owned()), exact_int_val(1)?),
            make_joined_row("o4", Value::ExactInt(zero), exact_int_val(1)?),
            make_joined_row("o5", Value::ExactRational(rat_zero), exact_int_val(1)?),
            make_joined_row("o6", Value::Binary64Finite(0.0), exact_int_val(1)?),
            make_joined_row("o7", Value::Binary64Finite(-0.0), exact_int_val(1)?),
        ];
        let node = QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Join(dummy_join_node())),
            keys: vec![GroupKeyV2 {
                alias: "k".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "cnt".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let out = fixture.eval(&node, rows, ForwardJoinBudget::DEFAULT)?;
        // 6 distinct types (Null, Bool, String, ExactInt, ExactRational, Binary64Finite);
        // -0.0 and +0.0 merge into the single Binary64Finite(0.0) bucket.
        assert_eq!(out.len(), 6);
        Ok(())
    }

    #[test]
    fn g10_non_finite_binary64_group_key_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let node = QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Join(dummy_join_node())),
            keys: vec![GroupKeyV2 {
                alias: "k".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::Binary64Finite,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "cnt".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        };
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let rows = vec![make_joined_row(
                "o1",
                Value::Binary64Finite(bad),
                exact_int_val(1)?,
            )];
            let res = fixture.eval(&node, rows, ForwardJoinBudget::DEFAULT);
            assert!(
                matches!(res, Err(ForwardJoinError::Exec(ExecError::NonFinite))),
                "expected NonFinite for {bad}, got {res:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn g13_sort_respects_cancellation_and_empty_key_comparison_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let rows = vec![
            make_joined_row("o1", exact_int_val(2)?, exact_int_val(1)?),
            make_joined_row("o2", exact_int_val(1)?, exact_int_val(1)?),
        ];

        // Even an empty-key Sort must charge tie-break comparisons against maxComparisons.
        let empty_key_sort = QueryNodeV2::Sort {
            input: Box::new(QueryNodeV2::Join(dummy_join_node())),
            keys: Vec::new(),
        };
        let budget_res = fixture.eval(
            &empty_key_sort,
            rows.clone(),
            ForwardJoinBudget {
                max_comparisons: 0,
                ..ForwardJoinBudget::DEFAULT
            },
        );
        assert!(
            matches!(
                budget_res,
                Err(ForwardJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    phase: ForwardJoinPhase::PostJoinEval,
                    ..
                })
            ),
            "expected PostJoinEval maxComparisons error, got {budget_res:?}"
        );

        // Cancelled execution must fail closed during PostJoinEval.
        fixture.exec_ctx.cancel();
        let cancelled_res = fixture.eval(&empty_key_sort, rows, ForwardJoinBudget::DEFAULT);
        assert!(
            matches!(
                cancelled_res,
                Err(ForwardJoinError::Cancelled {
                    phase: ForwardJoinPhase::PostJoinEval,
                })
            ),
            "expected PostJoinEval Cancelled error, got {cancelled_res:?}"
        );
        Ok(())
    }

    fn eval_median_direct(
        fixture: &UnitEvalFixture,
        values: &[Value],
        mode: NumericMode,
        budget: ForwardJoinBudget,
    ) -> Result<Value, ForwardJoinError> {
        let contracts = CheckedJoinDispatchContracts {
            left_subject: &fixture.left_subject,
            right_subject: &fixture.right_subject,
            catalog_pair: &fixture.pinned,
            join_authorization: &fixture.join_auth,
            checked_authorization: &fixture.checked_auth,
            trust_snapshot_digest: &fixture.snapshot_digest,
            admission_policy_digest: ADMISSION_POLICY_DIGEST,
            dispatch_time: fixture.dispatch_time,
            cancelled: &fixture.exec_ctx.cancelled,
        };
        let req = ForwardJoinDispatchRequest {
            checked: &fixture.checked,
            match_witness: &fixture.match_witness,
            catalog_pair: &fixture.catalog_pair,
            ir: &fixture.ir,
            contracts: &contracts,
            exec_ctx: &fixture.exec_ctx,
            budget,
        };
        let mut exact_tracker = ExactTracker::new(budget.exact_budget);
        let mut accounting = BudgetTracker::new(budget);
        eval_median_v2(
            values,
            mode,
            &req,
            &mut exact_tracker,
            &mut accounting,
            None,
        )
    }

    #[test]
    fn gb4_eval_median_v2_enforces_comparison_and_op_budgets()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let three_ints = vec![exact_int_val(30)?, exact_int_val(10)?, exact_int_val(20)?];

        let cmp_res = eval_median_direct(
            &fixture,
            &three_ints,
            NumericMode::Exact,
            ForwardJoinBudget {
                max_comparisons: 0,
                ..ForwardJoinBudget::DEFAULT
            },
        );
        assert!(
            matches!(
                cmp_res,
                Err(ForwardJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    phase: ForwardJoinPhase::PostJoinEval,
                    ..
                })
            ),
            "expected PostJoinEval maxComparisons error, got {cmp_res:?}"
        );

        // 3 validation ops succeed; the first sort comparator op (4th) must exhaust max_ops=3.
        let ops_res = eval_median_direct(
            &fixture,
            &three_ints,
            NumericMode::Exact,
            ForwardJoinBudget {
                exact_budget: ExactBudget {
                    max_ops: 3,
                    ..ExactBudget::default()
                },
                ..ForwardJoinBudget::DEFAULT
            },
        );
        assert!(
            matches!(ops_res, Err(ForwardJoinError::Exec(ExecError::Exact(_)))),
            "expected ExecError::Exact on comparator op budget exhaustion, got {ops_res:?}"
        );
        Ok(())
    }

    #[test]
    fn gb4_eval_median_v2_rejects_odd_type_mismatch_and_cancellation()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        for (mode, bad_values) in [
            (NumericMode::Exact, vec![Value::String("x".to_owned())]),
            (NumericMode::Exact, vec![Value::Bool(true)]),
            (NumericMode::Exact, vec![Value::Binary64Finite(1.0)]),
            (NumericMode::Binary64Finite, vec![exact_int_val(1)?]),
        ] {
            let ty_res =
                eval_median_direct(&fixture, &bad_values, mode, ForwardJoinBudget::DEFAULT);
            assert!(
                matches!(
                    ty_res,
                    Err(ForwardJoinError::Exec(ExecError::TypeMismatch { .. }))
                ),
                "expected TypeMismatch for {bad_values:?} under {mode:?}, got {ty_res:?}"
            );
        }

        let nan_res = eval_median_direct(
            &fixture,
            &[Value::Binary64Finite(f64::NAN)],
            NumericMode::Binary64Finite,
            ForwardJoinBudget::DEFAULT,
        );
        assert!(
            matches!(nan_res, Err(ForwardJoinError::Exec(ExecError::Binary64(_)))),
            "expected ExecError::Binary64 for odd NaN MEDIAN, got {nan_res:?}"
        );

        let three_ints = vec![exact_int_val(30)?, exact_int_val(10)?, exact_int_val(20)?];
        fixture.exec_ctx.cancel();
        let cancel_res = eval_median_direct(
            &fixture,
            &three_ints,
            NumericMode::Exact,
            ForwardJoinBudget::DEFAULT,
        );
        assert!(
            matches!(
                cancel_res,
                Err(ForwardJoinError::Cancelled {
                    phase: ForwardJoinPhase::PostJoinEval,
                })
            ),
            "expected PostJoinEval Cancelled error, got {cancel_res:?}"
        );
        Ok(())
    }

    #[test]
    fn g10_group_bucket_keys_do_not_collide_on_nul_delimiter_strings()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = UnitEvalFixture::build()?;
        let mut r1 = make_joined_row("o1", exact_int_val(100)?, exact_int_val(1)?);
        r1.left_fields
            .insert("tag".to_owned(), Value::String("x\0b=str:y".to_owned()));
        r1.right_fields
            .insert("region".to_owned(), Value::String("z".to_owned()));
        let mut r2 = make_joined_row("o2", exact_int_val(200)?, exact_int_val(1)?);
        r2.left_fields
            .insert("tag".to_owned(), Value::String("x".to_owned()));
        r2.right_fields
            .insert("region".to_owned(), Value::String("y\0b=str:z".to_owned()));

        let node = QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Join(dummy_join_node())),
            keys: vec![
                GroupKeyV2 {
                    alias: "a".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "tag".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
                GroupKeyV2 {
                    alias: "b".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            ],
            measures: vec![MeasureV2 {
                alias: "total_cents".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let out = fixture.eval(&node, vec![r1, r2], ForwardJoinBudget::DEFAULT)?;
        assert_eq!(
            out.len(),
            2,
            "distinct (a, b) tuples with embedded NUL must not collide into one group bucket"
        );
        Ok(())
    }
}
