//! Post-join relational operator evaluation (`Filter`, `Project`, `Group`, `Sort`, `Limit`)
//! for bounded v2 anti-joins (`RFC-11` §J05–§J06; `V05`).
//!
//! Preserves each qualifying left grain, left-side native lineage, and typed
//! [`crate::AbsenceBasis`] through row-level projections and grouping, while refusing any
//! access to right-side fields and applying canonical left-grain tie-breaking before `Limit`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use ken_compiler::{
    BooleanOp, CompareOp, Expr, ExprV2, GroupKeyV2, JoinSide, LiteralValue, Measure, MeasureV2,
    NullsOrder, ProjectedFieldV2, QueryNodeV2, SortDirection, SortKeyV2,
};
use ken_numeric::{ExactBigInt, ExactBigRational, ExactTracker};

use crate::aggregate::eval_group;
use crate::anti_join::basis::{
    AbsenceBasis, AntiJoinBudget, AntiJoinGrainField, AntiJoinOutputRow, AntiJoinRowBasis,
    canonical_anti_join_rows_digest_hex,
};
use crate::anti_join::error::AntiJoinError;
use crate::anti_join::eval::charge_comparison;
use crate::anti_join::like::eval_anti_like;
use crate::anti_join::memory::{
    WorkingMemoryTracker, estimate_fields_bytes, estimate_output_row_bytes, estimate_value_bytes,
};
use crate::exec::{ExecContext, ExecError, Row, Value, cmp_non_null};

/// Finite IEEE-754 binary64 scalar with `-0.0` canonicalized to `+0.0` and total ordering.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OrderedFiniteF64(f64);

impl OrderedFiniteF64 {
    fn try_new(value: f64) -> Result<Self, AntiJoinError> {
        if !value.is_finite() {
            return Err(AntiJoinError::Exec(ExecError::NonFinite));
        }
        Ok(Self(if value == 0.0 { 0.0 } else { value }))
    }
}

impl PartialEq for OrderedFiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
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

/// Structured, collision-free, totally ordered scalar key for grains, group buckets,
/// and canonical tie-breaking.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CanonicalScalarKey {
    Null,
    Bool(bool),
    String(String),
    ExactInt(ExactBigInt),
    ExactRational(ExactBigRational),
    Binary64Finite(OrderedFiniteF64),
}

impl CanonicalScalarKey {
    pub(crate) fn try_from_value(value: &Value) -> Result<Self, AntiJoinError> {
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::String(s) => Ok(Self::String(s.clone())),
            Value::ExactInt(i) => Ok(Self::ExactInt(i.clone())),
            Value::ExactRational(r) => Ok(Self::ExactRational(r.clone())),
            Value::Binary64Finite(f) => Ok(Self::Binary64Finite(OrderedFiniteF64::try_new(*f)?)),
        }
    }
}

/// Structured canonical key for one left grain tuple.
pub(crate) type CanonicalGrainKey = Vec<(String, CanonicalScalarKey)>;

/// Normalizes `-0.0` to `+0.0` and rejects non-finite `Binary64Finite` values.
pub(crate) fn normalize_exec_value(value: Value) -> Result<Value, AntiJoinError> {
    match value {
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(AntiJoinError::Exec(ExecError::NonFinite));
            }
            Ok(Value::Binary64Finite(if f == 0.0 { 0.0 } else { f }))
        }
        other => Ok(other),
    }
}

/// Normalizes every value in a row field map (`-0.0` -> `+0.0`, rejecting non-finite floats).
pub(crate) fn normalize_fields(
    fields: BTreeMap<String, Value>,
) -> Result<BTreeMap<String, Value>, AntiJoinError> {
    let mut normalized = BTreeMap::new();
    for (k, v) in fields {
        normalized.insert(k, normalize_exec_value(v)?);
    }
    Ok(normalized)
}

/// Builds the structured, collision-free key for a left grain tuple.
pub(crate) fn grain_canonical_key(
    grain: &[AntiJoinGrainField],
) -> Result<CanonicalGrainKey, AntiJoinError> {
    grain
        .iter()
        .map(|g| {
            Ok((
                g.field_id.clone(),
                CanonicalScalarKey::try_from_value(&g.value)?,
            ))
        })
        .collect()
}

/// Formats a human-readable diagnostic representation of a left grain tuple.
///
/// Used solely for error messages (`DuplicateLeftGrain`), never as a set, map, or sort key.
pub(crate) fn format_grain_display(grain: &[AntiJoinGrainField]) -> String {
    grain
        .iter()
        .map(|g| format!("{}={:?}", g.field_id, g.value))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Shared execution state and resource budgets threaded through post-join stages.
pub(crate) struct PostJoinEvalContext<'a> {
    pub(crate) numeric_profile: &'a str,
    pub(crate) tracker: &'a mut ExactTracker,
    pub(crate) exec_ctx: &'a ExecContext,
    pub(crate) dispatch_cancelled: &'a AtomicBool,
    pub(crate) budget: &'a AntiJoinBudget,
    pub(crate) comparisons_used: &'a mut usize,
    pub(crate) working_memory: &'a mut WorkingMemoryTracker,
}

/// Evaluates all post-join `QueryNodeV2` stages above the base `Join(Anti)` node.
pub(crate) fn eval_post_join_node(
    node: &QueryNodeV2,
    base_rows: Vec<AntiJoinOutputRow>,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    let (rows, _raw_join_in_scope) = eval_post_join_stage(node, base_rows, ctx)?;
    Ok(rows)
}

/// Evaluates a post-join stage, returning `(rows, raw_join_in_scope)` so `ExprV2::JoinField`
/// is rejected once `Project` or `Group` drops the raw join row scope.
fn eval_post_join_stage(
    node: &QueryNodeV2,
    base_rows: Vec<AntiJoinOutputRow>,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<(Vec<AntiJoinOutputRow>, bool), AntiJoinError> {
    check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
    match node {
        QueryNodeV2::Join(_) => Ok((base_rows, true)),
        QueryNodeV2::Filter { input, predicate } => {
            let (rows, raw_join_in_scope) = eval_post_join_stage(input, base_rows, ctx)?;
            let filtered = eval_post_filter(rows, predicate, raw_join_in_scope, ctx)?;
            Ok((filtered, raw_join_in_scope))
        }
        QueryNodeV2::Project { input, fields } => {
            let (rows, raw_join_in_scope) = eval_post_join_stage(input, base_rows, ctx)?;
            let projected = eval_post_project(rows, fields, raw_join_in_scope, ctx)?;
            Ok((projected, false))
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            let (rows, raw_join_in_scope) = eval_post_join_stage(input, base_rows, ctx)?;
            let grouped = eval_post_group(rows, keys, measures, raw_join_in_scope, ctx)?;
            Ok((grouped, false))
        }
        QueryNodeV2::Sort { input, keys } => {
            let (rows, raw_join_in_scope) = eval_post_join_stage(input, base_rows, ctx)?;
            let sorted = eval_post_sort(rows, keys, raw_join_in_scope, ctx)?;
            Ok((sorted, raw_join_in_scope))
        }
        QueryNodeV2::Limit { input, count } => {
            let (mut rows, raw_join_in_scope) = eval_post_join_stage(input, base_rows, ctx)?;
            let limit = usize::try_from(*count).unwrap_or(usize::MAX);
            if rows.len() > limit {
                for dropped in rows.drain(limit..) {
                    ctx.working_memory
                        .release(estimate_output_row_bytes(&dropped));
                }
            }
            Ok((rows, raw_join_in_scope))
        }
    }
}

fn eval_post_filter(
    rows: Vec<AntiJoinOutputRow>,
    predicate: &ExprV2,
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    validate_anti_expr(predicate, raw_join_in_scope)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        match eval_anti_expr(predicate, &row.fields, raw_join_in_scope, ctx)? {
            Value::Bool(true) => out.push(row),
            Value::Bool(false) | Value::Null => {
                ctx.working_memory.release(estimate_output_row_bytes(&row));
            }
            other => {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("expected boolean post-join predicate, found {other:?}"),
                }));
            }
        }
    }
    Ok(out)
}

fn eval_post_project(
    rows: Vec<AntiJoinOutputRow>,
    fields: &[ProjectedFieldV2],
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    for f in fields {
        validate_anti_expr(&f.expr, raw_join_in_scope)?;
    }

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let old_fields_bytes = estimate_fields_bytes(&row.fields);
        let mut projected = BTreeMap::new();
        ctx.working_memory.charge(32)?;
        for f in fields {
            let val = normalize_exec_value(eval_anti_expr(
                &f.expr,
                &row.fields,
                raw_join_in_scope,
                ctx,
            )?)?;
            let entry_bytes = 24usize
                .saturating_add(f.alias.len())
                .saturating_add(estimate_value_bytes(&val));
            ctx.working_memory.charge(entry_bytes)?;
            projected.insert(f.alias.clone(), val);
        }
        drop(row.fields);
        ctx.working_memory.release(old_fields_bytes);
        out.push(AntiJoinOutputRow {
            fields: projected,
            evidence_refs: row.evidence_refs,
            absence: row.absence,
        });
    }
    Ok(out)
}

fn eval_post_group(
    rows: Vec<AntiJoinOutputRow>,
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    for k in keys {
        validate_anti_expr(&k.expr, raw_join_in_scope)?;
    }
    for m in measures {
        if let Some(expr) = &m.expr {
            validate_anti_expr(expr, raw_join_in_scope)?;
        }
    }

    let synthetic_measures: Vec<Measure> = measures
        .iter()
        .enumerate()
        .map(|(idx, m)| Measure {
            alias: m.alias.clone(),
            op: m.op,
            expr: m.expr.as_ref().map(|_| Expr::Field {
                field_id: format!("__m{idx}"),
                semantic_type: m.semantic_type,
            }),
            semantic_type: m.semantic_type,
        })
        .collect();

    if rows.is_empty() {
        return eval_empty_group(keys, &synthetic_measures, ctx);
    }

    let buckets = build_group_buckets(rows, keys, measures, raw_join_in_scope, ctx)?;
    finalize_group_buckets(buckets, keys, &synthetic_measures, ctx)
}

fn build_group_buckets(
    rows: Vec<AntiJoinOutputRow>,
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<BTreeMap<Vec<CanonicalScalarKey>, AntiJoinGroupBucket>, AntiJoinError> {
    let mut buckets: BTreeMap<Vec<CanonicalScalarKey>, AntiJoinGroupBucket> = BTreeMap::new();
    for row in rows {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let old_fields_bytes = estimate_fields_bytes(&row.fields);

        let mut key_vals = Vec::with_capacity(keys.len());
        let mut bucket_key = Vec::with_capacity(keys.len());
        let mut key_bytes = 0usize;
        for k in keys {
            let val = normalize_exec_value(eval_anti_expr(
                &k.expr,
                &row.fields,
                raw_join_in_scope,
                ctx,
            )?)?;
            key_bytes = key_bytes.saturating_add(estimate_value_bytes(&val));
            bucket_key.push(CanonicalScalarKey::try_from_value(&val)?);
            key_vals.push(val);
        }

        let mut measure_fields = BTreeMap::new();
        for (idx, m) in measures.iter().enumerate() {
            if let Some(expr) = &m.expr {
                let val = normalize_exec_value(eval_anti_expr(
                    expr,
                    &row.fields,
                    raw_join_in_scope,
                    ctx,
                )?)?;
                measure_fields.insert(format!("__m{idx}"), val);
            }
        }
        let measure_row_bytes = estimate_fields_bytes(&measure_fields);
        ctx.working_memory.charge(measure_row_bytes)?;

        if !buckets.contains_key(&bucket_key) {
            if buckets.len() >= ctx.budget.max_emitted_rows {
                return Err(AntiJoinError::BudgetExceeded {
                    limit: "maxEmittedRows",
                    observed: buckets.len().saturating_add(1),
                    max: ctx.budget.max_emitted_rows,
                });
            }
            ctx.working_memory.charge(key_bytes.saturating_mul(2))?;
        }
        let bucket = buckets
            .entry(bucket_key)
            .or_insert_with(|| AntiJoinGroupBucket::new(key_vals, key_bytes.saturating_mul(2)));
        bucket.push_row(
            Row::new(measure_fields),
            measure_row_bytes,
            row.evidence_refs,
            row.absence,
        )?;
        drop(row.fields);
        ctx.working_memory.release(old_fields_bytes);
    }
    Ok(buckets)
}

fn finalize_group_buckets(
    buckets: BTreeMap<Vec<CanonicalScalarKey>, AntiJoinGroupBucket>,
    keys: &[GroupKeyV2],
    synthetic_measures: &[Measure],
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    let mut out = Vec::with_capacity(buckets.len());
    for (_, bucket) in buckets {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let agg_rows = eval_group(
            bucket.rows,
            &[],
            synthetic_measures,
            ctx.numeric_profile,
            ctx.tracker,
            ctx.exec_ctx,
        )
        .map_err(map_exec_err)?;
        ctx.working_memory.release(bucket.retained_temp_bytes);

        let mut fields = BTreeMap::new();
        for (key, val) in keys.iter().zip(bucket.key_vals) {
            fields.insert(key.alias.clone(), val);
        }
        if let Some(first_agg) = agg_rows.into_iter().next() {
            for (k, v) in first_agg.fields {
                fields.insert(k, normalize_exec_value(v)?);
            }
        }
        ctx.working_memory.charge(estimate_fields_bytes(&fields))?;

        let (contributing_grains, bases) = canonicalize_group_contributors(
            bucket.contributors,
            ctx.exec_ctx,
            ctx.dispatch_cancelled,
        )?;
        out.push(AntiJoinOutputRow {
            fields,
            evidence_refs: bucket.evidence_refs.into_iter().collect(),
            absence: AntiJoinRowBasis::Grouped {
                contributing_grains,
                bases,
            },
        });
    }
    Ok(out)
}

fn eval_empty_group(
    keys: &[GroupKeyV2],
    synthetic_measures: &[Measure],
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    if !keys.is_empty() {
        return Ok(Vec::new());
    }
    let agg_rows = eval_group(
        Vec::new(),
        &[],
        synthetic_measures,
        ctx.numeric_profile,
        ctx.tracker,
        ctx.exec_ctx,
    )
    .map_err(map_exec_err)?;
    let Some(first) = agg_rows.into_iter().next() else {
        return Ok(Vec::new());
    };
    if ctx.budget.max_emitted_rows < 1 {
        return Err(AntiJoinError::BudgetExceeded {
            limit: "maxEmittedRows",
            observed: 1,
            max: ctx.budget.max_emitted_rows,
        });
    }
    let fields = normalize_fields(first.fields)?;
    ctx.working_memory.charge(estimate_fields_bytes(&fields))?;
    Ok(vec![AntiJoinOutputRow {
        fields,
        evidence_refs: Vec::new(),
        absence: AntiJoinRowBasis::Grouped {
            contributing_grains: Vec::new(),
            bases: Vec::new(),
        },
    }])
}

struct AntiJoinGroupBucket {
    key_vals: Vec<Value>,
    rows: Vec<Row>,
    evidence_refs: BTreeSet<String>,
    contributors: Vec<(Vec<AntiJoinGrainField>, AbsenceBasis)>,
    retained_temp_bytes: usize,
}

impl AntiJoinGroupBucket {
    const fn new(key_vals: Vec<Value>, key_bytes: usize) -> Self {
        Self {
            key_vals,
            rows: Vec::new(),
            evidence_refs: BTreeSet::new(),
            contributors: Vec::new(),
            retained_temp_bytes: key_bytes,
        }
    }

    fn push_row(
        &mut self,
        measure_row: Row,
        measure_row_bytes: usize,
        evidence_refs: Vec<String>,
        absence: AntiJoinRowBasis,
    ) -> Result<(), AntiJoinError> {
        self.rows.push(measure_row);
        self.retained_temp_bytes = self.retained_temp_bytes.saturating_add(measure_row_bytes);
        self.evidence_refs.extend(evidence_refs);
        match absence {
            AntiJoinRowBasis::Row { left_grain, basis } => {
                self.contributors.push((left_grain, basis));
            }
            AntiJoinRowBasis::Grouped {
                contributing_grains,
                bases,
            } => {
                if contributing_grains.len() != bases.len() {
                    return Err(AntiJoinError::RuntimeDivergence {
                        detail: format!(
                            "grouped absence basis mismatch: {} grains vs {} bases",
                            contributing_grains.len(),
                            bases.len()
                        ),
                    });
                }
                self.contributors
                    .extend(contributing_grains.into_iter().zip(bases));
            }
        }
        Ok(())
    }
}

/// Canonicalizes grouped `(grain, basis)` contributor pairs in deterministic ascending order
/// while preserving each grain's 1-to-1 association with its [`AbsenceBasis`].
fn canonicalize_group_contributors(
    contributors: Vec<(Vec<AntiJoinGrainField>, AbsenceBasis)>,
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
) -> Result<(Vec<Vec<AntiJoinGrainField>>, Vec<AbsenceBasis>), AntiJoinError> {
    let mut keyed = Vec::with_capacity(contributors.len());
    for (grain, basis) in contributors {
        check_cancelled(exec_ctx, dispatch_cancelled)?;
        let grain_key = grain_canonical_key(&grain)?;
        let basis_key = serde_json::to_string(&basis).map_err(|err| {
            AntiJoinError::Exec(ExecError::TypeMismatch {
                detail: format!("failed to serialize absence basis for ordering: {err}"),
            })
        })?;
        keyed.push((grain_key, basis_key, grain, basis));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut contributing_grains = Vec::with_capacity(keyed.len());
    let mut bases = Vec::with_capacity(keyed.len());
    for (_, _, grain, basis) in keyed {
        contributing_grains.push(grain);
        bases.push(basis);
    }
    Ok((contributing_grains, bases))
}

fn eval_post_sort(
    rows: Vec<AntiJoinOutputRow>,
    keys: &[SortKeyV2],
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    for k in keys {
        validate_anti_expr(&k.expr, raw_join_in_scope)?;
    }

    let mut keyed = Vec::with_capacity(rows.len());
    let mut sort_temp_bytes = 0usize;
    for row in rows {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let mut sort_vals = Vec::with_capacity(keys.len());
        let mut row_sort_bytes = 0usize;
        for k in keys {
            let val = normalize_exec_value(eval_anti_expr(
                &k.expr,
                &row.fields,
                raw_join_in_scope,
                ctx,
            )?)?;
            row_sort_bytes = row_sort_bytes.saturating_add(estimate_value_bytes(&val));
            sort_vals.push(val);
        }
        let tie_key = canonical_row_tie_key(&row)?;
        row_sort_bytes = row_sort_bytes
            .saturating_add(tie_key.1.len())
            .saturating_add(64);
        ctx.working_memory.charge(row_sort_bytes)?;
        sort_temp_bytes = sort_temp_bytes.saturating_add(row_sort_bytes);
        keyed.push((sort_vals, tie_key, row));
    }

    let exec_ctx = ctx.exec_ctx;
    let dispatch_cancelled = ctx.dispatch_cancelled;
    let max_comparisons = ctx.budget.max_comparisons;
    let comparisons_used = &mut *ctx.comparisons_used;
    let sorted = try_merge_sort(keyed, |(a_vals, a_tie, _), (b_vals, b_tie, _)| {
        check_cancelled(exec_ctx, dispatch_cancelled)?;
        charge_comparison(comparisons_used, max_comparisons)?;
        let ord = compare_sort_tuples(a_vals, b_vals, keys)?;
        Ok::<_, AntiJoinError>(ord.then_with(|| a_tie.cmp(b_tie)))
    })?;
    ctx.working_memory.release(sort_temp_bytes);
    Ok(sorted.into_iter().map(|(_, _, row)| row).collect())
}

/// Deterministic, non-panicking, stable bottom-up merge sort that immediately propagates
/// the first comparison, budget, or cancellation error.
fn try_merge_sort<T, E, F>(items: Vec<T>, mut compare: F) -> Result<Vec<T>, E>
where
    F: FnMut(&T, &T) -> Result<Ordering, E>,
{
    let len = items.len();
    if len <= 1 {
        return Ok(items);
    }
    let mut src: Vec<Option<T>> = items.into_iter().map(Some).collect();
    let mut dst: Vec<Option<T>> = Vec::with_capacity(len);
    let mut width = 1usize;
    while width < len {
        dst.clear();
        let mut start = 0usize;
        while start < len {
            let mid = start.saturating_add(width).min(len);
            let end = mid.saturating_add(width).min(len);
            let mut left = start;
            let mut right = mid;
            while left < mid && right < end {
                let (Some(left_val), Some(right_val)) = (
                    src.get(left).and_then(Option::as_ref),
                    src.get(right).and_then(Option::as_ref),
                ) else {
                    break;
                };
                if compare(left_val, right_val)? == Ordering::Greater {
                    dst.push(src.get_mut(right).and_then(Option::take));
                    right = right.saturating_add(1);
                } else {
                    dst.push(src.get_mut(left).and_then(Option::take));
                    left = left.saturating_add(1);
                }
            }
            while left < mid {
                dst.push(src.get_mut(left).and_then(Option::take));
                left = left.saturating_add(1);
            }
            while right < end {
                dst.push(src.get_mut(right).and_then(Option::take));
                right = right.saturating_add(1);
            }
            start = end;
        }
        std::mem::swap(&mut src, &mut dst);
        width = width.saturating_mul(2);
    }
    Ok(src.into_iter().flatten().collect())
}

/// Deterministic canonical tie-breaker prioritizing preserved left grain (`RFC-11` §J05–§J06).
fn canonical_row_tie_key(
    row: &AntiJoinOutputRow,
) -> Result<(Vec<CanonicalGrainKey>, String), AntiJoinError> {
    let grain_keys = match &row.absence {
        AntiJoinRowBasis::Row { left_grain, .. } => vec![grain_canonical_key(left_grain)?],
        AntiJoinRowBasis::Grouped {
            contributing_grains,
            ..
        } => contributing_grains
            .iter()
            .map(|g| grain_canonical_key(g))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let row_digest = canonical_anti_join_rows_digest_hex(std::slice::from_ref(row))?;
    Ok((grain_keys, row_digest))
}

fn compare_sort_tuples(
    a: &[Value],
    b: &[Value],
    keys: &[SortKeyV2],
) -> Result<Ordering, AntiJoinError> {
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

fn validate_anti_expr(expr: &ExprV2, raw_join_in_scope: bool) -> Result<(), AntiJoinError> {
    match expr {
        ExprV2::JoinField { side, field_id, .. } => {
            if *side == JoinSide::Right {
                return Err(AntiJoinError::RightFieldUnavailableInAntiJoin {
                    field_id: field_id.clone(),
                });
            }
            if !raw_join_in_scope {
                return Err(AntiJoinError::Exec(ExecError::MissingField {
                    field_id: field_id.clone(),
                }));
            }
            Ok(())
        }
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            if raw_join_in_scope {
                return Err(AntiJoinError::Exec(ExecError::MissingField {
                    field_id: alias.clone(),
                }));
            }
            Ok(())
        }
        ExprV2::Literal { .. } => Ok(()),
        ExprV2::Compare { left, right, .. } => {
            validate_anti_expr(left, raw_join_in_scope)?;
            validate_anti_expr(right, raw_join_in_scope)
        }
        ExprV2::Boolean { bool_op, args } => {
            if *bool_op == BooleanOp::Not && args.len() != 1 {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: "NOT requires exactly one operand".to_owned(),
                }));
            }
            for arg in args {
                validate_anti_expr(arg, raw_join_in_scope)?;
            }
            Ok(())
        }
        ExprV2::IsNull { input, .. } => validate_anti_expr(input, raw_join_in_scope),
        ExprV2::In { input, values, .. } => {
            validate_anti_expr(input, raw_join_in_scope)?;
            for v in values {
                validate_anti_expr(v, raw_join_in_scope)?;
            }
            Ok(())
        }
        ExprV2::Like {
            input,
            case_insensitive,
            ..
        } => {
            if *case_insensitive {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: "case-insensitive LIKE (locale folding) is forbidden in v2 joins"
                        .to_owned(),
                }));
            }
            validate_anti_expr(input, raw_join_in_scope)
        }
    }
}

fn eval_anti_expr(
    expr: &ExprV2,
    fields: &BTreeMap<String, Value>,
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Value, AntiJoinError> {
    check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
    match expr {
        ExprV2::JoinField { side, field_id, .. } => {
            if *side == JoinSide::Right {
                return Err(AntiJoinError::RightFieldUnavailableInAntiJoin {
                    field_id: field_id.clone(),
                });
            }
            if !raw_join_in_scope {
                return Err(AntiJoinError::Exec(ExecError::MissingField {
                    field_id: field_id.clone(),
                }));
            }
            fields.get(field_id).cloned().ok_or_else(|| {
                AntiJoinError::Exec(ExecError::MissingField {
                    field_id: field_id.clone(),
                })
            })
        }
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            if raw_join_in_scope {
                return Err(AntiJoinError::Exec(ExecError::MissingField {
                    field_id: alias.clone(),
                }));
            }
            fields.get(alias).cloned().ok_or_else(|| {
                AntiJoinError::Exec(ExecError::MissingField {
                    field_id: alias.clone(),
                })
            })
        }
        ExprV2::Literal { value } => eval_literal_v2(value, ctx.tracker),
        ExprV2::Compare { cmp, left, right } => {
            let lv = eval_anti_expr(left, fields, raw_join_in_scope, ctx)?;
            let rv = eval_anti_expr(right, fields, raw_join_in_scope, ctx)?;
            if matches!(lv, Value::Null) || matches!(rv, Value::Null) {
                return Ok(Value::Null);
            }
            let ord = cmp_non_null(&lv, &rv)?;
            Ok(Value::Bool(apply_compare_op(*cmp, ord)))
        }
        ExprV2::Boolean { bool_op, args } => {
            eval_boolean_v2(*bool_op, args, fields, raw_join_in_scope, ctx)
        }
        ExprV2::IsNull { input, negated } => {
            let is_null = matches!(
                eval_anti_expr(input, fields, raw_join_in_scope, ctx)?,
                Value::Null
            );
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        ExprV2::In {
            input,
            values,
            negated,
        } => eval_in_v2(input, values, *negated, fields, raw_join_in_scope, ctx),
        ExprV2::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => {
            if *case_insensitive {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: "case-insensitive LIKE (locale folding) is forbidden in v2 joins"
                        .to_owned(),
                }));
            }
            let val = eval_anti_expr(input, fields, raw_join_in_scope, ctx)?;
            match val {
                Value::Null => Ok(Value::Null),
                Value::String(text) => {
                    let matched = eval_anti_like(
                        &text,
                        pattern,
                        ctx.exec_ctx,
                        ctx.dispatch_cancelled,
                        ctx.comparisons_used,
                        ctx.budget.max_comparisons,
                        ctx.working_memory,
                    )?;
                    Ok(Value::Bool(if *negated { !matched } else { matched }))
                }
                other => Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("LIKE requires string operand, found {other:?}"),
                })),
            }
        }
    }
}

fn eval_literal_v2(lit: &LiteralValue, tracker: &mut ExactTracker) -> Result<Value, AntiJoinError> {
    match lit {
        LiteralValue::Null => Ok(Value::Null),
        LiteralValue::Bool(b) => Ok(Value::Bool(*b)),
        LiteralValue::String(s) => Ok(Value::String(s.clone())),
        LiteralValue::ExactInt(s) => Ok(Value::ExactInt(
            ExactBigInt::parse_str(s, tracker).map_err(ExecError::from)?,
        )),
        LiteralValue::ExactRational(s) => {
            let (num, den) = s.split_once('/').ok_or_else(|| {
                AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: "invalid exact rational literal".to_owned(),
                })
            })?;
            let n = ExactBigInt::parse_str(num, tracker).map_err(ExecError::from)?;
            let d = ExactBigInt::parse_str(den, tracker).map_err(ExecError::from)?;
            Ok(Value::ExactRational(
                ExactBigRational::from_ints(&n, &d, tracker).map_err(ExecError::from)?,
            ))
        }
        LiteralValue::Binary64Finite(v) => normalize_exec_value(Value::Binary64Finite(*v)),
    }
}

const fn apply_compare_op(cmp: CompareOp, ord: Ordering) -> bool {
    match cmp {
        CompareOp::Eq => matches!(ord, Ordering::Equal),
        CompareOp::Ne => !matches!(ord, Ordering::Equal),
        CompareOp::Lt => matches!(ord, Ordering::Less),
        CompareOp::Lte => !matches!(ord, Ordering::Greater),
        CompareOp::Gt => matches!(ord, Ordering::Greater),
        CompareOp::Gte => !matches!(ord, Ordering::Less),
    }
}

fn eval_boolean_v2(
    op: BooleanOp,
    args: &[ExprV2],
    fields: &BTreeMap<String, Value>,
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Value, AntiJoinError> {
    match op {
        BooleanOp::Not => {
            let [arg] = args else {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: "NOT requires exactly one operand".to_owned(),
                }));
            };
            match eval_anti_expr(arg, fields, raw_join_in_scope, ctx)? {
                Value::Bool(b) => Ok(Value::Bool(!b)),
                Value::Null => Ok(Value::Null),
                other => Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("NOT expected boolean, found {other:?}"),
                })),
            }
        }
        BooleanOp::And => {
            let mut saw_null = false;
            for arg in args {
                match eval_anti_expr(arg, fields, raw_join_in_scope, ctx)? {
                    Value::Bool(false) => return Ok(Value::Bool(false)),
                    Value::Bool(true) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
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
                match eval_anti_expr(arg, fields, raw_join_in_scope, ctx)? {
                    Value::Bool(true) => return Ok(Value::Bool(true)),
                    Value::Bool(false) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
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

/// Evaluates SQL three-valued `IN` / `NOT IN`:
/// - Matching item yields `Bool(!negated)` even when other list items are `NULL`.
/// - Non-matching item against a list containing any `NULL` yields `Value::Null`.
fn eval_in_v2(
    input: &ExprV2,
    values: &[ExprV2],
    negated: bool,
    fields: &BTreeMap<String, Value>,
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Value, AntiJoinError> {
    let candidate = eval_anti_expr(input, fields, raw_join_in_scope, ctx)?;
    if values.is_empty() {
        return Ok(Value::Bool(negated));
    }
    if matches!(candidate, Value::Null) {
        return Ok(Value::Null);
    }
    let mut saw_null = false;
    for v in values {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let item = eval_anti_expr(v, fields, raw_join_in_scope, ctx)?;
        if matches!(item, Value::Null) {
            saw_null = true;
            continue;
        }
        if cmp_non_null(&candidate, &item)? == Ordering::Equal {
            return Ok(Value::Bool(!negated));
        }
    }
    Ok(if saw_null {
        Value::Null
    } else {
        Value::Bool(negated)
    })
}

/// Evaluates local operand filters (`JoinOperand::Filter`) over a scanned row using the
/// bounded, cancellable, wildcard-first `LIKE` matcher and exact SQL three-valued `IN`.
pub(crate) fn eval_local_operand_filters_bounded(
    fields: &BTreeMap<String, Value>,
    filters: &[&Expr],
    relation: &str,
    row_index: usize,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<bool, AntiJoinError> {
    for expr in filters {
        match eval_local_expr(expr, fields, relation, row_index, ctx)? {
            Value::Bool(true) => {}
            Value::Bool(false) | Value::Null => return Ok(false),
            other => {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!(
                        "expected boolean local filter on {relation} row {row_index}, found {other:?}"
                    ),
                }));
            }
        }
    }
    Ok(true)
}

fn eval_local_expr(
    expr: &Expr,
    fields: &BTreeMap<String, Value>,
    relation: &str,
    row_index: usize,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Value, AntiJoinError> {
    check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
    match expr {
        Expr::Field { field_id, .. } => fields.get(field_id).cloned().ok_or_else(|| {
            AntiJoinError::Exec(ExecError::TypeMismatch {
                detail: format!(
                    "withheld or missing filter field {relation}.{field_id} at row {row_index}"
                ),
            })
        }),
        Expr::Literal { value } => eval_literal_v2(value, ctx.tracker),
        Expr::Compare { cmp, left, right } => {
            let lv = eval_local_expr(left, fields, relation, row_index, ctx)?;
            let rv = eval_local_expr(right, fields, relation, row_index, ctx)?;
            if matches!(lv, Value::Null) || matches!(rv, Value::Null) {
                return Ok(Value::Null);
            }
            let ord = cmp_non_null(&lv, &rv)?;
            Ok(Value::Bool(apply_compare_op(*cmp, ord)))
        }
        Expr::Boolean { bool_op, args } => {
            eval_local_boolean(*bool_op, args, fields, relation, row_index, ctx)
        }
        Expr::IsNull { input, negated } => {
            let is_null = matches!(
                eval_local_expr(input, fields, relation, row_index, ctx)?,
                Value::Null
            );
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::In {
            input,
            values,
            negated,
        } => {
            let candidate = eval_local_expr(input, fields, relation, row_index, ctx)?;
            if values.is_empty() {
                return Ok(Value::Bool(*negated));
            }
            if matches!(candidate, Value::Null) {
                return Ok(Value::Null);
            }
            let mut saw_null = false;
            for v in values {
                check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
                let item = eval_local_expr(v, fields, relation, row_index, ctx)?;
                if matches!(item, Value::Null) {
                    saw_null = true;
                    continue;
                }
                if cmp_non_null(&candidate, &item)? == Ordering::Equal {
                    return Ok(Value::Bool(!*negated));
                }
            }
            Ok(if saw_null {
                Value::Null
            } else {
                Value::Bool(*negated)
            })
        }
        Expr::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => {
            if *case_insensitive {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: "case-insensitive LIKE (locale folding) is forbidden in join filters"
                        .to_owned(),
                }));
            }
            let val = eval_local_expr(input, fields, relation, row_index, ctx)?;
            match val {
                Value::Null => Ok(Value::Null),
                Value::String(text) => {
                    let matched = eval_anti_like(
                        &text,
                        pattern,
                        ctx.exec_ctx,
                        ctx.dispatch_cancelled,
                        ctx.comparisons_used,
                        ctx.budget.max_comparisons,
                        ctx.working_memory,
                    )?;
                    Ok(Value::Bool(if *negated { !matched } else { matched }))
                }
                other => Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("LIKE expects string operand, found {other:?}"),
                })),
            }
        }
        Expr::AggregateRef { .. } => Err(AntiJoinError::Exec(ExecError::TypeMismatch {
            detail: "aggregate references are forbidden in local join operand filters".to_owned(),
        })),
    }
}

fn eval_local_boolean(
    op: BooleanOp,
    args: &[Expr],
    fields: &BTreeMap<String, Value>,
    relation: &str,
    row_index: usize,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Value, AntiJoinError> {
    match op {
        BooleanOp::Not => {
            let [arg] = args else {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: "NOT requires exactly one operand".to_owned(),
                }));
            };
            match eval_local_expr(arg, fields, relation, row_index, ctx)? {
                Value::Bool(b) => Ok(Value::Bool(!b)),
                Value::Null => Ok(Value::Null),
                other => Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("NOT expected boolean, found {other:?}"),
                })),
            }
        }
        BooleanOp::And => {
            let mut saw_null = false;
            for arg in args {
                match eval_local_expr(arg, fields, relation, row_index, ctx)? {
                    Value::Bool(false) => return Ok(Value::Bool(false)),
                    Value::Bool(true) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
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
                match eval_local_expr(arg, fields, relation, row_index, ctx)? {
                    Value::Bool(true) => return Ok(Value::Bool(true)),
                    Value::Bool(false) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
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

fn check_cancelled(
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
) -> Result<(), AntiJoinError> {
    if exec_ctx.is_cancelled() || dispatch_cancelled.load(AtomicOrdering::SeqCst) {
        return Err(AntiJoinError::Cancelled);
    }
    Ok(())
}

fn map_exec_err(err: ExecError) -> AntiJoinError {
    match err {
        ExecError::Cancelled => AntiJoinError::Cancelled,
        other => AntiJoinError::Exec(other),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests fail loudly"
)]
mod tests {
    use super::*;
    use ken_compiler::{
        AggregateOp, CompareOp, JoinDirection, JoinEqualityPair, JoinKind, JoinNode, JoinOperand,
        Layer, LiteralValue, RelationRef, SemanticType,
    };
    use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget};

    use crate::anti_join::basis::{AbsenceBasis, NullKeyAbsence};

    fn dummy_join_node() -> QueryNodeV2 {
        QueryNodeV2::Join(JoinNode {
            kind: JoinKind::Anti,
            relationship: "purchase".to_owned(),
            direction: JoinDirection::Reverse,
            left: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Customer".to_owned(),
                    schema_digest: None,
                },
            },
            right: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Order".to_owned(),
                    schema_digest: None,
                },
            },
            equality_pairs: vec![JoinEqualityPair {
                left_field: "id".to_owned(),
                right_field: "buyer".to_owned(),
            }],
        })
    }

    fn make_row(grain_id: &str, fields: BTreeMap<String, Value>) -> AntiJoinOutputRow {
        AntiJoinOutputRow {
            fields,
            evidence_refs: vec![format!("ev:{grain_id}")],
            absence: AntiJoinRowBasis::Row {
                left_grain: vec![AntiJoinGrainField {
                    field_id: "id".to_owned(),
                    value: Value::String(grain_id.to_owned()),
                }],
                basis: AbsenceBasis::NullKey(NullKeyAbsence {
                    null_key_fields: vec!["buyer".to_owned()],
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                }),
            },
        }
    }

    // Regression G-15c: Structured group keys must not collide on embedded NUL and '=' characters.
    #[test]
    fn post_group_does_not_collide_strings_containing_nul_and_equals() {
        let rows = vec![
            make_row(
                "r1",
                BTreeMap::from([
                    ("k1".to_owned(), Value::String("a\0k2=str:b".to_owned())),
                    ("k2".to_owned(), Value::String("c".to_owned())),
                ]),
            ),
            make_row(
                "r2",
                BTreeMap::from([
                    ("k1".to_owned(), Value::String("a".to_owned())),
                    ("k2".to_owned(), Value::String("b\0k2=str:c".to_owned())),
                ]),
            ),
        ];
        let node = QueryNodeV2::Group {
            input: Box::new(dummy_join_node()),
            keys: vec![
                GroupKeyV2 {
                    alias: "k1".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "k1".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
                GroupKeyV2 {
                    alias: "k2".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "k2".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            ],
            measures: vec![MeasureV2 {
                alias: "n".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let grouped = eval_post_join_node(&node, rows, &mut eval_ctx)
            .expect("grouping distinct strings with NUL must succeed");
        assert_eq!(
            grouped.len(),
            2,
            "distinct (k1, k2) string tuples must not collide into one group bucket"
        );
    }

    // Regression G-15d: Non-empty post-join Group must enforce budget.max_emitted_rows.
    #[test]
    fn post_group_non_empty_enforces_max_emitted_rows() {
        let rows = vec![
            make_row(
                "r1",
                BTreeMap::from([("region".to_owned(), Value::String("us-east".to_owned()))]),
            ),
            make_row(
                "r2",
                BTreeMap::from([("region".to_owned(), Value::String("us-west".to_owned()))]),
            ),
        ];
        let node = QueryNodeV2::Group {
            input: Box::new(dummy_join_node()),
            keys: vec![GroupKeyV2 {
                alias: "region".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "n".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget {
            max_emitted_rows: 1,
            ..AntiJoinBudget::DEFAULT
        };
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let res = eval_post_join_node(&node, rows, &mut eval_ctx);
        assert!(
            matches!(
                res,
                Err(AntiJoinError::BudgetExceeded {
                    limit: "maxEmittedRows",
                    observed: 2,
                    max: 1,
                })
            ),
            "expected maxEmittedRows budget overrun on non-empty Group, got {res:?}"
        );
    }

    // Regression G-15e: Post-join Sort must propagate cmp_non_null TypeMismatch instead of swallowing it.
    #[test]
    fn post_sort_propagates_type_mismatch_instead_of_swallowing() {
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let int_one = Value::ExactInt(ExactBigInt::parse_str("1", &mut tracker).unwrap());
        let rows = vec![
            make_row("r1", BTreeMap::from([("v".to_owned(), int_one)])),
            make_row(
                "r2",
                BTreeMap::from([("v".to_owned(), Value::String("abc".to_owned()))]),
            ),
        ];
        let node = QueryNodeV2::Sort {
            input: Box::new(dummy_join_node()),
            keys: vec![SortKeyV2 {
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "v".to_owned(),
                    semantic_type: SemanticType::String,
                },
                direction: SortDirection::Asc,
                nulls: NullsOrder::Last,
            }],
        };
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let res = eval_post_join_node(&node, rows, &mut eval_ctx);
        assert!(
            matches!(
                res,
                Err(AntiJoinError::Exec(ExecError::TypeMismatch { .. }))
            ),
            "heterogeneous sort values must fail closed with TypeMismatch, got {res:?}"
        );
    }

    // Regression G-15e: Post-join Sort must enforce cancellation and comparison budget.
    #[test]
    fn post_sort_enforces_cancellation_and_comparison_budget() {
        let rows = vec![
            make_row(
                "r1",
                BTreeMap::from([("region".to_owned(), Value::String("us-west".to_owned()))]),
            ),
            make_row(
                "r2",
                BTreeMap::from([("region".to_owned(), Value::String("eu-west".to_owned()))]),
            ),
        ];
        let node = QueryNodeV2::Sort {
            input: Box::new(dummy_join_node()),
            keys: vec![SortKeyV2 {
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                },
                direction: SortDirection::Asc,
                nulls: NullsOrder::Last,
            }],
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let tight_budget = AntiJoinBudget {
            max_comparisons: 0,
            ..AntiJoinBudget::DEFAULT
        };
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(tight_budget.max_working_memory_bytes);
        let mut tight_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &tight_budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let budget_res = eval_post_join_node(&node, rows.clone(), &mut tight_ctx);
        assert!(
            matches!(
                budget_res,
                Err(AntiJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    observed: 1,
                    max: 0,
                })
            ),
            "expected maxComparisons overrun during sort, got {budget_res:?}"
        );

        let cancel_flag = AtomicBool::new(true);
        let default_budget = AntiJoinBudget::DEFAULT;
        let mut cancel_comparisons = 0usize;
        let mut cancel_memory = WorkingMemoryTracker::new(default_budget.max_working_memory_bytes);
        let mut cancel_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancel_flag,
            budget: &default_budget,
            comparisons_used: &mut cancel_comparisons,
            working_memory: &mut cancel_memory,
        };
        let cancel_res = eval_post_join_node(&node, rows, &mut cancel_ctx);
        assert!(
            matches!(cancel_res, Err(AntiJoinError::Cancelled)),
            "expected Cancelled during sort, got {cancel_res:?}"
        );
    }

    // Regression G-16: JoinField(Left, name) must fail closed after Project even if an output alias has the same name.
    #[test]
    fn post_ops_rejects_join_field_after_project_even_when_alias_matches() {
        let rows = vec![make_row(
            "B",
            BTreeMap::from([
                ("id".to_owned(), Value::String("B".to_owned())),
                ("region".to_owned(), Value::String("us-west".to_owned())),
            ]),
        )];
        let project_node = QueryNodeV2::Project {
            input: Box::new(dummy_join_node()),
            fields: vec![ProjectedFieldV2 {
                alias: "region".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                },
                semantic_type: SemanticType::String,
            }],
        };
        let filter_after_project = QueryNodeV2::Filter {
            input: Box::new(project_node),
            predicate: ExprV2::Compare {
                cmp: CompareOp::Eq,
                left: Box::new(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                }),
                right: Box::new(ExprV2::Literal {
                    value: LiteralValue::String("us-west".to_owned()),
                }),
            },
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let res_project = eval_post_join_node(&filter_after_project, rows, &mut eval_ctx);
        assert!(
            matches!(
                res_project,
                Err(AntiJoinError::Exec(ExecError::MissingField { ref field_id })) if field_id == "region"
            ),
            "JoinField(Left, region) after Project must fail closed, got {res_project:?}"
        );
    }

    // Regression G-16: JoinField(Left, name) must fail closed after Group even if an output alias has the same name.
    #[test]
    fn post_ops_rejects_join_field_after_group_even_when_alias_matches() {
        let rows = vec![make_row(
            "B",
            BTreeMap::from([
                ("id".to_owned(), Value::String("B".to_owned())),
                ("region".to_owned(), Value::String("us-west".to_owned())),
            ]),
        )];
        let group_node = QueryNodeV2::Group {
            input: Box::new(dummy_join_node()),
            keys: vec![GroupKeyV2 {
                alias: "region".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "n".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let sort_after_group = QueryNodeV2::Sort {
            input: Box::new(group_node),
            keys: vec![SortKeyV2 {
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                },
                direction: SortDirection::Asc,
                nulls: NullsOrder::Last,
            }],
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let res_group = eval_post_join_node(&sort_after_group, rows, &mut eval_ctx);
        assert!(
            matches!(
                res_group,
                Err(AntiJoinError::Exec(ExecError::MissingField { ref field_id })) if field_id == "region"
            ),
            "JoinField(Left, region) after Group must fail closed, got {res_group:?}"
        );
    }

    fn make_row_with_witness(
        grain_id: &str,
        witness_id: &str,
        fields: BTreeMap<String, Value>,
    ) -> AntiJoinOutputRow {
        use crate::anti_join::basis::WitnessedAbsence;
        use ken_compiler::{JoinKeyScalar, JoinKeyTuple, JoinMatchCoverageMode};
        AntiJoinOutputRow {
            fields,
            evidence_refs: vec![format!("ev:{grain_id}")],
            absence: AntiJoinRowBasis::Row {
                left_grain: vec![AntiJoinGrainField {
                    field_id: "id".to_owned(),
                    value: Value::String(grain_id.to_owned()),
                }],
                basis: AbsenceBasis::WitnessedZeroMatch(WitnessedAbsence {
                    key: JoinKeyTuple::new(vec![JoinKeyScalar::string(grain_id).unwrap()]).unwrap(),
                    witness_id: witness_id.to_owned(),
                    match_witness_digest: "a".repeat(64),
                    empty_right_bag_digest: "b".repeat(64),
                    coverage_mode: JoinMatchCoverageMode::FullRightRelation,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Reverse,
                    obligation_id: "obl-1".to_owned(),
                }),
            },
        }
    }

    fn assert_grouped_ids_and_witnesses(
        row: &AntiJoinOutputRow,
        expected_ids: &[&str],
        expected_witnesses: &[&str],
    ) {
        match &row.absence {
            AntiJoinRowBasis::Grouped {
                contributing_grains,
                bases,
            } => {
                let ids: Vec<&str> = contributing_grains
                    .iter()
                    .map(|g| match &g[0].value {
                        Value::String(s) => s.as_str(),
                        other => panic!("unexpected grain value: {other:?}"),
                    })
                    .collect();
                let witness_ids: Vec<&str> = bases
                    .iter()
                    .map(|b| b.as_witnessed_zero_match().unwrap().witness_id.as_str())
                    .collect();
                assert_eq!(ids, expected_ids);
                assert_eq!(witness_ids, expected_witnesses);
            }
            other @ AntiJoinRowBasis::Row { .. } => {
                panic!("expected Grouped absence basis, got {other:?}")
            }
        }
    }

    // Regression CR-8 (Oracle: RFC-11 §J05-§J06): Grouped contributing_grains and bases must be
    // canonicalized together regardless of inner Sort order, preserving grain-to-basis pairing
    // and deterministic tie-breaking before Limit.
    #[test]
    fn post_group_canonicalizes_contributing_grains_and_bases_independent_of_inner_sort() {
        let rows: Vec<AntiJoinOutputRow> = [
            ("A", "w-A", "X"),
            ("B", "w-B", "Y"),
            ("C", "w-C", "Y"),
            ("D", "w-D", "X"),
        ]
        .into_iter()
        .map(|(id, w, grp)| {
            make_row_with_witness(
                id,
                w,
                BTreeMap::from([
                    ("id".to_owned(), Value::String(id.to_owned())),
                    ("grp".to_owned(), Value::String(grp.to_owned())),
                ]),
            )
        })
        .collect();

        let inner_desc_sort = QueryNodeV2::Sort {
            input: Box::new(dummy_join_node()),
            keys: vec![SortKeyV2 {
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "id".to_owned(),
                    semantic_type: SemanticType::String,
                },
                direction: SortDirection::Desc,
                nulls: NullsOrder::Last,
            }],
        };
        let grouped_after_desc = QueryNodeV2::Group {
            input: Box::new(inner_desc_sort),
            keys: vec![GroupKeyV2 {
                alias: "grp".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "grp".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "n".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let outer_sort_limit = QueryNodeV2::Limit {
            input: Box::new(QueryNodeV2::Sort {
                input: Box::new(grouped_after_desc),
                keys: vec![SortKeyV2 {
                    expr: ExprV2::AggregateRef {
                        alias: "n".to_owned(),
                        agg: AggregateOp::Count,
                        semantic_type: SemanticType::ExactInt,
                    },
                    direction: SortDirection::Desc,
                    nulls: NullsOrder::Last,
                }],
            }),
            count: 1,
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let result = eval_post_join_node(&outer_sort_limit, rows, &mut eval_ctx)
            .expect("grouped sort+limit must succeed");
        assert_eq!(result.len(), 1);
        assert_eq!(
            result[0].fields.get("grp"),
            Some(&Value::String("X".to_owned())),
            "canonical tie-break over [A,D] vs [B,C] must select X even after inner descending sort"
        );
        assert_grouped_ids_and_witnesses(&result[0], &["A", "D"], &["w-A", "w-D"]);
    }

    // Regression CR-8: Nested Group flattening must canonicalize grains together with bases.
    #[test]
    fn post_nested_group_canonicalizes_flattened_grains_and_bases() {
        let rows: Vec<AntiJoinOutputRow> = [
            ("D", "w-D", "s2"),
            ("A", "w-A", "s2"),
            ("C", "w-C", "s1"),
            ("B", "w-B", "s1"),
        ]
        .into_iter()
        .map(|(id, w, sub)| {
            make_row_with_witness(
                id,
                w,
                BTreeMap::from([
                    ("id".to_owned(), Value::String(id.to_owned())),
                    ("sub".to_owned(), Value::String(sub.to_owned())),
                ]),
            )
        })
        .collect();
        let inner_group = QueryNodeV2::Group {
            input: Box::new(dummy_join_node()),
            keys: vec![GroupKeyV2 {
                alias: "sub".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "sub".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "sub_n".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let outer_group = QueryNodeV2::Group {
            input: Box::new(inner_group),
            keys: vec![],
            measures: vec![MeasureV2 {
                alias: "groups".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let result = eval_post_join_node(&outer_group, rows, &mut eval_ctx)
            .expect("nested group must succeed");
        assert_eq!(result.len(), 1);
        assert_grouped_ids_and_witnesses(
            &result[0],
            &["A", "B", "C", "D"],
            &["w-A", "w-B", "w-C", "w-D"],
        );
    }

    // Regression CR-9 (Oracle: SQL 3VL IN / NOT IN): `x NOT IN ('A', NULL)` evaluates to NULL
    // for non-matching rows and must be discarded by post-join Filter.
    #[test]
    fn post_filter_not_in_with_null_item_discards_non_matching_rows() {
        let rows = vec![
            make_row(
                "B",
                BTreeMap::from([("id".to_owned(), Value::String("B".to_owned()))]),
            ),
            make_row(
                "C",
                BTreeMap::from([("id".to_owned(), Value::String("C".to_owned()))]),
            ),
        ];
        let filter_node = QueryNodeV2::Filter {
            input: Box::new(dummy_join_node()),
            predicate: ExprV2::In {
                input: Box::new(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "id".to_owned(),
                    semantic_type: SemanticType::String,
                }),
                values: vec![
                    ExprV2::Literal {
                        value: LiteralValue::String("A".to_owned()),
                    },
                    ExprV2::Literal {
                        value: LiteralValue::Null,
                    },
                ],
                negated: true,
            },
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let filtered = eval_post_join_node(&filter_node, rows, &mut eval_ctx)
            .expect("NOT IN with NULL filter must succeed");
        assert!(
            filtered.is_empty(),
            "id NOT IN ('A', NULL) must yield SQL NULL and discard B and C, got {filtered:?}"
        );
    }

    // Regression CR-10 (Oracle: SQL LIKE wildcard precedence): `%` must be treated as a wildcard
    // before literal equality so `'%abc' LIKE '%c'` matches just like `'abc' LIKE '%c'`.
    #[test]
    fn post_filter_like_handles_percent_wildcard_before_literal_equality() {
        let rows = vec![
            make_row(
                "r1",
                BTreeMap::from([("name".to_owned(), Value::String("%abc".to_owned()))]),
            ),
            make_row(
                "r2",
                BTreeMap::from([("name".to_owned(), Value::String("abc".to_owned()))]),
            ),
            make_row(
                "r3",
                BTreeMap::from([("name".to_owned(), Value::String("%abx".to_owned()))]),
            ),
        ];
        let filter_node = QueryNodeV2::Filter {
            input: Box::new(dummy_join_node()),
            predicate: ExprV2::Like {
                input: Box::new(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "name".to_owned(),
                    semantic_type: SemanticType::String,
                }),
                pattern: "%c".to_owned(),
                case_insensitive: false,
                negated: false,
            },
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let filtered = eval_post_join_node(&filter_node, rows, &mut eval_ctx)
            .expect("LIKE filter must succeed");
        let kept: Vec<&str> = filtered
            .iter()
            .map(|r| match r.fields.get("name") {
                Some(Value::String(s)) => s.as_str(),
                other => panic!("unexpected name: {other:?}"),
            })
            .collect();
        assert_eq!(kept, vec!["%abc", "abc"]);
    }

    // Regression CR-7 (Oracle: RFC-11 §J08 bounded work inside LIKE): adversarial LIKE must charge
    // bounded comparisons and fail closed when max_comparisons is tight, while completing linearly
    // within default budget.
    #[test]
    fn post_filter_like_enforces_comparison_budget_on_adversarial_pattern() {
        let text = "a".repeat(2 * 1024);
        let pattern = format!("%{}b%", "a".repeat(1024));
        let rows = vec![make_row(
            "r1",
            BTreeMap::from([("name".to_owned(), Value::String(text))]),
        )];
        let filter_node = QueryNodeV2::Filter {
            input: Box::new(dummy_join_node()),
            predicate: ExprV2::Like {
                input: Box::new(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "name".to_owned(),
                    semantic_type: SemanticType::String,
                }),
                pattern,
                case_insensitive: false,
                negated: false,
            },
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let tight_budget = AntiJoinBudget {
            max_comparisons: 50,
            ..AntiJoinBudget::DEFAULT
        };
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(tight_budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &tight_budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let res = eval_post_join_node(&filter_node, rows, &mut eval_ctx);
        assert!(
            matches!(
                res,
                Err(AntiJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    max: 50,
                    ..
                })
            ),
            "adversarial LIKE under tight comparison budget must fail closed, got {res:?}"
        );
    }

    // Regression CR-9 (Oracle: SQL 3VL IN / NOT IN truth table): verifies all combinations of
    // NULL candidate, NULL list items, matching items, and non-matching items in Project.
    #[test]
    fn post_project_preserves_sql_three_valued_in_truth_table() {
        let rows = vec![
            make_row(
                "A",
                BTreeMap::from([("id".to_owned(), Value::String("A".to_owned()))]),
            ),
            make_row(
                "B",
                BTreeMap::from([("id".to_owned(), Value::String("B".to_owned()))]),
            ),
            make_row("N", BTreeMap::from([("id".to_owned(), Value::Null)])),
        ];
        let in_expr = |vals: Vec<LiteralValue>, negated: bool| ExprV2::In {
            input: Box::new(ExprV2::JoinField {
                side: JoinSide::Left,
                field_id: "id".to_owned(),
                semantic_type: SemanticType::String,
            }),
            values: vals
                .into_iter()
                .map(|value| ExprV2::Literal { value })
                .collect(),
            negated,
        };
        let with_null = || vec![LiteralValue::String("A".to_owned()), LiteralValue::Null];
        let without_null = || {
            vec![
                LiteralValue::String("A".to_owned()),
                LiteralValue::String("C".to_owned()),
            ]
        };
        let project_node = QueryNodeV2::Project {
            input: Box::new(dummy_join_node()),
            fields: vec![
                ("in_null", in_expr(with_null(), false)),
                ("not_in_null", in_expr(with_null(), true)),
                ("in_clean", in_expr(without_null(), false)),
                ("not_in_clean", in_expr(without_null(), true)),
            ]
            .into_iter()
            .map(|(alias, expr)| ProjectedFieldV2 {
                alias: alias.to_owned(),
                expr,
                semantic_type: SemanticType::Bool,
            })
            .collect(),
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let projected = eval_post_join_node(&project_node, rows, &mut eval_ctx)
            .expect("3VL IN projection must succeed");
        let expected_rows = [
            (
                Value::Bool(true),
                Value::Bool(false),
                Value::Bool(true),
                Value::Bool(false),
            ),
            (
                Value::Null,
                Value::Null,
                Value::Bool(false),
                Value::Bool(true),
            ),
            (Value::Null, Value::Null, Value::Null, Value::Null),
        ];
        for (row, (e_in_null, e_not_in_null, e_in_clean, e_not_in_clean)) in
            projected.iter().zip(expected_rows)
        {
            assert_eq!(row.fields.get("in_null"), Some(&e_in_null));
            assert_eq!(row.fields.get("not_in_null"), Some(&e_not_in_null));
            assert_eq!(row.fields.get("in_clean"), Some(&e_in_clean));
            assert_eq!(row.fields.get("not_in_clean"), Some(&e_not_in_clean));
        }
    }

    // Regression CR-9: Group measure COUNT(id NOT IN ('A', NULL)) uses v2 3VL evaluation.
    #[test]
    fn post_group_measure_preserves_sql_three_valued_in_semantics() {
        let rows = vec![
            make_row(
                "A",
                BTreeMap::from([("id".to_owned(), Value::String("A".to_owned()))]),
            ),
            make_row(
                "B",
                BTreeMap::from([("id".to_owned(), Value::String("B".to_owned()))]),
            ),
            make_row("N", BTreeMap::from([("id".to_owned(), Value::Null)])),
        ];
        let group_node = QueryNodeV2::Group {
            input: Box::new(dummy_join_node()),
            keys: vec![],
            measures: vec![MeasureV2 {
                alias: "non_null_not_in".to_owned(),
                op: AggregateOp::Count,
                expr: Some(ExprV2::In {
                    input: Box::new(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "id".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    values: vec![
                        ExprV2::Literal {
                            value: LiteralValue::String("A".to_owned()),
                        },
                        ExprV2::Literal {
                            value: LiteralValue::Null,
                        },
                    ],
                    negated: true,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let budget = AntiJoinBudget::DEFAULT;
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let grouped = eval_post_join_node(&group_node, rows, &mut eval_ctx)
            .expect("group measure with 3VL IN must succeed");
        assert_eq!(
            grouped[0].fields.get("non_null_not_in"),
            Some(&Value::ExactInt(
                ExactBigInt::from_i128(1, &ExactTracker::new(ExactBudget::default())).unwrap()
            ))
        );
    }

    // Regression CR-6: Post-join Project multiplying a wide string across aliases must enforce
    // max_working_memory_bytes before accumulating unbounded copies.
    #[test]
    fn post_project_wide_string_amplification_enforces_working_memory_budget() {
        let rows = vec![make_row(
            "r1",
            BTreeMap::from([("wide".to_owned(), Value::String("w".repeat(1_024)))]),
        )];
        let project_node = QueryNodeV2::Project {
            input: Box::new(dummy_join_node()),
            fields: (0..8)
                .map(|i| ProjectedFieldV2 {
                    alias: format!("copy_{i}"),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "wide".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                })
                .collect(),
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
        let cancelled = AtomicBool::new(false);
        let tight_budget = AntiJoinBudget {
            max_working_memory_bytes: 2_048,
            ..AntiJoinBudget::DEFAULT
        };
        let mut comparisons_used = 0usize;
        let mut working_memory = WorkingMemoryTracker::new(tight_budget.max_working_memory_bytes);
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &tight_budget,
            comparisons_used: &mut comparisons_used,
            working_memory: &mut working_memory,
        };
        let res = eval_post_join_node(&project_node, rows, &mut eval_ctx);
        assert!(
            matches!(
                res,
                Err(AntiJoinError::BudgetExceeded {
                    limit: "maxWorkingMemoryBytes",
                    max: 2_048,
                    ..
                })
            ),
            "expected maxWorkingMemoryBytes overrun during post-join Project, got {res:?}"
        );
    }
}
