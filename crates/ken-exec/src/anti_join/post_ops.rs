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
    Expr, ExprV2, GroupKeyV2, JoinSide, Measure, MeasureV2, NullsOrder, ProjectedFieldV2,
    QueryNodeV2, SortDirection, SortKeyV2,
};
use ken_numeric::{ExactBigInt, ExactBigRational, ExactTracker};

use crate::aggregate::eval_group;
use crate::anti_join::basis::{
    AntiJoinBudget, AntiJoinGrainField, AntiJoinOutputRow, AntiJoinRowBasis,
    canonical_anti_join_rows_digest_hex,
};
use crate::anti_join::error::AntiJoinError;
use crate::anti_join::eval::charge_comparison;
use crate::exec::{ExecContext, ExecError, Row, Value, cmp_non_null, eval_expr};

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
            let (rows, raw_join_in_scope) = eval_post_join_stage(input, base_rows, ctx)?;
            let limit = usize::try_from(*count).unwrap_or(usize::MAX);
            Ok((rows.into_iter().take(limit).collect(), raw_join_in_scope))
        }
    }
}

fn eval_post_filter(
    rows: Vec<AntiJoinOutputRow>,
    predicate: &ExprV2,
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    let lowered = lower_anti_expr(predicate, raw_join_in_scope)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let plain = row.to_plain_row();
        match eval_expr(&lowered, &plain, ctx.tracker, true)? {
            Value::Bool(true) => out.push(row),
            Value::Bool(false) | Value::Null => {}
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
    let lowered_fields: Vec<(&str, Expr)> = fields
        .iter()
        .map(|f| {
            Ok((
                f.alias.as_str(),
                lower_anti_expr(&f.expr, raw_join_in_scope)?,
            ))
        })
        .collect::<Result<_, AntiJoinError>>()?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let plain = row.to_plain_row();
        let mut projected = BTreeMap::new();
        for (alias, expr) in &lowered_fields {
            let val = normalize_exec_value(eval_expr(expr, &plain, ctx.tracker, true)?)?;
            projected.insert((*alias).to_owned(), val);
        }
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
    let lowered_keys: Vec<(&str, Expr)> = keys
        .iter()
        .map(|k| {
            Ok((
                k.alias.as_str(),
                lower_anti_expr(&k.expr, raw_join_in_scope)?,
            ))
        })
        .collect::<Result<_, AntiJoinError>>()?;
    let lowered_measures: Vec<Measure> = measures
        .iter()
        .map(|m| {
            let expr = m
                .expr
                .as_ref()
                .map(|e| lower_anti_expr(e, raw_join_in_scope))
                .transpose()?;
            Ok(Measure {
                alias: m.alias.clone(),
                op: m.op,
                expr,
                semantic_type: m.semantic_type,
            })
        })
        .collect::<Result<_, AntiJoinError>>()?;

    if rows.is_empty() {
        return eval_empty_group(keys, &lowered_measures, ctx);
    }

    let mut buckets: BTreeMap<Vec<CanonicalScalarKey>, AntiJoinGroupBucket> = BTreeMap::new();
    for row in rows {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let plain = row.to_plain_row();
        let mut key_vals = Vec::with_capacity(lowered_keys.len());
        let mut bucket_key = Vec::with_capacity(lowered_keys.len());
        for (_, expr) in &lowered_keys {
            let val = normalize_exec_value(eval_expr(expr, &plain, ctx.tracker, true)?)?;
            bucket_key.push(CanonicalScalarKey::try_from_value(&val)?);
            key_vals.push(val);
        }
        if !buckets.contains_key(&bucket_key) && buckets.len() >= ctx.budget.max_emitted_rows {
            return Err(AntiJoinError::BudgetExceeded {
                limit: "maxEmittedRows",
                observed: buckets.len().saturating_add(1),
                max: ctx.budget.max_emitted_rows,
            });
        }
        let bucket = buckets
            .entry(bucket_key)
            .or_insert_with(|| AntiJoinGroupBucket::new(key_vals));
        bucket.push_row(plain, row.evidence_refs, row.absence);
    }

    let mut out = Vec::with_capacity(buckets.len());
    for (_, bucket) in buckets {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let agg_rows = eval_group(
            bucket.rows,
            &[],
            &lowered_measures,
            ctx.numeric_profile,
            ctx.tracker,
            ctx.exec_ctx,
        )
        .map_err(map_exec_err)?;
        let mut fields = BTreeMap::new();
        for (key, val) in keys.iter().zip(bucket.key_vals) {
            fields.insert(key.alias.clone(), val);
        }
        if let Some(first_agg) = agg_rows.into_iter().next() {
            for (k, v) in first_agg.fields {
                fields.insert(k, normalize_exec_value(v)?);
            }
        }
        out.push(AntiJoinOutputRow {
            fields,
            evidence_refs: bucket.evidence_refs.into_iter().collect(),
            absence: AntiJoinRowBasis::Grouped {
                contributing_grains: bucket.contributing_grains,
                bases: bucket.bases,
            },
        });
    }
    Ok(out)
}

fn eval_empty_group(
    keys: &[GroupKeyV2],
    lowered_measures: &[Measure],
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    if !keys.is_empty() {
        return Ok(Vec::new());
    }
    let agg_rows = eval_group(
        Vec::new(),
        &[],
        lowered_measures,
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
    Ok(vec![AntiJoinOutputRow {
        fields: normalize_fields(first.fields)?,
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
    contributing_grains: Vec<Vec<AntiJoinGrainField>>,
    bases: Vec<crate::anti_join::basis::AbsenceBasis>,
}

impl AntiJoinGroupBucket {
    const fn new(key_vals: Vec<Value>) -> Self {
        Self {
            key_vals,
            rows: Vec::new(),
            evidence_refs: BTreeSet::new(),
            contributing_grains: Vec::new(),
            bases: Vec::new(),
        }
    }

    fn push_row(&mut self, plain: Row, evidence_refs: Vec<String>, absence: AntiJoinRowBasis) {
        self.rows.push(plain);
        self.evidence_refs.extend(evidence_refs);
        match absence {
            AntiJoinRowBasis::Row { left_grain, basis } => {
                self.contributing_grains.push(left_grain);
                self.bases.push(basis);
            }
            AntiJoinRowBasis::Grouped {
                contributing_grains,
                bases,
            } => {
                self.contributing_grains.extend(contributing_grains);
                self.bases.extend(bases);
            }
        }
    }
}

fn eval_post_sort(
    rows: Vec<AntiJoinOutputRow>,
    keys: &[SortKeyV2],
    raw_join_in_scope: bool,
    ctx: &mut PostJoinEvalContext<'_>,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    let lowered_keys: Vec<(&SortKeyV2, Expr)> = keys
        .iter()
        .map(|k| Ok((k, lower_anti_expr(&k.expr, raw_join_in_scope)?)))
        .collect::<Result<_, AntiJoinError>>()?;

    let mut keyed = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(ctx.exec_ctx, ctx.dispatch_cancelled)?;
        let plain = row.to_plain_row();
        let mut sort_vals = Vec::with_capacity(lowered_keys.len());
        for (_, expr) in &lowered_keys {
            let val = normalize_exec_value(eval_expr(expr, &plain, ctx.tracker, true)?)?;
            sort_vals.push(val);
        }
        let tie_key = canonical_row_tie_key(&row)?;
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

fn lower_anti_expr(expr: &ExprV2, raw_join_in_scope: bool) -> Result<Expr, AntiJoinError> {
    match expr {
        ExprV2::JoinField {
            side,
            field_id,
            semantic_type,
        } => lower_join_field(*side, field_id, *semantic_type, raw_join_in_scope),
        ExprV2::AliasRef {
            alias,
            semantic_type,
        } => lower_alias_ref(alias, *semantic_type, raw_join_in_scope),
        ExprV2::AggregateRef {
            alias,
            agg,
            semantic_type,
        } => {
            if raw_join_in_scope {
                return Err(AntiJoinError::Exec(ExecError::MissingField {
                    field_id: alias.clone(),
                }));
            }
            Ok(Expr::AggregateRef {
                alias: alias.clone(),
                agg: *agg,
                semantic_type: *semantic_type,
            })
        }
        ExprV2::Literal { value } => Ok(Expr::Literal {
            value: value.clone(),
        }),
        ExprV2::Compare { cmp, left, right } => Ok(Expr::Compare {
            cmp: *cmp,
            left: Box::new(lower_anti_expr(left, raw_join_in_scope)?),
            right: Box::new(lower_anti_expr(right, raw_join_in_scope)?),
        }),
        ExprV2::Boolean { bool_op, args } => Ok(Expr::Boolean {
            bool_op: *bool_op,
            args: lower_anti_exprs(args, raw_join_in_scope)?,
        }),
        ExprV2::IsNull { input, negated } => Ok(Expr::IsNull {
            input: Box::new(lower_anti_expr(input, raw_join_in_scope)?),
            negated: *negated,
        }),
        ExprV2::In {
            input,
            values,
            negated,
        } => Ok(Expr::In {
            input: Box::new(lower_anti_expr(input, raw_join_in_scope)?),
            values: lower_anti_exprs(values, raw_join_in_scope)?,
            negated: *negated,
        }),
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
            Ok(Expr::Like {
                input: Box::new(lower_anti_expr(input, raw_join_in_scope)?),
                pattern: pattern.clone(),
                case_insensitive: false,
                negated: *negated,
            })
        }
    }
}

fn lower_join_field(
    side: JoinSide,
    field_id: &str,
    semantic_type: ken_compiler::SemanticType,
    raw_join_in_scope: bool,
) -> Result<Expr, AntiJoinError> {
    if side == JoinSide::Right {
        return Err(AntiJoinError::RightFieldUnavailableInAntiJoin {
            field_id: field_id.to_owned(),
        });
    }
    if !raw_join_in_scope {
        return Err(AntiJoinError::Exec(ExecError::MissingField {
            field_id: field_id.to_owned(),
        }));
    }
    Ok(Expr::Field {
        field_id: field_id.to_owned(),
        semantic_type,
    })
}

fn lower_alias_ref(
    alias: &str,
    semantic_type: ken_compiler::SemanticType,
    raw_join_in_scope: bool,
) -> Result<Expr, AntiJoinError> {
    if raw_join_in_scope {
        return Err(AntiJoinError::Exec(ExecError::MissingField {
            field_id: alias.to_owned(),
        }));
    }
    Ok(Expr::Field {
        field_id: alias.to_owned(),
        semantic_type,
    })
}

fn lower_anti_exprs(exprs: &[ExprV2], raw_join_in_scope: bool) -> Result<Vec<Expr>, AntiJoinError> {
    exprs
        .iter()
        .map(|e| lower_anti_expr(e, raw_join_in_scope))
        .collect()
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
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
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
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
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
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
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
        let mut tight_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &tight_budget,
            comparisons_used: &mut comparisons_used,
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
        let mut cancel_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancel_flag,
            budget: &default_budget,
            comparisons_used: &mut cancel_comparisons,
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
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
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
        let mut eval_ctx = PostJoinEvalContext {
            numeric_profile: EXACT_PROFILE_ID,
            tracker: &mut tracker,
            exec_ctx: &exec_ctx,
            dispatch_cancelled: &cancelled,
            budget: &budget,
            comparisons_used: &mut comparisons_used,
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
}
