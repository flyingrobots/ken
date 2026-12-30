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
use ken_numeric::ExactTracker;

use crate::aggregate::eval_group;
use crate::anti_join::basis::{
    AntiJoinGrainField, AntiJoinOutputRow, AntiJoinRowBasis, canonical_anti_join_rows_digest_hex,
};
use crate::anti_join::error::AntiJoinError;
use crate::exec::{ExecContext, ExecError, Row, Value, cmp_non_null, eval_expr, value_debug_key};

/// Evaluates all post-join `QueryNodeV2` stages above the base `Join(Anti)` node.
pub(crate) fn eval_post_join_node(
    node: &QueryNodeV2,
    base_rows: Vec<AntiJoinOutputRow>,
    numeric_profile: &str,
    tracker: &mut ExactTracker,
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    check_cancelled(exec_ctx, dispatch_cancelled)?;
    match node {
        QueryNodeV2::Join(_) => Ok(base_rows),
        QueryNodeV2::Filter { input, predicate } => {
            let rows = eval_post_join_node(
                input,
                base_rows,
                numeric_profile,
                tracker,
                exec_ctx,
                dispatch_cancelled,
            )?;
            eval_post_filter(rows, predicate, tracker, exec_ctx, dispatch_cancelled)
        }
        QueryNodeV2::Project { input, fields } => {
            let rows = eval_post_join_node(
                input,
                base_rows,
                numeric_profile,
                tracker,
                exec_ctx,
                dispatch_cancelled,
            )?;
            eval_post_project(rows, fields, tracker, exec_ctx, dispatch_cancelled)
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            let rows = eval_post_join_node(
                input,
                base_rows,
                numeric_profile,
                tracker,
                exec_ctx,
                dispatch_cancelled,
            )?;
            eval_post_group(
                rows,
                keys,
                measures,
                numeric_profile,
                tracker,
                exec_ctx,
                dispatch_cancelled,
            )
        }
        QueryNodeV2::Sort { input, keys } => {
            let rows = eval_post_join_node(
                input,
                base_rows,
                numeric_profile,
                tracker,
                exec_ctx,
                dispatch_cancelled,
            )?;
            eval_post_sort(rows, keys, tracker, exec_ctx, dispatch_cancelled)
        }
        QueryNodeV2::Limit { input, count } => {
            let rows = eval_post_join_node(
                input,
                base_rows,
                numeric_profile,
                tracker,
                exec_ctx,
                dispatch_cancelled,
            )?;
            let limit = usize::try_from(*count).unwrap_or(usize::MAX);
            Ok(rows.into_iter().take(limit).collect())
        }
    }
}

fn eval_post_filter(
    rows: Vec<AntiJoinOutputRow>,
    predicate: &ExprV2,
    tracker: &mut ExactTracker,
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    let lowered = lower_anti_expr(predicate)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(exec_ctx, dispatch_cancelled)?;
        let plain = row.to_plain_row();
        match eval_expr(&lowered, &plain, tracker, true)? {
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
    tracker: &mut ExactTracker,
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    let lowered_fields: Vec<(&str, Expr)> = fields
        .iter()
        .map(|f| Ok((f.alias.as_str(), lower_anti_expr(&f.expr)?)))
        .collect::<Result<_, AntiJoinError>>()?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(exec_ctx, dispatch_cancelled)?;
        let plain = row.to_plain_row();
        let mut projected = BTreeMap::new();
        for (alias, expr) in &lowered_fields {
            let val = eval_expr(expr, &plain, tracker, true)?;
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
    numeric_profile: &str,
    tracker: &mut ExactTracker,
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    let lowered_keys: Vec<(&str, Expr)> = keys
        .iter()
        .map(|k| Ok((k.alias.as_str(), lower_anti_expr(&k.expr)?)))
        .collect::<Result<_, AntiJoinError>>()?;
    let lowered_measures: Vec<Measure> = measures
        .iter()
        .map(|m| {
            let expr = m.expr.as_ref().map(lower_anti_expr).transpose()?;
            Ok(Measure {
                alias: m.alias.clone(),
                op: m.op,
                expr,
                semantic_type: m.semantic_type,
            })
        })
        .collect::<Result<_, AntiJoinError>>()?;

    if rows.is_empty() {
        return eval_empty_group(keys, &lowered_measures, numeric_profile, tracker, exec_ctx);
    }

    let mut buckets: BTreeMap<String, AntiJoinGroupBucket> = BTreeMap::new();
    for row in rows {
        check_cancelled(exec_ctx, dispatch_cancelled)?;
        let plain = row.to_plain_row();
        let mut key_vals = Vec::with_capacity(lowered_keys.len());
        let mut key_parts = Vec::with_capacity(lowered_keys.len());
        for (alias, expr) in &lowered_keys {
            let val = eval_expr(expr, &plain, tracker, true)?;
            key_parts.push(format!("{alias}={}", value_debug_key(&val)));
            key_vals.push(val);
        }
        let bucket_key = key_parts.join("\0");
        let bucket = buckets
            .entry(bucket_key)
            .or_insert_with(|| AntiJoinGroupBucket::new(key_vals));
        bucket.push_row(plain, row.evidence_refs, row.absence);
    }

    let mut out = Vec::with_capacity(buckets.len());
    for (_, bucket) in buckets {
        check_cancelled(exec_ctx, dispatch_cancelled)?;
        let agg_rows = eval_group(
            bucket.rows,
            &[],
            &lowered_measures,
            numeric_profile,
            tracker,
            exec_ctx,
        )
        .map_err(map_exec_err)?;
        let mut fields = BTreeMap::new();
        for (key, val) in keys.iter().zip(bucket.key_vals) {
            fields.insert(key.alias.clone(), val);
        }
        if let Some(first_agg) = agg_rows.into_iter().next() {
            for (k, v) in first_agg.fields {
                fields.insert(k, v);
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
    numeric_profile: &str,
    tracker: &mut ExactTracker,
    exec_ctx: &ExecContext,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    if !keys.is_empty() {
        return Ok(Vec::new());
    }
    let agg_rows = eval_group(
        Vec::new(),
        &[],
        lowered_measures,
        numeric_profile,
        tracker,
        exec_ctx,
    )
    .map_err(map_exec_err)?;
    let Some(first) = agg_rows.into_iter().next() else {
        return Ok(Vec::new());
    };
    Ok(vec![AntiJoinOutputRow {
        fields: first.fields,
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
    tracker: &mut ExactTracker,
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
) -> Result<Vec<AntiJoinOutputRow>, AntiJoinError> {
    let lowered_keys: Vec<(&SortKeyV2, Expr)> = keys
        .iter()
        .map(|k| Ok((k, lower_anti_expr(&k.expr)?)))
        .collect::<Result<_, AntiJoinError>>()?;

    let mut keyed = Vec::with_capacity(rows.len());
    for row in rows {
        check_cancelled(exec_ctx, dispatch_cancelled)?;
        let plain = row.to_plain_row();
        let mut sort_vals = Vec::with_capacity(lowered_keys.len());
        for (_, expr) in &lowered_keys {
            sort_vals.push(eval_expr(expr, &plain, tracker, true)?);
        }
        let tie_key = canonical_row_tie_key(&row)?;
        keyed.push((sort_vals, tie_key, row));
    }

    keyed.sort_by(|(a_vals, a_tie, _), (b_vals, b_tie, _)| {
        compare_sort_tuples(a_vals, b_vals, keys).then_with(|| a_tie.cmp(b_tie))
    });
    Ok(keyed.into_iter().map(|(_, _, row)| row).collect())
}

/// Deterministic canonical tie-breaker prioritizing preserved left grain (`RFC-11` §J05–§J06).
fn canonical_row_tie_key(row: &AntiJoinOutputRow) -> Result<(String, String), AntiJoinError> {
    let grain_key = match &row.absence {
        AntiJoinRowBasis::Row { left_grain, .. } => format_grain_tie_key(left_grain),
        AntiJoinRowBasis::Grouped {
            contributing_grains,
            ..
        } => contributing_grains
            .iter()
            .map(|g| format_grain_tie_key(g))
            .collect::<Vec<_>>()
            .join("\x1e"),
    };
    let row_digest = canonical_anti_join_rows_digest_hex(std::slice::from_ref(row))?;
    Ok((grain_key, row_digest))
}

pub(crate) fn format_grain_tie_key(grain: &[AntiJoinGrainField]) -> String {
    grain
        .iter()
        .map(|g| format!("{}={}", g.field_id, value_debug_key(&g.value)))
        .collect::<Vec<_>>()
        .join("\0")
}

fn compare_sort_tuples(a: &[Value], b: &[Value], keys: &[SortKeyV2]) -> Ordering {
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

fn lower_anti_expr(expr: &ExprV2) -> Result<Expr, AntiJoinError> {
    match expr {
        ExprV2::JoinField {
            side: JoinSide::Right,
            field_id,
            ..
        } => Err(AntiJoinError::RightFieldUnavailableInAntiJoin {
            field_id: field_id.clone(),
        }),
        ExprV2::JoinField {
            side: JoinSide::Left,
            field_id,
            semantic_type,
        } => Ok(Expr::Field {
            field_id: field_id.clone(),
            semantic_type: *semantic_type,
        }),
        ExprV2::AliasRef {
            alias,
            semantic_type,
        } => Ok(Expr::Field {
            field_id: alias.clone(),
            semantic_type: *semantic_type,
        }),
        ExprV2::Literal { value } => Ok(Expr::Literal {
            value: value.clone(),
        }),
        ExprV2::Compare { cmp, left, right } => Ok(Expr::Compare {
            cmp: *cmp,
            left: Box::new(lower_anti_expr(left)?),
            right: Box::new(lower_anti_expr(right)?),
        }),
        ExprV2::Boolean { bool_op, args } => {
            let lowered_args = args
                .iter()
                .map(lower_anti_expr)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Expr::Boolean {
                bool_op: *bool_op,
                args: lowered_args,
            })
        }
        ExprV2::IsNull { input, negated } => Ok(Expr::IsNull {
            input: Box::new(lower_anti_expr(input)?),
            negated: *negated,
        }),
        ExprV2::In {
            input,
            values,
            negated,
        } => {
            let lowered_vals = values
                .iter()
                .map(lower_anti_expr)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Expr::In {
                input: Box::new(lower_anti_expr(input)?),
                values: lowered_vals,
                negated: *negated,
            })
        }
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
                input: Box::new(lower_anti_expr(input)?),
                pattern: pattern.clone(),
                case_insensitive: false,
                negated: *negated,
            })
        }
        ExprV2::AggregateRef {
            alias,
            agg,
            semantic_type,
        } => Ok(Expr::AggregateRef {
            alias: alias.clone(),
            agg: *agg,
            semantic_type: *semantic_type,
        }),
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
