//! Independent left-key demand reconstruction (`K`) and deterministic local
//! operand filter evaluation (`RFC-11` §J04).
//!
//! Always reconstructs `K` from the **complete verified left bag** after local
//! left filtering (never from surviving matches), excluding rows that have any
//! SQL `NULL` key component while failing closed if a key column is withheld
//! (absent from the row map).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::containment::{SegmentRow, canonical_segment_rows_digest_hex};
use crate::domain::compare_canonical_values;
use crate::evidence::CanonicalValue;
use crate::ir::{BooleanOp, CompareOp, Expr, LiteralValue, SemanticType};
use crate::ir_v2::{JoinSide, QueryIrV2};
use crate::join_coverage::error::JoinCoverageError;
use crate::join_coverage::record::{
    JoinCoverageBudget, JoinKeyDomainBinding, JoinKeyScalar, JoinKeyTuple,
    compute_demanded_keys_digest, compute_local_predicates_digest,
};
use crate::join_typecheck::TypedJoinPlan;

/// Independently reconstructed left population summary and distinct non-null key set `K`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconstructedLeftDemand {
    /// Canonical `ken.segment-rows/v1` SHA-256 digest of the complete raw left input bag.
    pub left_raw_content_digest: String,
    /// Canonical `ken.join-predicate-binding/v1` digest of the left local filter chain.
    pub left_predicates_digest: String,
    /// Exact count of left rows surviving local left filters (`|L|`).
    pub left_filtered_row_count: u64,
    /// Count of surviving rows in `L` that had at least one SQL `NULL` join key component.
    pub null_key_row_count: u64,
    /// Canonical sorted distinct non-null join key tuples `K` reconstructed from `L`.
    pub demanded_keys: Vec<JoinKeyTuple>,
    /// Canonical `ken.join-key-demand/v1` digest over `demanded_keys`.
    pub demanded_keys_digest: String,
}

/// Independently reconstructs the filtered complete left population `L` and its distinct
/// non-null key set `K` from `left_rows`, enforcing `budget.max_left_rows` and
/// `budget.max_distinct_keys`.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] on budget exceedance, withheld/redacted key columns,
/// invalid key scalar types, or local predicate evaluation failure.
pub fn reconstruct_left_key_demand(
    ir: &QueryIrV2,
    typed_plan: &TypedJoinPlan,
    left_rows: &[SegmentRow],
    budget: &JoinCoverageBudget,
) -> Result<ReconstructedLeftDemand, JoinCoverageError> {
    if left_rows.len() > budget.max_left_rows {
        return Err(JoinCoverageError::LimitExceeded {
            limit: "maxLeftRows",
            context: format!("leftScan({})", typed_plan.left_relation()),
            observed: left_rows.len(),
            max: budget.max_left_rows,
        });
    }

    let (left_raw_content_digest, _) = canonical_segment_rows_digest_hex(left_rows)?;
    reconstruct_left_key_demand_with_digest(
        ir,
        typed_plan,
        left_rows,
        left_raw_content_digest,
        budget,
    )
}

pub(crate) fn reconstruct_left_key_demand_with_digest(
    ir: &QueryIrV2,
    typed_plan: &TypedJoinPlan,
    left_rows: &[SegmentRow],
    left_raw_content_digest: String,
    budget: &JoinCoverageBudget,
) -> Result<ReconstructedLeftDemand, JoinCoverageError> {
    let join = ir.join_node();
    let left_filters = join.left.local_filters();
    let left_predicates_digest =
        compute_local_predicates_digest(typed_plan.left_relation(), &left_filters, &ir.parameters)?;

    let key_specs: Vec<(String, SemanticType)> = typed_plan
        .resolved_key_pairs()
        .iter()
        .map(|p| (p.left_field.clone(), p.semantic_type))
        .collect();
    let key_domains: Vec<JoinKeyDomainBinding> = typed_plan
        .resolved_key_pairs()
        .iter()
        .map(JoinKeyDomainBinding::from)
        .collect();

    let mut filtered_count: u64 = 0;
    let mut null_key_count: u64 = 0;
    let mut distinct_keys: BTreeSet<JoinKeyTuple> = BTreeSet::new();

    for (row_index, row) in left_rows.iter().enumerate() {
        if !eval_local_operand_filters(row, &left_filters, typed_plan.left_relation(), row_index)? {
            continue;
        }
        filtered_count = filtered_count.saturating_add(1);
        match extract_key_tuple(
            row,
            &key_specs,
            JoinSide::Left,
            typed_plan.left_relation(),
            row_index,
        )? {
            Some(key_tuple) => {
                if !distinct_keys.contains(&key_tuple)
                    && distinct_keys.len() >= budget.max_distinct_keys
                {
                    return Err(JoinCoverageError::LimitExceeded {
                        limit: "maxDistinctKeys",
                        context: format!("leftDemand({})", typed_plan.left_relation()),
                        observed: distinct_keys.len().saturating_add(1),
                        max: budget.max_distinct_keys,
                    });
                }
                distinct_keys.insert(key_tuple);
            }
            None => {
                null_key_count = null_key_count.saturating_add(1);
            }
        }
    }

    let demanded_keys: Vec<JoinKeyTuple> = distinct_keys.into_iter().collect();
    let demanded_keys_digest = compute_demanded_keys_digest(
        typed_plan.left_relation(),
        typed_plan.right_relation(),
        &key_domains,
        &left_predicates_digest,
        &demanded_keys,
    )?;

    Ok(ReconstructedLeftDemand {
        left_raw_content_digest,
        left_predicates_digest,
        left_filtered_row_count: filtered_count,
        null_key_row_count: null_key_count,
        demanded_keys,
        demanded_keys_digest,
    })
}

/// Extracts an ordered non-null [`JoinKeyTuple`] from `row` according to `key_specs`.
///
/// - Returns `Ok(None)` when at least one key column is explicitly SQL `NULL`
///   (`CanonicalValue::Null`).
/// - Returns `Err(JoinCoverageError::WithheldKeyField)` when a key column is **absent**
///   from `row.values` (unavailable / redacted evidence is never silently treated as NULL).
/// - Returns `Err(JoinCoverageError::InvalidKeyScalar)` if a non-null key component has an
///   incompatible type.
///
/// # Errors
///
/// Returns [`JoinCoverageError`] on withheld key columns or invalid key scalar types.
pub fn extract_key_tuple(
    row: &SegmentRow,
    key_specs: &[(String, SemanticType)],
    side: JoinSide,
    relation: &str,
    row_index: usize,
) -> Result<Option<JoinKeyTuple>, JoinCoverageError> {
    let mut components = Vec::with_capacity(key_specs.len());
    let mut saw_null = false;
    let mut first_withheld: Option<String> = None;
    for (field_id, expected_ty) in key_specs {
        let Some(val) = row.values.get(field_id) else {
            if first_withheld.is_none() {
                first_withheld = Some(field_id.clone());
            }
            continue;
        };
        if matches!(val, CanonicalValue::Null) {
            saw_null = true;
            continue;
        }
        val.validate_against_schema(
            *expected_ty,
            false,
            &format!("{side}.{relation}.{field_id}"),
        )?;
        let scalar = JoinKeyScalar::from_canonical_value(
            val,
            &format!("{side}.{relation}.{field_id}[{row_index}]"),
        )?;
        if !saw_null && first_withheld.is_none() {
            components.push(scalar);
        }
    }
    if let Some(field_id) = first_withheld {
        return Err(JoinCoverageError::WithheldKeyField {
            relation: relation.to_owned(),
            field_id,
            row_index,
        });
    }
    if saw_null {
        return Ok(None);
    }
    Ok(Some(JoinKeyTuple::new(components)?))
}

/// Evaluates an ordered chain of local operand filter predicates against `row` using exact
/// SQL three-valued logic (`WHERE` keeps only `Some(true)`).
///
/// Explicit [`CanonicalValue::Null`] entries in `row.values` evaluate as SQL `NULL`, whereas
/// absent (withheld / redacted) columns fail closed with [`JoinCoverageError::WithheldFilterField`].
///
/// # Errors
///
/// Returns [`JoinCoverageError::WithheldFilterField`] if a referenced filter column is absent
/// from `row.values`, or [`JoinCoverageError::PredicateEvalError`] if an unsupported expression
/// (`AggregateRef`, case-insensitive `LIKE`) or invalid literal is encountered.
pub fn eval_local_operand_filters(
    row: &SegmentRow,
    filters: &[&Expr],
    relation: &str,
    row_index: usize,
) -> Result<bool, JoinCoverageError> {
    for expr in filters {
        if eval_bool_expr(row, expr, relation, row_index)? != Some(true) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Groups qualifying right rows (after local right filters) by their exact non-null key
/// tuple for keys in `demanded_keys`.
pub(crate) fn group_right_rows_by_demanded_keys(
    right_rows: &[SegmentRow],
    right_filters: &[&Expr],
    right_key_specs: &[(String, SemanticType)],
    right_relation: &str,
    demanded_keys: &[JoinKeyTuple],
) -> Result<BTreeMap<JoinKeyTuple, Vec<SegmentRow>>, JoinCoverageError> {
    let mut grouped: BTreeMap<JoinKeyTuple, Vec<SegmentRow>> = demanded_keys
        .iter()
        .map(|k| (k.clone(), Vec::new()))
        .collect();

    for (row_index, row) in right_rows.iter().enumerate() {
        if !eval_local_operand_filters(row, right_filters, right_relation, row_index)? {
            continue;
        }
        let Some(key_tuple) = extract_key_tuple(
            row,
            right_key_specs,
            JoinSide::Right,
            right_relation,
            row_index,
        )?
        else {
            continue;
        };
        if let Some(bucket) = grouped.get_mut(&key_tuple) {
            bucket.push(row.clone());
        }
    }

    Ok(grouped)
}

fn eval_bool_expr(
    row: &SegmentRow,
    expr: &Expr,
    relation: &str,
    row_index: usize,
) -> Result<Option<bool>, JoinCoverageError> {
    match expr {
        Expr::Boolean { bool_op, args } => {
            eval_boolean_op(row, *bool_op, args, relation, row_index)
        }
        Expr::Compare { cmp, left, right } => {
            let lv = eval_scalar_expr(row, left, relation, row_index)?;
            let rv = eval_scalar_expr(row, right, relation, row_index)?;
            if matches!(lv, CanonicalValue::Null) || matches!(rv, CanonicalValue::Null) {
                return Ok(None);
            }
            let Some(ord) = compare_canonical_values(&lv, &rv) else {
                return Err(JoinCoverageError::PredicateEvalError {
                    detail: format!("incompatible types in comparison: {lv:?} {cmp:?} {rv:?}"),
                });
            };
            let matched = match cmp {
                CompareOp::Eq => ord == Ordering::Equal,
                CompareOp::Ne => ord != Ordering::Equal,
                CompareOp::Lt => ord == Ordering::Less,
                CompareOp::Lte => ord != Ordering::Greater,
                CompareOp::Gt => ord == Ordering::Greater,
                CompareOp::Gte => ord != Ordering::Less,
            };
            Ok(Some(matched))
        }
        Expr::IsNull { input, negated } => {
            let val = eval_scalar_expr(row, input, relation, row_index)?;
            let is_null = matches!(val, CanonicalValue::Null);
            Ok(Some(if *negated { !is_null } else { is_null }))
        }
        Expr::In {
            input,
            values,
            negated,
        } => eval_in_expr(row, input, values, *negated, relation, row_index),
        Expr::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => {
            if *case_insensitive {
                return Err(JoinCoverageError::PredicateEvalError {
                    detail: "case-insensitive LIKE (locale folding) is forbidden in join filters"
                        .to_owned(),
                });
            }
            let val = eval_scalar_expr(row, input, relation, row_index)?;
            match val {
                CanonicalValue::Null => Ok(None),
                CanonicalValue::String(s) => {
                    let matched = sql_like_exact(&s, pattern);
                    Ok(Some(if *negated { !matched } else { matched }))
                }
                other => Err(JoinCoverageError::PredicateEvalError {
                    detail: format!("LIKE expects String operand, found {other:?}"),
                }),
            }
        }
        Expr::Field { .. } | Expr::Literal { .. } => {
            match eval_scalar_expr(row, expr, relation, row_index)? {
                CanonicalValue::Null => Ok(None),
                CanonicalValue::Bool(b) => Ok(Some(b)),
                other => Err(JoinCoverageError::PredicateEvalError {
                    detail: format!("expected boolean filter expression, found {other:?}"),
                }),
            }
        }
        Expr::AggregateRef { .. } => Err(JoinCoverageError::PredicateEvalError {
            detail: "aggregate references are forbidden in local join operand filters".to_owned(),
        }),
    }
}

fn eval_boolean_op(
    row: &SegmentRow,
    op: BooleanOp,
    args: &[Expr],
    relation: &str,
    row_index: usize,
) -> Result<Option<bool>, JoinCoverageError> {
    match op {
        BooleanOp::And => {
            let mut saw_unknown = false;
            for arg in args {
                match eval_bool_expr(row, arg, relation, row_index)? {
                    Some(false) => return Ok(Some(false)),
                    None => saw_unknown = true,
                    Some(true) => {}
                }
            }
            Ok(if saw_unknown { None } else { Some(true) })
        }
        BooleanOp::Or => {
            let mut saw_unknown = false;
            for arg in args {
                match eval_bool_expr(row, arg, relation, row_index)? {
                    Some(true) => return Ok(Some(true)),
                    None => saw_unknown = true,
                    Some(false) => {}
                }
            }
            Ok(if saw_unknown { None } else { Some(false) })
        }
        BooleanOp::Not => {
            let Some(inner) = args.first() else {
                return Err(JoinCoverageError::PredicateEvalError {
                    detail: "NOT requires exactly one operand".to_owned(),
                });
            };
            Ok(eval_bool_expr(row, inner, relation, row_index)?.map(|b| !b))
        }
    }
}

fn eval_in_expr(
    row: &SegmentRow,
    input: &Expr,
    values: &[Expr],
    negated: bool,
    relation: &str,
    row_index: usize,
) -> Result<Option<bool>, JoinCoverageError> {
    let target = eval_scalar_expr(row, input, relation, row_index)?;
    if matches!(target, CanonicalValue::Null) {
        return Ok(None);
    }
    let mut saw_null = false;
    for candidate_expr in values {
        let candidate = eval_scalar_expr(row, candidate_expr, relation, row_index)?;
        if matches!(candidate, CanonicalValue::Null) {
            saw_null = true;
            continue;
        }
        let Some(ord) = compare_canonical_values(&target, &candidate) else {
            return Err(JoinCoverageError::PredicateEvalError {
                detail: format!("incompatible types in IN predicate: {target:?} vs {candidate:?}"),
            });
        };
        if ord == Ordering::Equal {
            return Ok(Some(!negated));
        }
    }
    if saw_null {
        Ok(None)
    } else {
        Ok(Some(negated))
    }
}

fn eval_scalar_expr(
    row: &SegmentRow,
    expr: &Expr,
    relation: &str,
    row_index: usize,
) -> Result<CanonicalValue, JoinCoverageError> {
    match expr {
        Expr::Field { field_id, .. } => row.values.get(field_id).cloned().ok_or_else(|| {
            JoinCoverageError::WithheldFilterField {
                relation: relation.to_owned(),
                field_id: field_id.clone(),
                row_index,
            }
        }),
        Expr::Literal { value } => literal_to_canonical(value),
        Expr::Compare { .. }
        | Expr::Boolean { .. }
        | Expr::IsNull { .. }
        | Expr::In { .. }
        | Expr::Like { .. } => match eval_bool_expr(row, expr, relation, row_index)? {
            Some(b) => Ok(CanonicalValue::Bool(b)),
            None => Ok(CanonicalValue::Null),
        },
        Expr::AggregateRef { .. } => Err(JoinCoverageError::PredicateEvalError {
            detail: "aggregate references are forbidden in local join operand filters".to_owned(),
        }),
    }
}

fn literal_to_canonical(value: &LiteralValue) -> Result<CanonicalValue, JoinCoverageError> {
    match value {
        LiteralValue::Null => Ok(CanonicalValue::Null),
        LiteralValue::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        LiteralValue::String(s) => Ok(CanonicalValue::String(s.clone())),
        LiteralValue::ExactInt(raw) => {
            let parsed = ken_canon::ExactInt::parse(raw).map_err(|err| {
                JoinCoverageError::PredicateEvalError {
                    detail: err.to_string(),
                }
            })?;
            Ok(CanonicalValue::ExactInt(parsed))
        }
        LiteralValue::ExactRational(raw) => {
            let Some((num_s, den_s)) = raw.split_once('/') else {
                return Err(JoinCoverageError::PredicateEvalError {
                    detail: format!("malformed exact rational literal {raw:?}"),
                });
            };
            let num: i128 = num_s
                .parse()
                .map_err(|_| JoinCoverageError::PredicateEvalError {
                    detail: format!("rational numerator {num_s:?} out of i128 range"),
                })?;
            let den: i128 = den_s
                .parse()
                .map_err(|_| JoinCoverageError::PredicateEvalError {
                    detail: format!("rational denominator {den_s:?} out of i128 range"),
                })?;
            let rat = ken_canon::ExactRational::from_i128(num, den).map_err(|err| {
                JoinCoverageError::PredicateEvalError {
                    detail: err.to_string(),
                }
            })?;
            Ok(CanonicalValue::ExactRational(rat))
        }
        LiteralValue::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(JoinCoverageError::PredicateEvalError {
                    detail: "nonfinite binary64 literal in local filter".to_owned(),
                });
            }
            Ok(CanonicalValue::Binary64Finite(if *f == 0.0 {
                0.0
            } else {
                *f
            }))
        }
    }
}

/// Exact case-sensitive SQL `LIKE` matching (`%` any sequence, `_` single char).
fn sql_like_exact(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pattern_idx: Option<usize> = None;
    let mut star_match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '%' {
            star_pattern_idx = Some(pi);
            pi = pi.saturating_add(1);
            star_match_idx = ti;
        } else if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti = ti.saturating_add(1);
            pi = pi.saturating_add(1);
        } else if let Some(sp) = star_pattern_idx {
            pi = sp.saturating_add(1);
            star_match_idx = star_match_idx.saturating_add(1);
            ti = star_match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}
