//! Silver-row `WHERE` predicate extraction and evaluation for branch delta verification (`J-8`).
//!
//! Extracts pre-group/pre-projection [`QueryNode::Filter`] predicates from a validated
//! `data-query-ir/v1` tree and evaluates them against Silver [`Row`]s using the exact
//! three-valued SQL comparison semantics of `ken-exec`.

use std::cmp::Ordering;

use ken_compiler::{BooleanOp, CompareOp, Expr, LiteralValue, QueryNode};
use ken_exec::{Row, Value};
use ken_numeric::{ExactBigInt, ExactBigRational, ExactBudget, ExactTracker};

/// Typed refusal reason when a query's `WHERE` / `LIMIT` structure cannot be
/// represented as a Silver-row predicate for delta attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SilverPredicateError {
    /// Post-group `HAVING` or post-projection filter.
    UnsupportedPredicate(String),
    /// Pre-group or ungrouped `LIMIT` restricting input rows.
    UnsupportedLimit(String),
}

impl SilverPredicateError {
    /// Stable machine-readable failure code for verification reports.
    #[must_use]
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedPredicate(_) => "EXPECTED_EXPLANATION_UNSUPPORTED_PREDICATE",
            Self::UnsupportedLimit(_) => "EXPECTED_EXPLANATION_UNSUPPORTED_LIMIT",
        }
    }

    /// Consumes the error and returns its internal diagnostic detail string.
    #[must_use]
    pub(crate) fn into_detail(self) -> String {
        match self {
            Self::UnsupportedPredicate(detail) | Self::UnsupportedLimit(detail) => detail,
        }
    }
}

/// Extracts all Silver-level `WHERE` filter predicates from `root`.
///
/// Fails closed if:
/// - a [`QueryNode::Filter`] sits above [`QueryNode::Group`] (`HAVING`) or above
///   [`QueryNode::Project`] (operating on projected aliases rather than Silver rows), OR
/// - a [`QueryNode::Limit`] sits below [`QueryNode::Group`] or in an ungrouped query
///   where it restricts Silver input rows before aggregation.
///
/// # Errors
///
/// Returns [`SilverPredicateError`] when a query filter or input limit cannot be
/// represented as a Silver-row predicate.
pub(crate) fn extract_silver_where_predicates(
    root: &QueryNode,
) -> Result<Vec<&Expr>, SilverPredicateError> {
    let has_group = tree_contains_group(root);
    let mut predicates = Vec::new();
    collect_predicates(root, has_group, false, &mut predicates)?;
    predicates.reverse();
    Ok(predicates)
}

/// Validates that `predicates` contain only Silver-row expressions and evaluate cleanly
/// across all rows in `baseline_silver` and `branch_silver` under `budget`.
///
/// # Errors
///
/// Returns an actionable error string if any predicate uses an unsupported construct
/// (such as [`Expr::AggregateRef`]) or errors while evaluating a Silver row.
pub(crate) fn validate_and_check_silver_predicates(
    predicates: &[&Expr],
    baseline_silver: &[Row],
    branch_silver: &[Row],
    budget: ExactBudget,
) -> Result<(), String> {
    let mut literal_tracker = ExactTracker::new(budget);
    for pred in predicates {
        validate_silver_expr(pred, &mut literal_tracker)?;
    }
    for row in baseline_silver.iter().chain(branch_silver.iter()) {
        let _ = eval_silver_predicates(predicates, row, budget)?;
    }
    Ok(())
}

/// Evaluates all extracted Silver `WHERE` predicates conjunctively against `row`.
///
/// # Errors
///
/// Returns an error string on missing field, type mismatch, invalid literal, or exact
/// budget exhaustion.
pub(crate) fn eval_silver_predicates(
    predicates: &[&Expr],
    row: &Row,
    budget: ExactBudget,
) -> Result<bool, String> {
    let mut tracker = ExactTracker::new(budget);
    for pred in predicates {
        match eval_expr(pred, row, &mut tracker)? {
            Value::Bool(true) => {}
            Value::Bool(false) | Value::Null => return Ok(false),
            other => {
                return Err(format!("expected boolean WHERE predicate, found {other:?}"));
            }
        }
    }
    Ok(true)
}

fn tree_contains_group(node: &QueryNode) -> bool {
    match node {
        QueryNode::Group { .. } => true,
        QueryNode::Scan { .. } => false,
        QueryNode::Filter { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => tree_contains_group(input),
    }
}

fn tree_contains_project(node: &QueryNode) -> bool {
    match node {
        QueryNode::Project { .. } => true,
        QueryNode::Scan { .. } => false,
        QueryNode::Filter { input, .. }
        | QueryNode::Group { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => tree_contains_project(input),
    }
}

fn collect_predicates<'a>(
    node: &'a QueryNode,
    has_group: bool,
    below_group: bool,
    out: &mut Vec<&'a Expr>,
) -> Result<(), SilverPredicateError> {
    match node {
        QueryNode::Scan { .. } => Ok(()),
        QueryNode::Group { input, .. } => collect_predicates(input, has_group, true, out),
        QueryNode::Filter { input, predicate } => {
            if has_group && !below_group {
                return Err(SilverPredicateError::UnsupportedPredicate(
                    "post-group HAVING filter cannot be represented as a Silver row WHERE predicate"
                        .to_owned(),
                ));
            }
            if tree_contains_project(input) {
                return Err(SilverPredicateError::UnsupportedPredicate(
                    "post-projection filter cannot be represented as a Silver row WHERE predicate"
                        .to_owned(),
                ));
            }
            out.push(predicate);
            collect_predicates(input, has_group, below_group, out)
        }
        QueryNode::Limit { input, .. } => {
            if below_group || !has_group {
                return Err(SilverPredicateError::UnsupportedLimit(
                    "pre-group or ungrouped LIMIT cannot be represented as a Silver row WHERE predicate"
                        .to_owned(),
                ));
            }
            collect_predicates(input, has_group, below_group, out)
        }
        QueryNode::Project { input, .. } | QueryNode::Sort { input, .. } => {
            collect_predicates(input, has_group, below_group, out)
        }
    }
}

fn validate_silver_expr(expr: &Expr, tracker: &mut ExactTracker) -> Result<(), String> {
    match expr {
        Expr::Field { .. } => Ok(()),
        Expr::Literal { value } => {
            let _ = eval_literal(value, tracker)?;
            Ok(())
        }
        Expr::Compare { left, right, .. } => {
            validate_silver_expr(left, tracker)?;
            validate_silver_expr(right, tracker)
        }
        Expr::Boolean { bool_op, args } => {
            if *bool_op == BooleanOp::Not && args.len() != 1 {
                return Err(format!(
                    "NOT predicate expected 1 operand, found {}",
                    args.len()
                ));
            }
            for arg in args {
                validate_silver_expr(arg, tracker)?;
            }
            Ok(())
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            validate_silver_expr(input, tracker)
        }
        Expr::In { input, values, .. } => {
            validate_silver_expr(input, tracker)?;
            for item in values {
                validate_silver_expr(item, tracker)?;
            }
            Ok(())
        }
        Expr::AggregateRef { alias, .. } => Err(format!(
            "aggregate reference {alias:?} is unsupported in Silver WHERE predicate"
        )),
    }
}

fn eval_expr(expr: &Expr, row: &Row, tracker: &mut ExactTracker) -> Result<Value, String> {
    match expr {
        Expr::Field { field_id, .. } => {
            row.fields.get(field_id).cloned().ok_or_else(|| {
                format!("missing field {field_id:?} while evaluating WHERE predicate")
            })
        }
        Expr::Literal { value } => eval_literal(value, tracker),
        Expr::Compare { cmp, left, right } => eval_compare(*cmp, left, right, row, tracker),
        Expr::Boolean { bool_op, args } => eval_boolean(*bool_op, args, row, tracker),
        Expr::IsNull { input, negated } => {
            let is_null = matches!(eval_expr(input, row, tracker)?, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::In {
            input,
            values,
            negated,
        } => eval_in(input, values, *negated, row, tracker),
        Expr::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => eval_like(input, pattern, *case_insensitive, *negated, row, tracker),
        Expr::AggregateRef { alias, .. } => Err(format!(
            "aggregate reference {alias:?} is unsupported in Silver WHERE predicate"
        )),
    }
}

fn eval_compare(
    cmp: CompareOp,
    left: &Expr,
    right: &Expr,
    row: &Row,
    tracker: &mut ExactTracker,
) -> Result<Value, String> {
    let l = eval_expr(left, row, tracker)?;
    let r = eval_expr(right, row, tracker)?;
    if matches!(l, Value::Null) || matches!(r, Value::Null) {
        return Ok(Value::Null);
    }
    let ord = cmp_non_null(&l, &r)?;
    let matched = match cmp {
        CompareOp::Eq => ord == Ordering::Equal,
        CompareOp::Ne => ord != Ordering::Equal,
        CompareOp::Lt => ord == Ordering::Less,
        CompareOp::Lte => ord != Ordering::Greater,
        CompareOp::Gt => ord == Ordering::Greater,
        CompareOp::Gte => ord != Ordering::Less,
    };
    Ok(Value::Bool(matched))
}

fn eval_boolean(
    op: BooleanOp,
    args: &[Expr],
    row: &Row,
    tracker: &mut ExactTracker,
) -> Result<Value, String> {
    match op {
        BooleanOp::Not => {
            let first = args
                .first()
                .ok_or_else(|| "NOT predicate missing operand".to_owned())?;
            match eval_expr(first, row, tracker)? {
                Value::Bool(b) => Ok(Value::Bool(!b)),
                Value::Null => Ok(Value::Null),
                other => Err(format!("NOT expected boolean, found {other:?}")),
            }
        }
        BooleanOp::And => {
            let mut saw_null = false;
            for arg in args {
                match eval_expr(arg, row, tracker)? {
                    Value::Bool(false) => return Ok(Value::Bool(false)),
                    Value::Bool(true) => {}
                    Value::Null => saw_null = true,
                    other => return Err(format!("AND expected boolean, found {other:?}")),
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
                match eval_expr(arg, row, tracker)? {
                    Value::Bool(true) => return Ok(Value::Bool(true)),
                    Value::Bool(false) => {}
                    Value::Null => saw_null = true,
                    other => return Err(format!("OR expected boolean, found {other:?}")),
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

fn eval_in(
    input: &Expr,
    values: &[Expr],
    negated: bool,
    row: &Row,
    tracker: &mut ExactTracker,
) -> Result<Value, String> {
    let candidate = eval_expr(input, row, tracker)?;
    if matches!(candidate, Value::Null) {
        return Ok(Value::Null);
    }
    let mut found = false;
    for v in values {
        let item = eval_expr(v, row, tracker)?;
        if !matches!(item, Value::Null) && cmp_non_null(&candidate, &item)? == Ordering::Equal {
            found = true;
            break;
        }
    }
    Ok(Value::Bool(if negated { !found } else { found }))
}

fn eval_like(
    input: &Expr,
    pattern: &str,
    case_insensitive: bool,
    negated: bool,
    row: &Row,
    tracker: &mut ExactTracker,
) -> Result<Value, String> {
    let val = eval_expr(input, row, tracker)?;
    let Value::String(text) = val else {
        return if matches!(val, Value::Null) {
            Ok(Value::Null)
        } else {
            Err("LIKE requires string operand".to_owned())
        };
    };
    let matched = simple_like(&text, pattern, case_insensitive);
    Ok(Value::Bool(if negated { !matched } else { matched }))
}

fn eval_literal(lit: &LiteralValue, tracker: &mut ExactTracker) -> Result<Value, String> {
    match lit {
        LiteralValue::Null => Ok(Value::Null),
        LiteralValue::Bool(b) => Ok(Value::Bool(*b)),
        LiteralValue::String(s) => Ok(Value::String(s.clone())),
        LiteralValue::ExactInt(s) => ExactBigInt::parse_str(s, tracker)
            .map(Value::ExactInt)
            .map_err(|e| format!("invalid exact int literal {s:?}: {e}")),
        LiteralValue::ExactRational(s) => {
            let (num, den) = s
                .split_once('/')
                .ok_or_else(|| format!("invalid exact rational literal {s:?}"))?;
            let n = ExactBigInt::parse_str(num, tracker)
                .map_err(|e| format!("invalid rational numerator {num:?}: {e}"))?;
            let d = ExactBigInt::parse_str(den, tracker)
                .map_err(|e| format!("invalid rational denominator {den:?}: {e}"))?;
            ExactBigRational::from_ints(&n, &d, tracker)
                .map(Value::ExactRational)
                .map_err(|e| format!("invalid exact rational literal {s:?}: {e}"))
        }
        LiteralValue::Binary64Finite(v) => {
            if !v.is_finite() {
                return Err("nonfinite float literal rejected".to_owned());
            }
            Ok(Value::Binary64Finite(if *v == 0.0 { 0.0 } else { *v }))
        }
    }
}

fn cmp_non_null(a: &Value, b: &Value) -> Result<Ordering, String> {
    match (a, b) {
        (Value::Bool(x), Value::Bool(y)) => Ok(x.cmp(y)),
        (Value::String(x), Value::String(y)) => Ok(x.cmp(y)),
        (Value::ExactInt(x), Value::ExactInt(y)) => Ok(x.cmp(y)),
        (Value::ExactRational(x), Value::ExactRational(y)) => Ok(x.cmp(y)),
        (Value::Binary64Finite(x), Value::Binary64Finite(y)) => x
            .partial_cmp(y)
            .ok_or_else(|| "cannot compare nonfinite binary64 values".to_owned()),
        _ => Err(format!("cannot compare {a:?} and {b:?}")),
    }
}

fn simple_like(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    let t = if case_insensitive {
        text.to_lowercase()
    } else {
        text.to_owned()
    };
    let p = if case_insensitive {
        pattern.to_lowercase()
    } else {
        pattern.to_owned()
    };
    let tb: Vec<char> = t.chars().collect();
    let pb: Vec<char> = p.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut match_ti) = (None, 0usize);
    while ti < tb.len() {
        if let (Some(&pc), Some(&tc)) = (pb.get(pi), tb.get(ti))
            && (pc == '_' || pc == tc)
        {
            ti += 1;
            pi += 1;
        } else if pb.get(pi) == Some(&'%') {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pb.get(pi) == Some(&'%') {
        pi += 1;
    }
    pi == pb.len()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ken_compiler::{AggregateOp, GroupKey, Layer, Measure, RelationRef, SemanticType};

    use super::*;

    fn scan_node() -> QueryNode {
        QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: "items".to_owned(),
                schema_digest: None,
            },
        }
    }

    #[test]
    fn post_group_having_filter_is_rejected_as_unsupported_predicate() {
        let grouped = QueryNode::Group {
            input: Box::new(scan_node()),
            keys: vec![GroupKey {
                alias: "group".to_owned(),
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![Measure {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let having = QueryNode::Filter {
            input: Box::new(grouped),
            predicate: Expr::Compare {
                cmp: CompareOp::Gt,
                left: Box::new(Expr::AggregateRef {
                    alias: "total".to_owned(),
                    agg: AggregateOp::Sum,
                    semantic_type: SemanticType::ExactInt,
                }),
                right: Box::new(Expr::Literal {
                    value: LiteralValue::ExactInt("10".to_owned()),
                }),
            },
        };
        let err = extract_silver_where_predicates(&having);
        assert!(err.is_err(), "HAVING filter must be rejected fail-closed");
    }

    #[test]
    fn stacked_where_predicates_evaluate_conjunctively_with_three_valued_logic()
    -> Result<(), String> {
        let p1 = Expr::Compare {
            cmp: CompareOp::Gte,
            left: Box::new(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            right: Box::new(Expr::Literal {
                value: LiteralValue::ExactInt("10".to_owned()),
            }),
        };
        let p2 = Expr::Like {
            input: Box::new(Expr::Field {
                field_id: "group".to_owned(),
                semantic_type: SemanticType::String,
            }),
            pattern: "g%".to_owned(),
            case_insensitive: false,
            negated: false,
        };
        let root = QueryNode::Filter {
            input: Box::new(QueryNode::Filter {
                input: Box::new(scan_node()),
                predicate: p1,
            }),
            predicate: p2,
        };
        let preds =
            extract_silver_where_predicates(&root).map_err(SilverPredicateError::into_detail)?;
        assert_eq!(preds.len(), 2);

        let budget = ExactBudget::default();
        let tracker = ExactTracker::new(budget);
        let match_row = Row::new(BTreeMap::from([
            ("group".to_owned(), Value::String("g1".to_owned())),
            (
                "value".to_owned(),
                Value::ExactInt(ExactBigInt::from_i128(15, &tracker).map_err(|e| e.to_string())?),
            ),
        ]));
        let null_row = Row::new(BTreeMap::from([
            ("group".to_owned(), Value::String("g1".to_owned())),
            ("value".to_owned(), Value::Null),
        ]));
        let other_group = Row::new(BTreeMap::from([
            ("group".to_owned(), Value::String("x1".to_owned())),
            (
                "value".to_owned(),
                Value::ExactInt(ExactBigInt::from_i128(15, &tracker).map_err(|e| e.to_string())?),
            ),
        ]));
        validate_and_check_silver_predicates(
            &preds,
            &[match_row.clone(), null_row.clone()],
            std::slice::from_ref(&other_group),
            budget,
        )?;
        assert!(eval_silver_predicates(&preds, &match_row, budget)?);
        assert!(!eval_silver_predicates(&preds, &null_row, budget)?);
        assert!(!eval_silver_predicates(&preds, &other_group, budget)?);
        Ok(())
    }

    #[test]
    fn cr7_inner_limit_below_group_is_rejected() {
        let limited_scan = QueryNode::Limit {
            input: Box::new(scan_node()),
            count: 2,
        };
        let grouped = QueryNode::Group {
            input: Box::new(limited_scan),
            keys: vec![GroupKey {
                alias: "group".to_owned(),
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![Measure {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let err = extract_silver_where_predicates(&grouped);
        assert!(
            err.is_err(),
            "CR-7: inner Limit below Group MUST be rejected fail-closed"
        );
    }

    #[test]
    fn cr7_ungrouped_limit_is_rejected() {
        let limited = QueryNode::Limit {
            input: Box::new(scan_node()),
            count: 1,
        };
        let err = extract_silver_where_predicates(&limited);
        assert!(
            err.is_err(),
            "CR-7: ungrouped Limit restricting input rows MUST be rejected fail-closed"
        );
    }
}
