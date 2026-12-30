//! Linear reference executor for `Scan`, `Filter`, `Project`, `Sort`, and `Limit` (`G4a`).
//!
//! Enforces:
//! - Authorization scope checks before scanning a relation (`R03`).
//! - Cooperative cancellation before scanning and between rows (`R03`).
//! - Unavailable history reported as a typed error, never an empty result (`R03`).
//! - Explicit `SortDirection` and `NullsOrder` with deterministic canonical
//!   tie-breaking so permuted input orders yield identical output (`E16`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use ken_canon::CanonError;
use ken_compiler::{
    AdmittedPlan, BooleanOp, CompareOp, Expr, LiteralValue, NullsOrder, QueryIr, QueryNode,
    RelationRef, SortDirection, SortKey,
};
use ken_numeric::{
    Binary64Error, ExactBigInt, ExactBigRational, ExactBudget, ExactError, ExactTracker,
    ProfileError,
};
use thiserror::Error;

/// Runtime typed cell value produced by a [`CutProvider`] or expression.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// SQL `NULL`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// UTF-8 string value.
    String(String),
    /// Exact arbitrary-precision signed integer.
    ExactInt(ExactBigInt),
    /// Exact arbitrary-precision reduced rational.
    ExactRational(ExactBigRational),
    /// Finite IEEE-754 binary64 number (`-0.0` normalized to `0.0`).
    Binary64Finite(f64),
}

/// Witnessed row emitted by a [`CutProvider`].
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// Column values keyed by resolved field ID or projection alias.
    pub fields: BTreeMap<String, Value>,
    /// Native evidence references backing this row for lineage reconstruction.
    pub evidence_refs: Vec<String>,
}

impl Row {
    /// Creates a row with the given field values and no evidence references.
    #[must_use]
    pub const fn new(fields: BTreeMap<String, Value>) -> Self {
        Self {
            fields,
            evidence_refs: Vec::new(),
        }
    }

    /// Creates a row carrying native evidence references.
    #[must_use]
    pub const fn with_evidence(
        fields: BTreeMap<String, Value>,
        evidence_refs: Vec<String>,
    ) -> Self {
        Self {
            fields,
            evidence_refs,
        }
    }

    fn canonical_tie_key(&self) -> String {
        let mut parts = Vec::with_capacity(self.fields.len());
        for (k, v) in &self.fields {
            parts.push(format!("{k}={}", value_debug_key(v)));
        }
        parts.join("\0")
    }
}

/// Authorization and cancellation context propagated into every provider call.
#[derive(Debug, Clone)]
pub struct ExecContext {
    /// Authorized relation names permitted for scanning.
    pub authorized_scopes: BTreeSet<String>,
    /// Cooperative cancellation flag checked before scans and per row.
    pub cancelled: Arc<AtomicBool>,
}

impl ExecContext {
    /// Creates a context authorizing the given relation names.
    #[must_use]
    pub fn with_scopes<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            authorized_scopes: scopes.into_iter().map(Into::into).collect(),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Requests cooperative cancellation.
    pub fn cancel(&self) {
        self.cancelled.store(true, AtomicOrdering::SeqCst);
    }

    /// Returns true if cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(AtomicOrdering::SeqCst)
    }

    /// Checks cancellation and returns [`ExecError::Cancelled`] if set.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::Cancelled`] when cancellation was requested.
    pub fn check_cancelled(&self) -> Result<(), ExecError> {
        if self.is_cancelled() {
            return Err(ExecError::Cancelled);
        }
        Ok(())
    }

    /// Checks that `relation` is authorized in this execution context.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::ScopeDenied`] if `relation` is not authorized.
    pub fn require_scope(&self, relation: &str) -> Result<(), ExecError> {
        if self.authorized_scopes.contains(relation) {
            Ok(())
        } else {
            Err(ExecError::ScopeDenied {
                relation: relation.to_owned(),
            })
        }
    }
}

/// Typed errors returned by the reference executor.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ExecError {
    /// Caller lacked authorization to scan the requested relation.
    #[error("access denied for relation {relation:?}")]
    ScopeDenied {
        /// Relation name denied.
        relation: String,
    },
    /// Required provider history or cut was unavailable.
    #[error("history unavailable for cut {cut_digest:?}, relation {relation:?}")]
    HistoryUnavailable {
        /// Cut digest requested.
        cut_digest: String,
        /// Relation name requested.
        relation: String,
    },
    /// Execution was cancelled cooperatively.
    #[error("execution cancelled")]
    Cancelled,
    /// Query node is not supported by the linear reference executor.
    #[error("operator {op:?} is not supported by linear executor")]
    UnsupportedOperator {
        /// Unsupported operator name.
        op: &'static str,
    },
    /// Referenced field was absent from an input row.
    #[error("missing field {field_id:?} in row")]
    MissingField {
        /// Missing field identifier.
        field_id: String,
    },
    /// Type mismatch or non-boolean predicate encountered at runtime.
    #[error("runtime type error: {detail}")]
    TypeMismatch {
        /// Diagnostic detail.
        detail: String,
    },
    /// Exact literal parsing failed under budget.
    #[error("exact literal error: {0}")]
    Exact(#[from] ExactError),
    /// Finite binary64 arithmetic failed (overflow, division by zero, or backend refusal).
    #[error("binary64 error: {0}")]
    Binary64(#[from] Binary64Error),
    /// Unratified statistic or profile validation failed.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// Numeric profile identifier is not supported by the executor.
    #[error("unsupported numeric profile {found:?}")]
    UnsupportedNumericProfile {
        /// Unrecognized profile identifier.
        found: String,
    },
    /// Canonical JSON / JCS digesting failed.
    #[error("canonical encoding error: {0}")]
    Canon(#[from] CanonError),
    /// Derivation receipt failed integrity verification.
    #[error("derivation receipt mismatch: {reason}")]
    ReceiptMismatch {
        /// Diagnostic reason describing the mismatch.
        reason: String,
    },
    /// Non-finite binary64 literal encountered.
    #[error("non-finite binary64 value")]
    NonFinite,
}

/// Historical provider interface returning witnessed rows at a fixed cut (`R03`).
pub trait CutProvider {
    /// Scans `relation` at `cut_digest`, propagating authorization and cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if cancelled, unauthorized, or history is unavailable.
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError>;
}

/// Deterministic in-memory [`CutProvider`] for reference execution and tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryCutProvider {
    tables: BTreeMap<(String, String), Vec<Row>>,
}

impl InMemoryCutProvider {
    /// Creates an empty in-memory provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts rows for `(cut_digest, relation_name)`.
    pub fn insert(&mut self, cut_digest: &str, relation: &str, rows: Vec<Row>) {
        self.tables
            .insert((cut_digest.to_owned(), relation.to_owned()), rows);
    }
}

impl CutProvider for InMemoryCutProvider {
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        ctx.check_cancelled()?;
        ctx.require_scope(&relation.name)?;
        self.tables
            .get(&(cut_digest.to_owned(), relation.name.clone()))
            .cloned()
            .ok_or_else(|| ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            })
    }
}

/// Executes an admitted linear query (`Scan`, `Filter`, `Project`, `Sort`, `Limit`).
///
/// # Errors
///
/// Returns [`ExecError`] on denied scope, unavailable history, cancellation,
/// unsupported operators (such as `Group`), or runtime expression errors.
pub fn execute_linear(
    plan: &AdmittedPlan,
    ir: &QueryIr,
    provider: &dyn CutProvider,
    ctx: &ExecContext,
) -> Result<Vec<Row>, ExecError> {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    eval_node(
        &ir.root,
        &plan.cut_digest,
        &ir.numeric_profile,
        provider,
        ctx,
        &mut tracker,
        false,
    )
}

/// Internal error returned by checked evaluation distinguishing ambiguous runtime
/// lineage ties from ordinary execution errors without altering public [`ExecError`].
pub(crate) enum CheckedEvalError {
    Exec(ExecError),
    AmbiguousLineageTie { detail: String },
}

impl From<ExecError> for CheckedEvalError {
    fn from(err: ExecError) -> Self {
        Self::Exec(err)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_node(
    node: &QueryNode,
    cut_digest: &str,
    numeric_profile: &str,
    provider: &dyn CutProvider,
    ctx: &ExecContext,
    tracker: &mut ExactTracker,
    allow_group: bool,
) -> Result<Vec<Row>, ExecError> {
    match eval_node_inner(
        node,
        cut_digest,
        numeric_profile,
        provider,
        ctx,
        tracker,
        allow_group,
        false,
    ) {
        Ok(rows) => Ok(rows),
        Err(CheckedEvalError::Exec(err)) => Err(err),
        Err(CheckedEvalError::AmbiguousLineageTie { detail }) => {
            Err(ExecError::TypeMismatch { detail })
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_node_checked(
    node: &QueryNode,
    cut_digest: &str,
    numeric_profile: &str,
    provider: &dyn CutProvider,
    ctx: &ExecContext,
    tracker: &mut ExactTracker,
    check_lineage_ties: bool,
) -> Result<Vec<Row>, CheckedEvalError> {
    eval_node_inner(
        node,
        cut_digest,
        numeric_profile,
        provider,
        ctx,
        tracker,
        true,
        check_lineage_ties,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn eval_node_inner(
    node: &QueryNode,
    cut_digest: &str,
    numeric_profile: &str,
    provider: &dyn CutProvider,
    ctx: &ExecContext,
    tracker: &mut ExactTracker,
    allow_group: bool,
    check_lineage_ties: bool,
) -> Result<Vec<Row>, CheckedEvalError> {
    ctx.check_cancelled()?;
    match node {
        QueryNode::Scan { relation } => Ok(provider.scan(relation, cut_digest, ctx)?),
        QueryNode::Filter { input, predicate } => {
            let rows = eval_node_inner(
                input,
                cut_digest,
                numeric_profile,
                provider,
                ctx,
                tracker,
                allow_group,
                check_lineage_ties,
            )?;
            let mut out = Vec::new();
            for row in rows {
                ctx.check_cancelled()?;
                if eval_predicate(predicate, &row, tracker, allow_group)? {
                    out.push(row);
                }
            }
            Ok(out)
        }
        QueryNode::Project { input, fields } => {
            let rows = eval_node_inner(
                input,
                cut_digest,
                numeric_profile,
                provider,
                ctx,
                tracker,
                allow_group,
                check_lineage_ties,
            )?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                ctx.check_cancelled()?;
                let mut projected = BTreeMap::new();
                for field in fields {
                    let val = eval_expr(&field.expr, &row, tracker, allow_group)?;
                    projected.insert(field.alias.clone(), val);
                }
                out.push(Row::with_evidence(projected, row.evidence_refs));
            }
            Ok(out)
        }
        QueryNode::Sort { input, keys } => {
            let mut rows = eval_node_inner(
                input,
                cut_digest,
                numeric_profile,
                provider,
                ctx,
                tracker,
                allow_group,
                check_lineage_ties,
            )?;
            let mut keyed = Vec::with_capacity(rows.len());
            for row in rows.drain(..) {
                ctx.check_cancelled()?;
                let mut sort_vals = Vec::with_capacity(keys.len());
                for key in keys {
                    sort_vals.push(eval_expr(&key.expr, &row, tracker, allow_group)?);
                }
                let tie = row.canonical_tie_key();
                keyed.push((sort_vals, tie, row));
            }
            keyed.sort_by(|(a_vals, a_tie, _), (b_vals, b_tie, _)| {
                compare_sort_tuples(a_vals, b_vals, keys).then_with(|| a_tie.cmp(b_tie))
            });
            if check_lineage_ties {
                for pair in keyed.windows(2) {
                    let (a_vals, a_tie, a_row) = &pair[0];
                    let (b_vals, b_tie, b_row) = &pair[1];
                    if compare_sort_tuples(a_vals, b_vals, keys) == Ordering::Equal
                        && a_tie == b_tie
                    {
                        let ev_a: BTreeSet<&str> =
                            a_row.evidence_refs.iter().map(String::as_str).collect();
                        let ev_b: BTreeSet<&str> =
                            b_row.evidence_refs.iter().map(String::as_str).collect();
                        if ev_a != ev_b {
                            return Err(CheckedEvalError::AmbiguousLineageTie {
                                detail: format!(
                                    "ambiguous lineage tie on identical sort and tie keys ({a_tie}) with distinct evidence references"
                                ),
                            });
                        }
                    }
                }
            }
            Ok(keyed.into_iter().map(|(_, _, r)| r).collect())
        }
        QueryNode::Limit { input, count } => {
            let rows = eval_node_inner(
                input,
                cut_digest,
                numeric_profile,
                provider,
                ctx,
                tracker,
                allow_group,
                check_lineage_ties,
            )?;
            let limit = usize::try_from(*count).unwrap_or(usize::MAX);
            Ok(rows.into_iter().take(limit).collect())
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            if !allow_group {
                return Err(ExecError::UnsupportedOperator { op: "group" }.into());
            }
            let rows = eval_node_inner(
                input,
                cut_digest,
                numeric_profile,
                provider,
                ctx,
                tracker,
                true,
                check_lineage_ties,
            )?;
            Ok(crate::aggregate::eval_group(
                rows,
                keys,
                measures,
                numeric_profile,
                tracker,
                ctx,
            )?)
        }
    }
}

/// Evaluates all post-`Group` operators (`Filter`, `Project`, `Sort`, `Limit`) wrapping the
/// single `QueryNode::Group` node in `node`, substituting `group_rows` for the `Group` output
/// (`F09` sufficient-statistics execution).
pub(crate) fn eval_post_group_node(
    node: &QueryNode,
    group_rows: Vec<Row>,
    ctx: &ExecContext,
    tracker: &mut ExactTracker,
) -> Result<Vec<Row>, ExecError> {
    ctx.check_cancelled()?;
    match node {
        QueryNode::Group { .. } => Ok(group_rows),
        QueryNode::Filter { input, predicate } => {
            let rows = eval_post_group_node(input, group_rows, ctx, tracker)?;
            let mut out = Vec::new();
            for row in rows {
                ctx.check_cancelled()?;
                if eval_predicate(predicate, &row, tracker, true)? {
                    out.push(row);
                }
            }
            Ok(out)
        }
        QueryNode::Project { input, fields } => {
            let rows = eval_post_group_node(input, group_rows, ctx, tracker)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                ctx.check_cancelled()?;
                let mut projected = BTreeMap::new();
                for field in fields {
                    let val = eval_expr(&field.expr, &row, tracker, true)?;
                    projected.insert(field.alias.clone(), val);
                }
                out.push(Row::with_evidence(projected, row.evidence_refs));
            }
            Ok(out)
        }
        QueryNode::Sort { input, keys } => {
            let mut rows = eval_post_group_node(input, group_rows, ctx, tracker)?;
            let mut keyed = Vec::with_capacity(rows.len());
            for row in rows.drain(..) {
                ctx.check_cancelled()?;
                let mut sort_vals = Vec::with_capacity(keys.len());
                for key in keys {
                    sort_vals.push(eval_expr(&key.expr, &row, tracker, true)?);
                }
                let tie = row.canonical_tie_key();
                keyed.push((sort_vals, tie, row));
            }
            keyed.sort_by(|(a_vals, a_tie, _), (b_vals, b_tie, _)| {
                compare_sort_tuples(a_vals, b_vals, keys).then_with(|| a_tie.cmp(b_tie))
            });
            Ok(keyed.into_iter().map(|(_, _, r)| r).collect())
        }
        QueryNode::Limit { input, count } => {
            let rows = eval_post_group_node(input, group_rows, ctx, tracker)?;
            let limit = usize::try_from(*count).unwrap_or(usize::MAX);
            Ok(rows.into_iter().take(limit).collect())
        }
        QueryNode::Scan { .. } => Err(ExecError::UnsupportedOperator { op: "scan" }),
    }
}

fn eval_predicate(
    expr: &Expr,
    row: &Row,
    tracker: &mut ExactTracker,
    allow_agg_ref: bool,
) -> Result<bool, ExecError> {
    match eval_expr(expr, row, tracker, allow_agg_ref)? {
        Value::Bool(b) => Ok(b),
        Value::Null => Ok(false),
        other => Err(ExecError::TypeMismatch {
            detail: format!("expected boolean predicate, found {other:?}"),
        }),
    }
}

pub(crate) fn eval_expr(
    expr: &Expr,
    row: &Row,
    tracker: &mut ExactTracker,
    allow_agg_ref: bool,
) -> Result<Value, ExecError> {
    match expr {
        Expr::Field { field_id, .. } => {
            row.fields
                .get(field_id)
                .cloned()
                .ok_or_else(|| ExecError::MissingField {
                    field_id: field_id.clone(),
                })
        }
        Expr::Literal { value } => eval_literal(value, tracker),
        Expr::Compare { cmp, left, right } => {
            let l = eval_expr(left, row, tracker, allow_agg_ref)?;
            let r = eval_expr(right, row, tracker, allow_agg_ref)?;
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
        Expr::Boolean { bool_op, args } => {
            eval_boolean(*bool_op, args, row, tracker, allow_agg_ref)
        }
        Expr::IsNull { input, negated } => {
            let is_null = matches!(eval_expr(input, row, tracker, allow_agg_ref)?, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::In {
            input,
            values,
            negated,
        } => {
            let candidate = eval_expr(input, row, tracker, allow_agg_ref)?;
            if matches!(candidate, Value::Null) {
                return Ok(Value::Null);
            }
            let mut found = false;
            for v in values {
                let item = eval_expr(v, row, tracker, allow_agg_ref)?;
                if !matches!(item, Value::Null)
                    && cmp_non_null(&candidate, &item)? == Ordering::Equal
                {
                    found = true;
                    break;
                }
            }
            Ok(Value::Bool(if *negated { !found } else { found }))
        }
        Expr::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => {
            let val = eval_expr(input, row, tracker, allow_agg_ref)?;
            let Value::String(text) = val else {
                return if matches!(val, Value::Null) {
                    Ok(Value::Null)
                } else {
                    Err(ExecError::TypeMismatch {
                        detail: "LIKE requires string operand".to_owned(),
                    })
                };
            };
            let matched = simple_like(&text, pattern, *case_insensitive);
            Ok(Value::Bool(if *negated { !matched } else { matched }))
        }
        Expr::AggregateRef { alias, .. } => {
            if !allow_agg_ref {
                return Err(ExecError::UnsupportedOperator {
                    op: "aggregate_ref",
                });
            }
            row.fields
                .get(alias)
                .cloned()
                .ok_or_else(|| ExecError::MissingField {
                    field_id: alias.clone(),
                })
        }
    }
}

fn eval_literal(lit: &LiteralValue, tracker: &mut ExactTracker) -> Result<Value, ExecError> {
    match lit {
        LiteralValue::Null => Ok(Value::Null),
        LiteralValue::Bool(b) => Ok(Value::Bool(*b)),
        LiteralValue::String(s) => Ok(Value::String(s.clone())),
        LiteralValue::ExactInt(s) => Ok(Value::ExactInt(ExactBigInt::parse_str(s, tracker)?)),
        LiteralValue::ExactRational(s) => {
            let (num, den) = s.split_once('/').ok_or_else(|| ExecError::TypeMismatch {
                detail: "invalid exact rational literal".to_owned(),
            })?;
            let n = ExactBigInt::parse_str(num, tracker)?;
            let d = ExactBigInt::parse_str(den, tracker)?;
            Ok(Value::ExactRational(ExactBigRational::from_ints(
                &n, &d, tracker,
            )?))
        }
        LiteralValue::Binary64Finite(v) => {
            if !v.is_finite() {
                return Err(ExecError::NonFinite);
            }
            let normalized = if *v == 0.0 { 0.0 } else { *v };
            Ok(Value::Binary64Finite(normalized))
        }
    }
}

fn eval_boolean(
    op: BooleanOp,
    args: &[Expr],
    row: &Row,
    tracker: &mut ExactTracker,
    allow_agg_ref: bool,
) -> Result<Value, ExecError> {
    match op {
        BooleanOp::Not => {
            let val = eval_expr(&args[0], row, tracker, allow_agg_ref)?;
            match val {
                Value::Bool(b) => Ok(Value::Bool(!b)),
                Value::Null => Ok(Value::Null),
                other => Err(ExecError::TypeMismatch {
                    detail: format!("NOT expected boolean, found {other:?}"),
                }),
            }
        }
        BooleanOp::And => {
            let mut saw_null = false;
            for arg in args {
                match eval_expr(arg, row, tracker, allow_agg_ref)? {
                    Value::Bool(false) => return Ok(Value::Bool(false)),
                    Value::Bool(true) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(ExecError::TypeMismatch {
                            detail: format!("AND expected boolean, found {other:?}"),
                        });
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
                match eval_expr(arg, row, tracker, allow_agg_ref)? {
                    Value::Bool(true) => return Ok(Value::Bool(true)),
                    Value::Bool(false) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(ExecError::TypeMismatch {
                            detail: format!("OR expected boolean, found {other:?}"),
                        });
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

fn compare_sort_tuples(a: &[Value], b: &[Value], keys: &[SortKey]) -> Ordering {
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

pub(crate) fn cmp_non_null(a: &Value, b: &Value) -> Result<Ordering, ExecError> {
    match (a, b) {
        (Value::Bool(x), Value::Bool(y)) => Ok(x.cmp(y)),
        (Value::String(x), Value::String(y)) => Ok(x.cmp(y)),
        (Value::ExactInt(x), Value::ExactInt(y)) => Ok(x.cmp(y)),
        (Value::ExactRational(x), Value::ExactRational(y)) => Ok(x.cmp(y)),
        (Value::Binary64Finite(x), Value::Binary64Finite(y)) => {
            Ok(x.partial_cmp(y).unwrap_or(Ordering::Equal))
        }
        _ => Err(ExecError::TypeMismatch {
            detail: format!("cannot compare {a:?} and {b:?}"),
        }),
    }
}

pub(crate) fn value_debug_key(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => format!("bool:{b}"),
        Value::String(s) => format!("str:{s}"),
        Value::ExactInt(i) => format!("int:{}", i.to_canonical_string()),
        Value::ExactRational(r) => format!("rat:{}/{}", r.num_string(), r.den_string()),
        Value::Binary64Finite(f) => format!("f64:{f}"),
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
    let (mut ti, mut pi) = (0, 0);
    let (mut star_pi, mut match_ti) = (None, 0);
    while ti < tb.len() {
        if pi < pb.len() && (pb[pi] == '_' || pb[pi] == tb[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < pb.len() && pb[pi] == '%' {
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
    while pi < pb.len() && pb[pi] == '%' {
        pi += 1;
    }
    pi == pb.len()
}
