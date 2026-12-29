//! Versioned tagged logical query IR (`data-query-ir/v1`) and canonical digest (`R01`, `R02`).
//!
//! Represents logical relational plans as a strict, closed AST with no arbitrary
//! host callbacks:
//! - [`QueryNode`]: `Scan`, `Filter`, `Group`, `Project`, `Sort`, `Limit`
//! - [`Expr`]: `Field`, `Literal`, `Compare`, `Boolean`, `IsNull`, `In`, `Like`,
//!   and `AggregateRef`
//!
//! Canonical arrays preserve semantic order; expressions are never reordered
//! speculatively. Digests use [`ken_canon::domain_digest_hex`] under the
//! [`DATA_QUERY_IR_DOMAIN`] domain separator.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, decode_strict_json, domain_digest_hex};
use ken_numeric::{
    EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, ProfileError, StatisticOp,
    require_supported_statistic,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Version tag required on every `data-query-ir/v1` document.
pub const DATA_QUERY_IR_VERSION: &str = "data-query-ir/v1";

/// Domain separator used when hashing canonical `data-query-ir/v1` documents.
pub const DATA_QUERY_IR_DOMAIN: &str = "data-query-ir/v1";

/// Default execution semantic profile identifier for v1 logical queries.
pub const DEFAULT_EXECUTION_PROFILE: &str = "ken.exec/v1";

/// Errors produced when decoding, validating, or digesting a [`QueryIr`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IrError {
    /// Strict JSON decoding or canonical JCS framing failed.
    #[error("canonical IR encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// JSON deserialization failed (including unknown operators or fields).
    #[error("invalid IR shape: {0}")]
    InvalidShape(String),
    /// IR version tag did not match [`DATA_QUERY_IR_VERSION`].
    #[error("unsupported query IR version {found:?}; expected {DATA_QUERY_IR_VERSION:?}")]
    UnsupportedVersion {
        /// Version tag found in the input.
        found: String,
    },
    /// Required identifier or name was empty or whitespace-only.
    #[error("field {context} must not be empty")]
    EmptyIdentifier {
        /// Path/context describing the empty identifier.
        context: String,
    },
    /// Duplicate output alias appeared within a single `Group` or `Project` node.
    #[error("duplicate alias {alias:?} in {context}")]
    DuplicateAlias {
        /// Node context where the duplicate alias occurred.
        context: &'static str,
        /// Duplicate alias string.
        alias: String,
    },
    /// Numeric profile identifier is not a ratified v1 profile.
    #[error("unsupported numeric profile {found:?}")]
    UnsupportedNumericProfile {
        /// Unrecognized numeric profile identifier.
        found: String,
    },
    /// Execution profile identifier was empty.
    #[error("execution profile must not be empty")]
    EmptyExecutionProfile,
    /// Boolean expression had an invalid arity for its operator.
    #[error("boolean operator {op:?} requires {expected}, found {found}")]
    InvalidBooleanArity {
        /// Operator name.
        op: &'static str,
        /// Human-readable expected arity.
        expected: &'static str,
        /// Actual argument count.
        found: usize,
    },
    /// A `binary64` literal was non-finite (`NaN` or `±Infinity`).
    #[error("binary64 literal must be finite")]
    NonFiniteLiteral,
    /// An exact integer or rational literal failed canonical format checks.
    #[error("invalid exact literal: {reason}")]
    InvalidExactLiteral {
        /// Reason the exact literal was rejected.
        reason: &'static str,
    },
    /// An unratified statistic was referenced by a measure or aggregate reference.
    #[error(transparent)]
    Profile(#[from] ProfileError),
}

/// Top-level `data-query-ir/v1` document binding a logical plan to explicit
/// parameters and semantic profile identifiers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueryIr {
    /// IR version tag (must equal [`DATA_QUERY_IR_VERSION`]).
    pub version: String,
    /// Root relational operator of the logical plan.
    pub root: QueryNode,
    /// Explicit parameter values (serialized in sorted key order).
    #[serde(default)]
    pub parameters: BTreeMap<String, LiteralValue>,
    /// Selected numeric profile identifier (e.g. `bunny.exact/v1`).
    pub numeric_profile: String,
    /// Selected execution semantic profile identifier (e.g. `ken.exec/v1`).
    pub execution_profile: String,
}

/// Logical data layer for a scanned relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layer {
    /// Raw append-only evidence layer.
    Bronze,
    /// Canonical resolved grain layer.
    Silver,
    /// Derived analytical layer.
    Gold,
}

/// Resolved relation reference for a [`QueryNode::Scan`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelationRef {
    /// Analytical layer (`bronze`, `silver`, or `gold`).
    pub layer: Layer,
    /// Stable relation name within the catalog.
    pub name: String,
    /// Optional schema digest pinning the relation contract.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_digest: Option<String>,
}

/// Semantic value type carried by IR expressions and projections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticType {
    /// Boolean truth value.
    Bool,
    /// UTF-8 string value.
    String,
    /// Exact arbitrary-precision signed integer.
    ExactInt,
    /// Exact arbitrary-precision reduced rational.
    ExactRational,
    /// Finite IEEE-754 binary64 number.
    Binary64Finite,
    /// Temporal timestamp or instant.
    Timestamp,
    /// Untyped SQL `NULL`.
    Null,
}

/// Tagged logical relational operator tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum QueryNode {
    /// Scan a catalog-resolved relation.
    Scan {
        /// Relation identifier and layer.
        relation: RelationRef,
    },
    /// Filter rows satisfying a typed boolean predicate.
    Filter {
        /// Child operator.
        input: Box<QueryNode>,
        /// Filter predicate expression.
        predicate: Expr,
    },
    /// Group rows by keys and compute aggregate measures.
    Group {
        /// Child operator.
        input: Box<QueryNode>,
        /// Grouping key expressions (order preserved).
        keys: Vec<GroupKey>,
        /// Aggregate measures (order preserved).
        measures: Vec<Measure>,
    },
    /// Project an ordered list of named expressions.
    Project {
        /// Child operator.
        input: Box<QueryNode>,
        /// Output fields (order preserved).
        fields: Vec<ProjectedField>,
    },
    /// Sort rows by explicit direction and null ordering.
    Sort {
        /// Child operator.
        input: Box<QueryNode>,
        /// Sort keys in priority order.
        keys: Vec<SortKey>,
    },
    /// Limit the number of output rows.
    Limit {
        /// Child operator.
        input: Box<QueryNode>,
        /// Maximum number of rows to emit.
        count: u64,
    },
}

/// Grouping key inside a [`QueryNode::Group`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupKey {
    /// Output alias for the grouping key.
    pub alias: String,
    /// Key expression.
    pub expr: Expr,
}

/// Aggregate measure inside a [`QueryNode::Group`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Measure {
    /// Output alias for the measure.
    pub alias: String,
    /// Aggregate operator.
    pub op: AggregateOp,
    /// Optional input expression (`None` for `COUNT(*)`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expr: Option<Expr>,
    /// Semantic result type of the measure.
    pub semantic_type: SemanticType,
}

/// Projected output field inside a [`QueryNode::Project`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedField {
    /// Output alias.
    pub alias: String,
    /// Expression producing the field value.
    pub expr: Expr,
    /// Semantic type of the projected field.
    pub semantic_type: SemanticType,
}

/// Sort direction for a [`SortKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortDirection {
    /// Ascending order.
    Asc,
    /// Descending order.
    Desc,
}

/// Explicit null ordering for a [`SortKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NullsOrder {
    /// Null values sort before non-null values.
    First,
    /// Null values sort after non-null values.
    Last,
}

/// Sort specification inside a [`QueryNode::Sort`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SortKey {
    /// Expression to sort on.
    pub expr: Expr,
    /// Sort direction.
    pub direction: SortDirection,
    /// Explicit null ordering.
    pub nulls: NullsOrder,
}

/// Aggregate operator recognized in IR validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AggregateOp {
    /// Additive sum.
    Sum,
    /// Row or non-null count.
    Count,
    /// Arithmetic mean.
    Avg,
    /// Minimum.
    Min,
    /// Maximum.
    Max,
    /// Exact median.
    Median,
    /// Correlation (rejected in v1 by capability gate).
    Correlation,
    /// Regression (rejected in v1 by capability gate).
    Regression,
    /// Non-negative least squares (rejected in v1 by capability gate).
    Nnls,
    /// Arbitrary quantile (rejected in v1 by capability gate).
    Quantile,
    /// Approximate sketch (rejected in v1 by capability gate).
    Sketch,
}

impl From<AggregateOp> for StatisticOp {
    fn from(op: AggregateOp) -> Self {
        match op {
            AggregateOp::Sum => Self::Sum,
            AggregateOp::Count => Self::Count,
            AggregateOp::Avg => Self::Avg,
            AggregateOp::Min => Self::Min,
            AggregateOp::Max => Self::Max,
            AggregateOp::Median => Self::Median,
            AggregateOp::Correlation => Self::Correlation,
            AggregateOp::Regression => Self::Regression,
            AggregateOp::Nnls => Self::Nnls,
            AggregateOp::Quantile => Self::Quantile,
            AggregateOp::Sketch => Self::Sketch,
        }
    }
}

/// Comparison operator for [`Expr::Compare`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    /// Equality (`=`).
    Eq,
    /// Inequality (`!=`).
    Ne,
    /// Less than (`<`).
    Lt,
    /// Less than or equal (`<=`).
    Lte,
    /// Greater than (`>`).
    Gt,
    /// Greater than or equal (`>=`).
    Gte,
}

/// Boolean connective for [`Expr::Boolean`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BooleanOp {
    /// Logical conjunction (`AND`).
    And,
    /// Logical disjunction (`OR`).
    Or,
    /// Logical negation (`NOT`).
    Not,
}

impl BooleanOp {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::And => "and",
            Self::Or => "or",
            Self::Not => "not",
        }
    }
}

/// Tagged scalar literal value in the logical IR.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum LiteralValue {
    /// SQL `NULL`.
    Null,
    /// Boolean literal.
    Bool(bool),
    /// UTF-8 string literal.
    String(String),
    /// Canonical base-10 signed exact integer string (e.g. `"0"`, `"-42"`).
    ExactInt(String),
    /// Canonical reduced rational string (`"num/den"` with `den > 0`).
    ExactRational(String),
    /// Finite IEEE-754 binary64 number (`-0.0` normalized to `0.0`).
    Binary64Finite(f64),
}

/// Typed logical expression AST (no host callbacks).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Expr {
    /// Reference to a resolved field ID with explicit semantic type.
    Field {
        /// Catalog-resolved field identifier.
        field_id: String,
        /// Semantic type of the referenced field.
        semantic_type: SemanticType,
    },
    /// Typed constant literal value.
    Literal {
        /// Literal value.
        value: LiteralValue,
    },
    /// Binary comparison expression.
    Compare {
        /// Comparison operator.
        cmp: CompareOp,
        /// Left-hand operand.
        left: Box<Expr>,
        /// Right-hand operand.
        right: Box<Expr>,
    },
    /// Boolean expression preserving operand order.
    Boolean {
        /// Boolean operator (`and`, `or`, `not`).
        bool_op: BooleanOp,
        /// Ordered operand list.
        args: Vec<Expr>,
    },
    /// `IS NULL` / `IS NOT NULL` predicate.
    IsNull {
        /// Operand tested for nullness.
        input: Box<Expr>,
        /// True for `IS NOT NULL`.
        negated: bool,
    },
    /// Set membership predicate (`IN` / `NOT IN`).
    In {
        /// Candidate expression.
        input: Box<Expr>,
        /// Ordered list of comparison values.
        values: Vec<Expr>,
        /// True for `NOT IN`.
        negated: bool,
    },
    /// Pattern-matching predicate (`LIKE` / `ILIKE` / `NOT LIKE`).
    Like {
        /// Candidate string expression.
        input: Box<Expr>,
        /// Pattern literal.
        pattern: String,
        /// True for case-insensitive matching (`ILIKE`).
        case_insensitive: bool,
        /// True for negated matching (`NOT LIKE`).
        negated: bool,
    },
    /// Reference to an aggregate measure produced by a grouping stage.
    AggregateRef {
        /// Measure alias.
        alias: String,
        /// Aggregate operator.
        agg: AggregateOp,
        /// Semantic type of the referenced aggregate.
        semantic_type: SemanticType,
    },
}

/// Strictly decodes and validates a `data-query-ir/v1` JSON string.
///
/// Rejects duplicate object keys, invalid UTF-8/NUL bytes, unsafe untagged
/// integers (via [`ken_canon::decode_strict_json`]), unknown operators or
/// fields, unsupported versions/profiles, and unratified statistics.
///
/// # Errors
///
/// Returns [`IrError`] if decoding or validation fails.
pub fn decode_query_ir_json(input: &str) -> Result<QueryIr, IrError> {
    let value = decode_strict_json(input.as_bytes())?;
    decode_query_ir_from_value(value)
}

pub(crate) fn decode_query_ir_from_value(value: serde_json::Value) -> Result<QueryIr, IrError> {
    let mut ir: QueryIr =
        serde_json::from_value(value).map_err(|err| IrError::InvalidShape(err.to_string()))?;
    normalize_ir(&mut ir);
    validate_ir(&ir)?;
    Ok(ir)
}

/// Validates a [`QueryIr`] document against `data-query-ir/v1` structural rules.
///
/// # Errors
///
/// Returns [`IrError`] if any version, identifier, profile, alias, arity,
/// literal, or statistic constraint is violated.
pub fn validate_ir(ir: &QueryIr) -> Result<(), IrError> {
    if ir.version != DATA_QUERY_IR_VERSION {
        return Err(IrError::UnsupportedVersion {
            found: ir.version.clone(),
        });
    }
    if ir.numeric_profile != EXACT_PROFILE_ID && ir.numeric_profile != KEN_BINARY64_PROFILE_ID {
        return Err(IrError::UnsupportedNumericProfile {
            found: ir.numeric_profile.clone(),
        });
    }
    if ir.execution_profile.trim().is_empty() {
        return Err(IrError::EmptyExecutionProfile);
    }
    for (name, lit) in &ir.parameters {
        require_non_empty(name, "parameter name")?;
        validate_literal(lit)?;
    }
    validate_node(&ir.root)
}

/// Computes the canonical `data-query-ir/v1` SHA-256 hex digest of `ir`.
///
/// Validates and normalizes a copy of `ir` (normalizing `-0.0` to `0.0` in
/// finite `binary64` literals) before hashing with
/// [`ken_canon::domain_digest_hex`]. Canonical arrays preserve semantic order.
///
/// # Errors
///
/// Returns [`IrError`] if validation or canonical JCS framing fails.
pub fn query_ir_digest_hex(ir: &QueryIr) -> Result<String, IrError> {
    let mut normalized = ir.clone();
    normalize_ir(&mut normalized);
    validate_ir(&normalized)?;
    let value =
        serde_json::to_value(&normalized).map_err(|err| IrError::InvalidShape(err.to_string()))?;
    Ok(domain_digest_hex(DATA_QUERY_IR_DOMAIN, &value)?)
}

fn require_non_empty(value: &str, context: impl Into<String>) -> Result<(), IrError> {
    if value.trim().is_empty() {
        return Err(IrError::EmptyIdentifier {
            context: context.into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_literal(lit: &LiteralValue) -> Result<(), IrError> {
    match lit {
        LiteralValue::Null | LiteralValue::Bool(_) | LiteralValue::String(_) => Ok(()),
        LiteralValue::Binary64Finite(v) => {
            if v.is_finite() {
                Ok(())
            } else {
                Err(IrError::NonFiniteLiteral)
            }
        }
        LiteralValue::ExactInt(s) => validate_exact_int_str(s),
        LiteralValue::ExactRational(s) => {
            let Some((num, den)) = s.split_once('/') else {
                return Err(IrError::InvalidExactLiteral {
                    reason: "exact rational must have form num/den",
                });
            };
            validate_exact_int_str(num)?;
            validate_exact_int_str(den)?;
            if den.starts_with('-') || den == "0" {
                return Err(IrError::InvalidExactLiteral {
                    reason: "exact rational denominator must be strictly positive",
                });
            }
            Ok(())
        }
    }
}

fn validate_exact_int_str(s: &str) -> Result<(), IrError> {
    if s.is_empty() {
        return Err(IrError::InvalidExactLiteral {
            reason: "exact integer must not be empty",
        });
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IrError::InvalidExactLiteral {
            reason: "exact integer must contain only optional '-' and ASCII digits",
        });
    }
    if s == "-0" || (digits.len() > 1 && digits.starts_with('0')) {
        return Err(IrError::InvalidExactLiteral {
            reason: "exact integer must be canonical (no -0 or leading zeros)",
        });
    }
    Ok(())
}

fn validate_expr(expr: &Expr) -> Result<(), IrError> {
    match expr {
        Expr::Field { field_id, .. } => require_non_empty(field_id, "expr.field_id"),
        Expr::Literal { value } => validate_literal(value),
        Expr::Compare { left, right, .. } => {
            validate_expr(left)?;
            validate_expr(right)
        }
        Expr::Boolean { bool_op, args } => {
            match bool_op {
                BooleanOp::Not if args.len() != 1 => {
                    return Err(IrError::InvalidBooleanArity {
                        op: bool_op.name(),
                        expected: "exactly 1 argument",
                        found: args.len(),
                    });
                }
                BooleanOp::And | BooleanOp::Or if args.is_empty() => {
                    return Err(IrError::InvalidBooleanArity {
                        op: bool_op.name(),
                        expected: "at least 1 argument",
                        found: 0,
                    });
                }
                _ => {}
            }
            for arg in args {
                validate_expr(arg)?;
            }
            Ok(())
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => validate_expr(input),
        Expr::In { input, values, .. } => {
            validate_expr(input)?;
            for v in values {
                validate_expr(v)?;
            }
            Ok(())
        }
        Expr::AggregateRef { alias, agg, .. } => {
            require_non_empty(alias, "aggregate_ref.alias")?;
            require_supported_statistic((*agg).into())?;
            Ok(())
        }
    }
}

fn validate_node(node: &QueryNode) -> Result<(), IrError> {
    match node {
        QueryNode::Scan { relation } => {
            require_non_empty(&relation.name, "scan.relation.name")?;
            if let Some(digest) = &relation.schema_digest {
                require_non_empty(digest, "scan.relation.schemaDigest")?;
            }
            Ok(())
        }
        QueryNode::Filter { input, predicate } => {
            validate_node(input)?;
            validate_expr(predicate)
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            validate_node(input)?;
            let mut seen = BTreeSet::new();
            for key in keys {
                require_non_empty(&key.alias, "group.keys.alias")?;
                if !seen.insert(key.alias.as_str()) {
                    return Err(IrError::DuplicateAlias {
                        context: "group",
                        alias: key.alias.clone(),
                    });
                }
                validate_expr(&key.expr)?;
            }
            for measure in measures {
                require_non_empty(&measure.alias, "group.measures.alias")?;
                if !seen.insert(measure.alias.as_str()) {
                    return Err(IrError::DuplicateAlias {
                        context: "group",
                        alias: measure.alias.clone(),
                    });
                }
                require_supported_statistic(measure.op.into())?;
                if let Some(expr) = &measure.expr {
                    validate_expr(expr)?;
                }
            }
            Ok(())
        }
        QueryNode::Project { input, fields } => {
            validate_node(input)?;
            let mut seen = BTreeSet::new();
            for field in fields {
                require_non_empty(&field.alias, "project.fields.alias")?;
                if !seen.insert(field.alias.as_str()) {
                    return Err(IrError::DuplicateAlias {
                        context: "project",
                        alias: field.alias.clone(),
                    });
                }
                validate_expr(&field.expr)?;
            }
            Ok(())
        }
        QueryNode::Sort { input, keys } => {
            validate_node(input)?;
            for key in keys {
                validate_expr(&key.expr)?;
            }
            Ok(())
        }
        QueryNode::Limit { input, .. } => validate_node(input),
    }
}

fn normalize_ir(ir: &mut QueryIr) {
    for lit in ir.parameters.values_mut() {
        normalize_literal(lit);
    }
    normalize_node(&mut ir.root);
}

pub(crate) const fn normalize_literal(lit: &mut LiteralValue) {
    if let LiteralValue::Binary64Finite(v) = lit
        && *v == 0.0
    {
        *v = 0.0;
    }
}

pub(crate) fn normalize_expr(expr: &mut Expr) {
    match expr {
        Expr::Literal { value } => normalize_literal(value),
        Expr::Compare { left, right, .. } => {
            normalize_expr(left);
            normalize_expr(right);
        }
        Expr::Boolean { args, .. } => {
            for arg in args {
                normalize_expr(arg);
            }
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => normalize_expr(input),
        Expr::In { input, values, .. } => {
            normalize_expr(input);
            for v in values {
                normalize_expr(v);
            }
        }
        Expr::Field { .. } | Expr::AggregateRef { .. } => {}
    }
}

fn normalize_node(node: &mut QueryNode) {
    match node {
        QueryNode::Scan { .. } => {}
        QueryNode::Filter { input, predicate } => {
            normalize_node(input);
            normalize_expr(predicate);
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            normalize_node(input);
            for key in keys {
                normalize_expr(&mut key.expr);
            }
            for measure in measures {
                if let Some(expr) = &mut measure.expr {
                    normalize_expr(expr);
                }
            }
        }
        QueryNode::Project { input, fields } => {
            normalize_node(input);
            for field in fields {
                normalize_expr(&mut field.expr);
            }
        }
        QueryNode::Sort { input, keys } => {
            normalize_node(input);
            for key in keys {
                normalize_expr(&mut key.expr);
            }
        }
        QueryNode::Limit { input, .. } => normalize_node(input),
    }
}
