//! Opt-in versioned logical query IR (`data-query-ir/v2`) for a single bounded
//! Silver equijoin (`RFC-11` §J03, `ADR-0002`, `V01`).
//!
//! This module owns:
//! - The strict, opt-in `data-query-ir/v2` AST ([`QueryIrV2`], [`QueryNodeV2`],
//!   [`JoinNode`], [`JoinOperand`], [`ExprV2`]) binding a `ken.evidence-catalog/v1`
//!   companion digest, execution profile `ken.exec/v2`, relationship identifier,
//!   traversal direction, ordered `{leftField, rightField}` equality pairs, and
//!   two different filtered Silver scan operands.
//! - Explicit pre-allocation and validation bounds ([`IrV2Limits`]).
//! - Opt-in version dispatch ([`decode_versioned_query_ir_json`]) that leaves
//!   the legacy v1 frontend ([`crate::decode_query_ir_json`] and
//!   [`crate::parse_sql_to_ir`]) strictly closed to joins.
//! - Domain-separated canonical SHA-256 digesting under [`DATA_QUERY_IR_V2_DOMAIN`]
//!   preserving the semantic distinction between local operand filters and
//!   post-join filters after null extension.
//!
//! **Safe intermediate state:** Only the opt-in v2 decoders recognize
//! `data-query-ir/v2`. No join reaches execution from this module.
//!
//! # Examples
//!
//! ```
//! use ken_compiler::{
//!     DATA_QUERY_IR_V2_VERSION, JOIN_EXECUTION_PROFILE_V2, JoinDirection, JoinKind,
//!     decode_query_ir_v2_json, query_ir_v2_digest_hex,
//! };
//!
//! let raw = r#"{
//!     "version": "data-query-ir/v2",
//!     "companionDigest": "893552da47ee8c7704802bba359bf6db8deaa68e4fb847d31f0d77ff3f1ebe39",
//!     "numericProfile": "bunny.exact/v1",
//!     "executionProfile": "ken.exec/v2",
//!     "parameters": {},
//!     "root": {
//!         "op": "join",
//!         "kind": "left",
//!         "relationship": "purchase",
//!         "direction": "forward",
//!         "equalityPairs": [{ "leftField": "buyer", "rightField": "id" }],
//!         "left": { "op": "scan", "relation": { "layer": "silver", "name": "Order" } },
//!         "right": { "op": "scan", "relation": { "layer": "silver", "name": "Customer" } }
//!     }
//! }"#;
//!
//! let ir = decode_query_ir_v2_json(raw)?;
//! assert_eq!(ir.version, DATA_QUERY_IR_V2_VERSION);
//! assert_eq!(ir.execution_profile, JOIN_EXECUTION_PROFILE_V2);
//! assert_eq!(ir.join_node().kind, JoinKind::Left);
//! assert_eq!(ir.join_node().direction, JoinDirection::Forward);
//! assert_eq!(query_ir_v2_digest_hex(&ir)?.len(), 64);
//! # Ok::<(), ken_compiler::IrV2Error>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, decode_strict_json, domain_digest_hex};
use ken_catalog::CheckedCatalogPair;
use ken_numeric::{
    EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, ProfileError, require_supported_statistic,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::ir::{
    AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_VERSION, Expr, IrError, Layer, LiteralValue,
    NullsOrder, QueryIr, RelationRef, SemanticType, SortDirection, decode_query_ir_from_value,
    normalize_expr, normalize_literal, query_ir_digest_hex, validate_literal,
};

/// Version tag required on every `data-query-ir/v2` document.
pub const DATA_QUERY_IR_V2_VERSION: &str = "data-query-ir/v2";

/// Domain separator used when hashing canonical `data-query-ir/v2` documents.
pub const DATA_QUERY_IR_V2_DOMAIN: &str = "data-query-ir/v2";

/// Required execution semantic profile identifier for `data-query-ir/v2` plans.
pub const JOIN_EXECUTION_PROFILE_V2: &str = "ken.exec/v2";

/// Default maximum UTF-8 byte length of a `data-query-ir/v2` JSON input (1 MiB).
pub const MAX_IR_V2_BYTES: usize = 1_048_576;

/// Default maximum JSON container nesting depth checked before deserialization.
pub const MAX_IR_V2_JSON_DEPTH: usize = 64;

/// Default maximum relational operator nesting depth in a `data-query-ir/v2` plan.
pub const MAX_IR_V2_NODE_DEPTH: usize = 64;

/// Default maximum expression AST nesting depth in a `data-query-ir/v2` plan.
pub const MAX_IR_V2_EXPR_DEPTH: usize = 64;

/// Default maximum total expression AST nodes visited across a `data-query-ir/v2` plan.
pub const MAX_IR_V2_EXPR_NODES: usize = 4_096;

/// Default maximum ordered equality pairs on a single join node.
pub const MAX_IR_V2_EQUALITY_PAIRS: usize = 32;

/// Default maximum explicit parameters in a `data-query-ir/v2` plan.
pub const MAX_IR_V2_PARAMETERS: usize = 256;

/// Default maximum items in a single field, key, measure, or list collection.
pub const MAX_IR_V2_FIELDS: usize = 256;

/// Default maximum UTF-8 byte length of any single identifier string.
pub const MAX_IR_V2_IDENTIFIER_BYTES: usize = 512;

/// Explicit decoding and validation limits for `data-query-ir/v2` plans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrV2Limits {
    /// Maximum UTF-8 input byte length checked before JSON decoding.
    pub max_bytes: usize,
    /// Maximum JSON container nesting depth checked before JSON decoding.
    pub max_json_depth: usize,
    /// Maximum relational operator nesting depth.
    pub max_node_depth: usize,
    /// Maximum expression AST nesting depth.
    pub max_expr_depth: usize,
    /// Maximum total expression AST nodes visited across the plan.
    pub max_expr_nodes: usize,
    /// Maximum ordered equality pairs on a join node.
    pub max_equality_pairs: usize,
    /// Maximum explicit parameters at the document root.
    pub max_parameters: usize,
    /// Maximum entries in a projection, group key, measure, sort key, or list expression.
    pub max_fields: usize,
    /// Maximum UTF-8 byte length for any single identifier string.
    pub max_identifier_bytes: usize,
}

impl IrV2Limits {
    /// Frozen default decoding and validation bounds for `data-query-ir/v2`.
    pub const DEFAULT: Self = Self {
        max_bytes: MAX_IR_V2_BYTES,
        max_json_depth: MAX_IR_V2_JSON_DEPTH,
        max_node_depth: MAX_IR_V2_NODE_DEPTH,
        max_expr_depth: MAX_IR_V2_EXPR_DEPTH,
        max_expr_nodes: MAX_IR_V2_EXPR_NODES,
        max_equality_pairs: MAX_IR_V2_EQUALITY_PAIRS,
        max_parameters: MAX_IR_V2_PARAMETERS,
        max_fields: MAX_IR_V2_FIELDS,
        max_identifier_bytes: MAX_IR_V2_IDENTIFIER_BYTES,
    };
}

impl Default for IrV2Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Errors produced when decoding, validating, binding, or digesting a [`QueryIrV2`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IrV2Error {
    /// Strict JSON decoding or canonical JCS framing failed.
    #[error("canonical v2 IR encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Input exceeded an explicit pre-allocation or structural bound.
    #[error("{limit} limit exceeded at {context}: observed {observed}, max {max}")]
    LimitExceeded {
        /// Name of the exceeded bound.
        limit: &'static str,
        /// Structural path where the limit was exceeded.
        context: String,
        /// Observed size or depth.
        observed: usize,
        /// Maximum permitted size or depth.
        max: usize,
    },
    /// JSON deserialization failed (including unknown fields or wrong member types).
    #[error("invalid v2 IR shape: {0}")]
    InvalidShape(String),
    /// IR version tag did not equal [`DATA_QUERY_IR_V2_VERSION`].
    #[error("unsupported query IR v2 version {found:?}; expected {DATA_QUERY_IR_V2_VERSION:?}")]
    UnsupportedVersion {
        /// Version tag found in the input.
        found: String,
    },
    /// Execution profile identifier did not equal [`JOIN_EXECUTION_PROFILE_V2`].
    #[error("unsupported v2 execution profile {found:?}; expected {JOIN_EXECUTION_PROFILE_V2:?}")]
    UnsupportedExecutionProfile {
        /// Execution profile found in the input.
        found: String,
    },
    /// Numeric profile identifier is not a ratified profile.
    #[error("unsupported numeric profile {found:?}")]
    UnsupportedNumericProfile {
        /// Unrecognized numeric profile identifier.
        found: String,
    },
    /// `companionDigest` was not a 64-character lowercase hexadecimal SHA-256 digest.
    #[error("invalid companionDigest {found:?}; expected 64 lowercase hex characters")]
    InvalidCompanionDigest {
        /// Invalid digest string found in the input.
        found: String,
    },
    /// Document `companionDigest` did not match the bound [`CheckedCatalogPair`].
    #[error("companion digest mismatch: expected {expected}, found {found}")]
    CompanionDigestMismatch {
        /// Canonical SHA-256 digest of the checked catalog pair's companion.
        expected: String,
        /// `companionDigest` declared on the v2 query root.
        found: String,
    },
    /// A `data-query-ir/v2` plan lacked its single required `join` node.
    #[error("data-query-ir/v2 plan must contain exactly one join node")]
    MissingJoinNode,
    /// A `data-query-ir/v2` plan contained more than one `join` node.
    #[error("data-query-ir/v2 allows at most one join node per plan")]
    MultipleJoinNodes,
    /// An unrecognized relational operator tag appeared in the v2 plan.
    #[error("unsupported v2 relational operator {op:?}")]
    UnsupportedOperator {
        /// Operator tag encountered in JSON.
        op: String,
    },
    /// A join operand used an operator other than `scan` or local `filter`.
    #[error("join {side} operand only allows silver scan and local filter, found {op:?}")]
    UnsupportedJoinOperandOperator {
        /// Which join side (`left` or `right`) contained the disallowed operator.
        side: JoinSide,
        /// Disallowed operator tag.
        op: String,
    },
    /// A join operand scanned a non-Silver relation layer.
    #[error("join {side} operand relation {relation:?} must be on silver layer, found {layer:?}")]
    NonSilverJoinOperand {
        /// Which join side (`left` or `right`) scanned the non-Silver relation.
        side: JoinSide,
        /// Non-Silver layer found on the scan.
        layer: Layer,
        /// Relation name on the scan.
        relation: String,
    },
    /// Both join operands scanned the same Silver relation.
    #[error("join operands must be two different silver relations; both scan {relation:?}")]
    SelfJoinNotSupported {
        /// Repeated relation name.
        relation: String,
    },
    /// Only `anti` joins may traverse a relationship in `reverse` direction (`RFC-11` §J03).
    #[error(
        "join on relationship {relationship:?} does not permit {kind:?} join in {direction:?} direction; only anti-joins may reverse"
    )]
    ReverseDirectionNotAllowed {
        /// Relationship identifier declared on the join node.
        relationship: String,
        /// Disallowed join kind (`inner` or `left`).
        kind: JoinKind,
        /// Disallowed traversal direction (`reverse`).
        direction: JoinDirection,
    },
    /// A local operand filter referenced an aggregate measure before joining.
    #[error("join {side} local filter must not contain aggregate references")]
    AggregateInLocalFilter {
        /// Join side whose local filter contained `AggregateRef`.
        side: JoinSide,
    },
    /// A join node declared an empty ordered `equalityPairs` list.
    #[error("join equalityPairs must not be empty")]
    EmptyEqualityPairs,
    /// A field ID appeared more than once on the same side of `equalityPairs`.
    #[error("duplicate {side} field {field_id:?} in join equalityPairs")]
    DuplicateEqualityPairField {
        /// Join side where the field ID was repeated.
        side: JoinSide,
        /// Repeated field ID.
        field_id: String,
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

/// Errors produced by the opt-in versioned query IR dispatcher
/// ([`decode_versioned_query_ir_json`]).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VersionedIrError {
    /// Strict JSON decoding failed before version dispatch.
    #[error("canonical IR decoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Input exceeded an explicit pre-allocation bound before version dispatch.
    #[error("{limit} limit exceeded at {context}: observed {observed}, max {max}")]
    LimitExceeded {
        /// Name of the exceeded bound.
        limit: &'static str,
        /// Structural path where the limit was exceeded.
        context: String,
        /// Observed size or depth.
        observed: usize,
        /// Maximum permitted size or depth.
        max: usize,
    },
    /// Top-level JSON document lacked a string `"version"` field.
    #[error("query IR document must contain a top-level string \"version\" field")]
    MissingVersion,
    /// Document `"version"` tag was neither `data-query-ir/v1` nor `data-query-ir/v2`.
    #[error(
        "unsupported query IR version {found:?}; expected {DATA_QUERY_IR_VERSION:?} or {DATA_QUERY_IR_V2_VERSION:?}"
    )]
    UnsupportedVersion {
        /// Unrecognized version string.
        found: String,
    },
    /// `data-query-ir/v1` decoding or validation failed.
    #[error(transparent)]
    V1(#[from] IrError),
    /// `data-query-ir/v2` decoding or validation failed.
    #[error(transparent)]
    V2(#[from] IrV2Error),
}

/// Opt-in decoded logical query IR spanning `data-query-ir/v1` and `data-query-ir/v2`.
///
/// Legacy callers continue calling [`crate::decode_query_ir_json`], which stays
/// strictly closed to `data-query-ir/v1`.
#[derive(Debug, Clone, PartialEq)]
pub enum VersionedQueryIr {
    /// Legacy `data-query-ir/v1` single-relation query plan.
    V1(QueryIr),
    /// Opt-in `data-query-ir/v2` bounded Silver join plan.
    V2(QueryIrV2),
}

impl VersionedQueryIr {
    /// Computes the canonical domain-separated SHA-256 hex digest for the
    /// decoded document under its own IR version domain.
    ///
    /// # Errors
    ///
    /// Returns [`VersionedIrError`] if validation or canonical JCS framing fails.
    pub fn digest_hex(&self) -> Result<String, VersionedIrError> {
        match self {
            Self::V1(ir) => Ok(query_ir_digest_hex(ir)?),
            Self::V2(ir) => Ok(query_ir_v2_digest_hex(ir)?),
        }
    }
}

/// Top-level `data-query-ir/v2` document binding a single bounded Silver join
/// plan to its `ken.evidence-catalog/v1` companion digest and `ken.exec/v2`.
///
/// The selected provider cut stays outside query identity (`RFC-11` §J03).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueryIrV2 {
    /// IR version tag (must equal [`DATA_QUERY_IR_V2_VERSION`]).
    pub version: String,
    /// Lowercase 64-hex SHA-256 digest of the bound `ken.evidence-catalog/v1` companion.
    pub companion_digest: String,
    /// Root relational operator of the bounded join plan.
    pub root: QueryNodeV2,
    /// Explicit parameter values (serialized in sorted key order).
    #[serde(default)]
    pub parameters: BTreeMap<String, LiteralValue>,
    /// Selected numeric profile identifier (`bunny.exact/v1` or `ken.binary64.finite/v1`).
    pub numeric_profile: String,
    /// Selected execution semantic profile identifier (must equal [`JOIN_EXECUTION_PROFILE_V2`]).
    pub execution_profile: String,
}

impl QueryIrV2 {
    /// Returns a reference to the single [`JoinNode`] anchored at the base of
    /// this v2 plan.
    #[must_use]
    pub fn join_node(&self) -> &JoinNode {
        self.root.join_node()
    }

    /// Verifies that this plan's `companion_digest` matches `pair.companion_digest()`.
    ///
    /// # Errors
    ///
    /// Returns [`IrV2Error::CompanionDigestMismatch`] if the declared companion
    /// digest does not equal the checked catalog pair's companion digest.
    pub fn verify_catalog_pair(&self, pair: &CheckedCatalogPair) -> Result<(), IrV2Error> {
        if self.companion_digest != pair.companion_digest() {
            return Err(IrV2Error::CompanionDigestMismatch {
                expected: pair.companion_digest().to_owned(),
                found: self.companion_digest.clone(),
            });
        }
        Ok(())
    }
}

/// Supported join semantics for a `data-query-ir/v2` equijoin (`RFC-11` §J03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinKind {
    /// Forward many-to-one inner equijoin.
    Inner,
    /// Forward many-to-one left outer equijoin with null extension.
    Left,
    /// Bounded anti-join (forward or reverse direction).
    Anti,
}

/// Traversal direction relative to a declared relationship (`RFC-11` §J03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinDirection {
    /// Left operand corresponds to relationship `from` and right to `to`.
    Forward,
    /// Left operand corresponds to relationship `to` and right to `from`.
    Reverse,
}

/// Side of the single join operator referenced by post-join expressions and
/// diagnostics (`RFC-11` §J03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinSide {
    /// Left join operand.
    Left,
    /// Right join operand.
    Right,
}

impl std::fmt::Display for JoinSide {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Left => f.write_str("left"),
            Self::Right => f.write_str("right"),
        }
    }
}

/// One ordered `{leftField, rightField}` equality pair on a [`JoinNode`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinEqualityPair {
    /// Field ID on the left join operand.
    pub left_field: String,
    /// Field ID on the right join operand.
    pub right_field: String,
}

/// One input branch (`left` or `right`) of a [`JoinNode`]: a Silver scan with
/// zero or more local filters evaluated **before** the join.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum JoinOperand {
    /// Silver-layer relation scan.
    Scan {
        /// Relation identifier (must have `layer == Layer::Silver`).
        relation: RelationRef,
    },
    /// Local filter evaluated on this operand prior to the join.
    Filter {
        /// Child operand (scan or inner local filter).
        input: Box<JoinOperand>,
        /// Local boolean predicate referencing fields of this operand only.
        predicate: Expr,
    },
}

impl JoinOperand {
    /// Returns the underlying Silver [`RelationRef`] scanned by this operand.
    #[must_use]
    pub fn scan_relation(&self) -> &RelationRef {
        let mut cursor = self;
        loop {
            match cursor {
                Self::Scan { relation } => return relation,
                Self::Filter { input, .. } => cursor = input.as_ref(),
            }
        }
    }

    /// Returns all local filter predicates on this operand ordered from
    /// innermost (closest to the scan) to outermost (closest to the join).
    #[must_use]
    pub fn local_filters(&self) -> Vec<&Expr> {
        let mut out = Vec::new();
        let mut cursor = self;
        while let Self::Filter { input, predicate } = cursor {
            out.push(predicate);
            cursor = input.as_ref();
        }
        out.reverse();
        out
    }
}

/// Single bounded Silver equijoin node (`RFC-11` §J03).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinNode {
    /// Join semantics (`inner`, `left`, or `anti`).
    pub kind: JoinKind,
    /// Declared relationship name in the bound `ken.evidence-catalog/v1` companion.
    pub relationship: String,
    /// Traversal direction (`forward` or `reverse`).
    pub direction: JoinDirection,
    /// Left Silver scan operand (with optional local filters).
    pub left: JoinOperand,
    /// Right Silver scan operand (with optional local filters).
    pub right: JoinOperand,
    /// Ordered non-empty list of `{leftField, rightField}` equality pairs.
    pub equality_pairs: Vec<JoinEqualityPair>,
}

/// Tagged logical relational operator tree for `data-query-ir/v2`.
///
/// Every `QueryNodeV2` tree bottoms out at exactly one [`QueryNodeV2::Join`].
/// Outer operators (`Filter`, `Group`, `Project`, `Sort`, `Limit`) preserve the
/// distinction between local operand filters and post-join evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum QueryNodeV2 {
    /// Single bounded Silver equijoin leaf of the post-join plan.
    Join(JoinNode),
    /// Post-join filter evaluated after the join (and after null extension).
    Filter {
        /// Child v2 operator.
        input: Box<QueryNodeV2>,
        /// Post-join predicate expression.
        predicate: ExprV2,
    },
    /// Post-join grouping and aggregate measures.
    Group {
        /// Child v2 operator.
        input: Box<QueryNodeV2>,
        /// Grouping key expressions (order preserved).
        keys: Vec<GroupKeyV2>,
        /// Aggregate measures (order preserved).
        measures: Vec<MeasureV2>,
    },
    /// Post-join projection with unique output aliases.
    Project {
        /// Child v2 operator.
        input: Box<QueryNodeV2>,
        /// Output fields (order preserved).
        fields: Vec<ProjectedFieldV2>,
    },
    /// Post-join deterministic sort.
    Sort {
        /// Child v2 operator.
        input: Box<QueryNodeV2>,
        /// Sort keys in priority order.
        keys: Vec<SortKeyV2>,
    },
    /// Post-join row limit.
    Limit {
        /// Child v2 operator.
        input: Box<QueryNodeV2>,
        /// Maximum number of rows to emit.
        count: u64,
    },
}

impl QueryNodeV2 {
    /// Returns a reference to the single [`JoinNode`] at the base of this tree.
    #[must_use]
    pub fn join_node(&self) -> &JoinNode {
        let mut cursor = self;
        loop {
            match cursor {
                Self::Join(join) => return join,
                Self::Filter { input, .. }
                | Self::Group { input, .. }
                | Self::Project { input, .. }
                | Self::Sort { input, .. }
                | Self::Limit { input, .. } => cursor = input.as_ref(),
            }
        }
    }
}

/// Grouping key inside a post-join [`QueryNodeV2::Group`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupKeyV2 {
    /// Output alias for the grouping key.
    pub alias: String,
    /// Key expression.
    pub expr: ExprV2,
}

/// Aggregate measure inside a post-join [`QueryNodeV2::Group`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MeasureV2 {
    /// Output alias for the measure.
    pub alias: String,
    /// Aggregate operator.
    pub op: AggregateOp,
    /// Optional input expression (`None` for `COUNT(*)`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expr: Option<ExprV2>,
    /// Semantic result type of the measure.
    pub semantic_type: SemanticType,
}

/// Projected output field inside a post-join [`QueryNodeV2::Project`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedFieldV2 {
    /// Unique output alias.
    pub alias: String,
    /// Expression producing the field value.
    pub expr: ExprV2,
    /// Semantic type of the projected field.
    pub semantic_type: SemanticType,
}

/// Sort specification inside a post-join [`QueryNodeV2::Sort`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SortKeyV2 {
    /// Expression to sort on.
    pub expr: ExprV2,
    /// Sort direction.
    pub direction: SortDirection,
    /// Explicit null ordering.
    pub nulls: NullsOrder,
}

/// Typed logical expression AST for post-join operators in `data-query-ir/v2`.
///
/// Join operand columns are always resolved explicitly by `(side, field_id)`
/// via [`ExprV2::JoinField`]; aliases produced by an outer `Group` or `Project`
/// are referenced via [`ExprV2::AliasRef`] or [`ExprV2::AggregateRef`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExprV2 {
    /// Side-qualified reference to a field from the left or right join operand.
    JoinField {
        /// Join side supplying the column (`left` or `right`).
        side: JoinSide,
        /// Catalog-resolved field identifier on that side.
        field_id: String,
        /// Semantic type of the referenced field.
        semantic_type: SemanticType,
    },
    /// Reference to an output alias produced by a lower `Group` or `Project` stage.
    AliasRef {
        /// Output alias name.
        alias: String,
        /// Semantic type of the referenced alias.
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
        left: Box<ExprV2>,
        /// Right-hand operand.
        right: Box<ExprV2>,
    },
    /// Boolean expression preserving operand order.
    Boolean {
        /// Boolean operator (`and`, `or`, `not`).
        bool_op: BooleanOp,
        /// Ordered operand list.
        args: Vec<ExprV2>,
    },
    /// `IS NULL` / `IS NOT NULL` predicate.
    IsNull {
        /// Operand tested for nullness.
        input: Box<ExprV2>,
        /// True for `IS NOT NULL`.
        negated: bool,
    },
    /// Set membership predicate (`IN` / `NOT IN`).
    In {
        /// Candidate expression.
        input: Box<ExprV2>,
        /// Ordered list of comparison values.
        values: Vec<ExprV2>,
        /// True for `NOT IN`.
        negated: bool,
    },
    /// Pattern-matching predicate (`LIKE` / `ILIKE` / `NOT LIKE`).
    Like {
        /// Candidate string expression.
        input: Box<ExprV2>,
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

/// Strictly decodes and validates an opt-in `data-query-ir/v2` JSON string
/// under [`IrV2Limits::DEFAULT`].
///
/// # Errors
///
/// Returns [`IrV2Error`] if pre-allocation bounds are exceeded, strict JSON
/// decoding fails, or any v2 version, profile, single-join, operand, equality
/// pair, alias, literal, or statistic invariant is violated.
pub fn decode_query_ir_v2_json(input: &str) -> Result<QueryIrV2, IrV2Error> {
    decode_query_ir_v2_json_with_limits(input, &IrV2Limits::DEFAULT)
}

/// Strictly decodes and validates an opt-in `data-query-ir/v2` JSON string
/// under explicit [`IrV2Limits`].
///
/// # Errors
///
/// Returns [`IrV2Error`] if decoding, bounds checking, or validation fails.
pub fn decode_query_ir_v2_json_with_limits(
    input: &str,
    limits: &IrV2Limits,
) -> Result<QueryIrV2, IrV2Error> {
    precheck_raw_json_bounds(input, limits)?;
    let value = decode_strict_json(input.as_bytes())?;
    decode_query_ir_v2_from_value(value, limits)
}

/// Strictly decodes a `data-query-ir/v2` JSON string and verifies that its
/// `companionDigest` binds to the supplied [`CheckedCatalogPair`].
///
/// # Errors
///
/// Returns [`IrV2Error`] if decoding, validation, or companion digest binding
/// fails.
pub fn decode_query_ir_v2_for_catalog_pair(
    input: &str,
    pair: &CheckedCatalogPair,
) -> Result<QueryIrV2, IrV2Error> {
    decode_query_ir_v2_for_catalog_pair_with_limits(input, pair, &IrV2Limits::DEFAULT)
}

/// Strictly decodes a `data-query-ir/v2` JSON string under explicit
/// [`IrV2Limits`] and verifies that its `companionDigest` binds to `pair`.
///
/// # Errors
///
/// Returns [`IrV2Error`] if decoding, validation, bounds checking, or companion
/// digest binding fails.
pub fn decode_query_ir_v2_for_catalog_pair_with_limits(
    input: &str,
    pair: &CheckedCatalogPair,
    limits: &IrV2Limits,
) -> Result<QueryIrV2, IrV2Error> {
    let ir = decode_query_ir_v2_json_with_limits(input, limits)?;
    ir.verify_catalog_pair(pair)?;
    Ok(ir)
}

/// Opt-in versioned decoder accepting either `data-query-ir/v1` or
/// `data-query-ir/v2` JSON documents under [`IrV2Limits::DEFAULT`].
///
/// Dispatches strictly on the top-level `"version"` string so a v1 document
/// containing a `join` node always fails in the closed v1 decoder and a v2
/// document never silently falls back to v1.
///
/// # Errors
///
/// Returns [`VersionedIrError`] if bounds checking, strict JSON decoding,
/// version dispatch, or version-specific validation fails.
pub fn decode_versioned_query_ir_json(input: &str) -> Result<VersionedQueryIr, VersionedIrError> {
    decode_versioned_query_ir_json_with_limits(input, &IrV2Limits::DEFAULT)
}

/// Opt-in versioned decoder accepting either `data-query-ir/v1` or
/// `data-query-ir/v2` JSON documents under explicit [`IrV2Limits`].
///
/// # Errors
///
/// Returns [`VersionedIrError`] if bounds checking, strict JSON decoding,
/// version dispatch, or version-specific validation fails.
pub fn decode_versioned_query_ir_json_with_limits(
    input: &str,
    limits: &IrV2Limits,
) -> Result<VersionedQueryIr, VersionedIrError> {
    precheck_raw_json_bounds(input, limits).map_err(|err| match err {
        IrV2Error::LimitExceeded {
            limit,
            context,
            observed,
            max,
        } => VersionedIrError::LimitExceeded {
            limit,
            context,
            observed,
            max,
        },
        other => VersionedIrError::V2(other),
    })?;
    let value = decode_strict_json(input.as_bytes())?;
    let version = value
        .as_object()
        .and_then(|obj| obj.get("version"))
        .and_then(Value::as_str)
        .ok_or(VersionedIrError::MissingVersion)?;

    match version {
        DATA_QUERY_IR_VERSION => Ok(VersionedQueryIr::V1(decode_query_ir_from_value(value)?)),
        DATA_QUERY_IR_V2_VERSION => Ok(VersionedQueryIr::V2(decode_query_ir_v2_from_value(
            value, limits,
        )?)),
        other => Err(VersionedIrError::UnsupportedVersion {
            found: other.to_owned(),
        }),
    }
}

/// Validates an in-memory [`QueryIrV2`] against `data-query-ir/v2` structural
/// and bound invariants under [`IrV2Limits::DEFAULT`].
///
/// # Errors
///
/// Returns [`IrV2Error`] if any structural, profile, operand, equality pair,
/// alias, literal, statistic, or bound invariant is violated.
pub fn validate_ir_v2(ir: &QueryIrV2) -> Result<(), IrV2Error> {
    validate_ir_v2_with_limits(ir, &IrV2Limits::DEFAULT)
}

/// Validates an in-memory [`QueryIrV2`] under explicit [`IrV2Limits`].
///
/// # Errors
///
/// Returns [`IrV2Error`] if any invariant or bound is violated.
pub fn validate_ir_v2_with_limits(ir: &QueryIrV2, limits: &IrV2Limits) -> Result<(), IrV2Error> {
    if ir.version != DATA_QUERY_IR_V2_VERSION {
        return Err(IrV2Error::UnsupportedVersion {
            found: ir.version.clone(),
        });
    }
    if !is_lowercase_sha256_hex(&ir.companion_digest) {
        return Err(IrV2Error::InvalidCompanionDigest {
            found: ir.companion_digest.clone(),
        });
    }
    if ir.numeric_profile != EXACT_PROFILE_ID && ir.numeric_profile != KEN_BINARY64_PROFILE_ID {
        return Err(IrV2Error::UnsupportedNumericProfile {
            found: ir.numeric_profile.clone(),
        });
    }
    if ir.execution_profile != JOIN_EXECUTION_PROFILE_V2 {
        return Err(IrV2Error::UnsupportedExecutionProfile {
            found: ir.execution_profile.clone(),
        });
    }
    check_limit(
        "maxParameters",
        "$.parameters",
        ir.parameters.len(),
        limits.max_parameters,
    )?;
    for (name, lit) in &ir.parameters {
        require_identifier(name, "parameters.<name>", limits)?;
        validate_v2_literal(lit)?;
    }

    let mut expr_nodes = 0usize;
    validate_node_v2(&ir.root, limits, 1, &mut expr_nodes)
}

/// Computes the canonical `data-query-ir/v2` SHA-256 hex digest of `ir` under
/// [`IrV2Limits::DEFAULT`].
///
/// Validates `ir` against [`IrV2Limits::DEFAULT`] before cloning and
/// normalizing `-0.0` to `0.0` in finite `binary64` literals, preserves all
/// array and expression ordering, and frames the payload via
/// [`ken_canon::domain_digest_hex`] under [`DATA_QUERY_IR_V2_DOMAIN`].
///
/// # Errors
///
/// Returns [`IrV2Error`] if validation or canonical JCS framing fails.
pub fn query_ir_v2_digest_hex(ir: &QueryIrV2) -> Result<String, IrV2Error> {
    query_ir_v2_digest_hex_with_limits(ir, &IrV2Limits::DEFAULT)
}

/// Computes the canonical `data-query-ir/v2` SHA-256 hex digest of `ir` under
/// explicit [`IrV2Limits`].
///
/// Validates `ir` before cloning and normalizing so an over-deep in-memory AST
/// fails fast with [`IrV2Error::LimitExceeded`] instead of recursively cloning
/// unbounded trees.
///
/// # Errors
///
/// Returns [`IrV2Error`] if validation, bounds checking, or JCS framing fails.
pub fn query_ir_v2_digest_hex_with_limits(
    ir: &QueryIrV2,
    limits: &IrV2Limits,
) -> Result<String, IrV2Error> {
    validate_ir_v2_with_limits(ir, limits)?;
    let mut normalized = ir.clone();
    normalize_ir_v2(&mut normalized);
    let value = serde_json::to_value(&normalized)
        .map_err(|err| IrV2Error::InvalidShape(err.to_string()))?;
    Ok(domain_digest_hex(DATA_QUERY_IR_V2_DOMAIN, &value)?)
}

fn decode_query_ir_v2_from_value(
    value: Value,
    limits: &IrV2Limits,
) -> Result<QueryIrV2, IrV2Error> {
    precheck_v2_value(&value, limits)?;
    let mut ir: QueryIrV2 =
        serde_json::from_value(value).map_err(|err| IrV2Error::InvalidShape(err.to_string()))?;
    validate_ir_v2_with_limits(&ir, limits)?;
    normalize_ir_v2(&mut ir);
    Ok(ir)
}

fn precheck_raw_json_bounds(input: &str, limits: &IrV2Limits) -> Result<(), IrV2Error> {
    let bytes = input.as_bytes();
    check_limit("maxBytes", "$", bytes.len(), limits.max_bytes)?;

    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                check_limit("maxJsonDepth", "$", depth, limits.max_json_depth)?;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

fn precheck_v2_value(value: &Value, limits: &IrV2Limits) -> Result<(), IrV2Error> {
    let Some(obj) = value.as_object() else {
        return Err(IrV2Error::InvalidShape(
            "data-query-ir/v2 document must be a JSON object".to_owned(),
        ));
    };
    let version = obj.get("version").and_then(Value::as_str).ok_or_else(|| {
        IrV2Error::InvalidShape(
            "data-query-ir/v2 document must contain a string \"version\" field".to_owned(),
        )
    })?;
    if version != DATA_QUERY_IR_V2_VERSION {
        return Err(IrV2Error::UnsupportedVersion {
            found: version.to_owned(),
        });
    }
    if let Some(root) = obj.get("root") {
        precheck_root_node(root, limits, 1)?;
    }
    Ok(())
}

fn precheck_root_node(node: &Value, limits: &IrV2Limits, depth: usize) -> Result<(), IrV2Error> {
    check_limit("maxNodeDepth", "$.root", depth, limits.max_node_depth)?;
    let Some(obj) = node.as_object() else {
        return Ok(());
    };
    let Some(op) = obj.get("op").and_then(Value::as_str) else {
        return Ok(());
    };
    match op {
        "join" => {
            if let Some(left) = obj.get("left") {
                precheck_operand_node(left, JoinSide::Left, limits, depth.saturating_add(1))?;
            }
            if let Some(right) = obj.get("right") {
                precheck_operand_node(right, JoinSide::Right, limits, depth.saturating_add(1))?;
            }
            Ok(())
        }
        "filter" | "group" | "project" | "sort" | "limit" => {
            if let Some(input) = obj.get("input") {
                precheck_root_node(input, limits, depth.saturating_add(1))?;
            }
            Ok(())
        }
        "scan" => Err(IrV2Error::MissingJoinNode),
        other => Err(IrV2Error::UnsupportedOperator {
            op: other.to_owned(),
        }),
    }
}

fn precheck_operand_node(
    node: &Value,
    side: JoinSide,
    limits: &IrV2Limits,
    depth: usize,
) -> Result<(), IrV2Error> {
    check_limit(
        "maxNodeDepth",
        &format!("$.root.join.{side}"),
        depth,
        limits.max_node_depth,
    )?;
    let Some(obj) = node.as_object() else {
        return Ok(());
    };
    let Some(op) = obj.get("op").and_then(Value::as_str) else {
        return Ok(());
    };
    match op {
        "scan" => Ok(()),
        "filter" => {
            if let Some(input) = obj.get("input") {
                precheck_operand_node(input, side, limits, depth.saturating_add(1))?;
            }
            Ok(())
        }
        "join" => Err(IrV2Error::MultipleJoinNodes),
        "group" | "project" | "sort" | "limit" => Err(IrV2Error::UnsupportedJoinOperandOperator {
            side,
            op: op.to_owned(),
        }),
        other => Err(IrV2Error::UnsupportedOperator {
            op: other.to_owned(),
        }),
    }
}

fn validate_node_v2(
    node: &QueryNodeV2,
    limits: &IrV2Limits,
    depth: usize,
    expr_nodes: &mut usize,
) -> Result<(), IrV2Error> {
    check_limit("maxNodeDepth", "$.root", depth, limits.max_node_depth)?;
    let next_depth = depth.saturating_add(1);
    match node {
        QueryNodeV2::Join(join) => validate_join_node(join, limits, next_depth, expr_nodes),
        QueryNodeV2::Filter { input, predicate } => {
            validate_node_v2(input, limits, next_depth, expr_nodes)?;
            validate_expr_v2(predicate, limits, 1, expr_nodes)
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            validate_node_v2(input, limits, next_depth, expr_nodes)?;
            validate_group_v2(keys, measures, limits, expr_nodes)
        }
        QueryNodeV2::Project { input, fields } => {
            validate_node_v2(input, limits, next_depth, expr_nodes)?;
            validate_project_v2(fields, limits, expr_nodes)
        }
        QueryNodeV2::Sort { input, keys } => {
            validate_node_v2(input, limits, next_depth, expr_nodes)?;
            check_limit("maxFields", "sort.keys", keys.len(), limits.max_fields)?;
            for key in keys {
                validate_expr_v2(&key.expr, limits, 1, expr_nodes)?;
            }
            Ok(())
        }
        QueryNodeV2::Limit { input, .. } => validate_node_v2(input, limits, next_depth, expr_nodes),
    }
}

fn validate_join_node(
    join: &JoinNode,
    limits: &IrV2Limits,
    depth: usize,
    expr_nodes: &mut usize,
) -> Result<(), IrV2Error> {
    require_identifier(&join.relationship, "join.relationship", limits)?;
    if join.direction == JoinDirection::Reverse && !matches!(join.kind, JoinKind::Anti) {
        return Err(IrV2Error::ReverseDirectionNotAllowed {
            relationship: join.relationship.clone(),
            kind: join.kind,
            direction: join.direction,
        });
    }
    validate_join_operand(&join.left, JoinSide::Left, limits, depth, expr_nodes)?;
    validate_join_operand(&join.right, JoinSide::Right, limits, depth, expr_nodes)?;

    let left_rel = join.left.scan_relation();
    let right_rel = join.right.scan_relation();
    if left_rel.name == right_rel.name {
        return Err(IrV2Error::SelfJoinNotSupported {
            relation: left_rel.name.clone(),
        });
    }

    validate_equality_pairs(&join.equality_pairs, limits)
}

fn validate_equality_pairs(
    pairs: &[JoinEqualityPair],
    limits: &IrV2Limits,
) -> Result<(), IrV2Error> {
    if pairs.is_empty() {
        return Err(IrV2Error::EmptyEqualityPairs);
    }
    check_limit(
        "maxEqualityPairs",
        "join.equalityPairs",
        pairs.len(),
        limits.max_equality_pairs,
    )?;

    let mut seen_left = BTreeSet::new();
    let mut seen_right = BTreeSet::new();
    for pair in pairs {
        require_identifier(&pair.left_field, "join.equalityPairs[].leftField", limits)?;
        require_identifier(&pair.right_field, "join.equalityPairs[].rightField", limits)?;
        if !seen_left.insert(pair.left_field.as_str()) {
            return Err(IrV2Error::DuplicateEqualityPairField {
                side: JoinSide::Left,
                field_id: pair.left_field.clone(),
            });
        }
        if !seen_right.insert(pair.right_field.as_str()) {
            return Err(IrV2Error::DuplicateEqualityPairField {
                side: JoinSide::Right,
                field_id: pair.right_field.clone(),
            });
        }
    }
    Ok(())
}

fn validate_join_operand(
    operand: &JoinOperand,
    side: JoinSide,
    limits: &IrV2Limits,
    depth: usize,
    expr_nodes: &mut usize,
) -> Result<(), IrV2Error> {
    check_limit(
        "maxNodeDepth",
        &format!("join.{side}"),
        depth,
        limits.max_node_depth,
    )?;
    match operand {
        JoinOperand::Scan { relation } => {
            require_identifier(
                &relation.name,
                &format!("join.{side}.scan.relation.name"),
                limits,
            )?;
            if let Some(digest) = &relation.schema_digest {
                require_identifier(
                    digest,
                    &format!("join.{side}.scan.relation.schemaDigest"),
                    limits,
                )?;
            }
            if relation.layer != Layer::Silver {
                return Err(IrV2Error::NonSilverJoinOperand {
                    side,
                    layer: relation.layer,
                    relation: relation.name.clone(),
                });
            }
            Ok(())
        }
        JoinOperand::Filter { input, predicate } => {
            validate_join_operand(input, side, limits, depth.saturating_add(1), expr_nodes)?;
            validate_local_expr(predicate, side, limits, 1, expr_nodes)
        }
    }
}

fn validate_group_v2(
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
    limits: &IrV2Limits,
    expr_nodes: &mut usize,
) -> Result<(), IrV2Error> {
    check_limit("maxFields", "group.keys", keys.len(), limits.max_fields)?;
    check_limit(
        "maxFields",
        "group.measures",
        measures.len(),
        limits.max_fields,
    )?;
    let mut seen = BTreeSet::new();
    for key in keys {
        require_identifier(&key.alias, "group.keys.alias", limits)?;
        if !seen.insert(key.alias.as_str()) {
            return Err(IrV2Error::DuplicateAlias {
                context: "group",
                alias: key.alias.clone(),
            });
        }
        validate_expr_v2(&key.expr, limits, 1, expr_nodes)?;
    }
    for measure in measures {
        require_identifier(&measure.alias, "group.measures.alias", limits)?;
        if !seen.insert(measure.alias.as_str()) {
            return Err(IrV2Error::DuplicateAlias {
                context: "group",
                alias: measure.alias.clone(),
            });
        }
        require_supported_statistic(measure.op.into())?;
        if let Some(expr) = &measure.expr {
            validate_expr_v2(expr, limits, 1, expr_nodes)?;
        }
    }
    Ok(())
}

fn validate_project_v2(
    fields: &[ProjectedFieldV2],
    limits: &IrV2Limits,
    expr_nodes: &mut usize,
) -> Result<(), IrV2Error> {
    check_limit(
        "maxFields",
        "project.fields",
        fields.len(),
        limits.max_fields,
    )?;
    let mut seen = BTreeSet::new();
    for field in fields {
        require_identifier(&field.alias, "project.fields.alias", limits)?;
        if !seen.insert(field.alias.as_str()) {
            return Err(IrV2Error::DuplicateAlias {
                context: "project",
                alias: field.alias.clone(),
            });
        }
        validate_expr_v2(&field.expr, limits, 1, expr_nodes)?;
    }
    Ok(())
}

fn validate_local_expr(
    expr: &Expr,
    side: JoinSide,
    limits: &IrV2Limits,
    depth: usize,
    expr_nodes: &mut usize,
) -> Result<(), IrV2Error> {
    charge_expr_budget("join.localFilter", limits, depth, expr_nodes)?;
    let next_depth = depth.saturating_add(1);
    match expr {
        Expr::Field { field_id, .. } => {
            require_identifier(field_id, &format!("join.{side}.filter.field_id"), limits)
        }
        Expr::Literal { value } => validate_v2_literal(value),
        Expr::Compare { left, right, .. } => {
            validate_local_expr(left, side, limits, next_depth, expr_nodes)?;
            validate_local_expr(right, side, limits, next_depth, expr_nodes)
        }
        Expr::Boolean { bool_op, args } => {
            validate_boolean_arity(*bool_op, args.len(), limits)?;
            for arg in args {
                validate_local_expr(arg, side, limits, next_depth, expr_nodes)?;
            }
            Ok(())
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            validate_local_expr(input, side, limits, next_depth, expr_nodes)
        }
        Expr::In { input, values, .. } => {
            check_limit("maxFields", "in.values", values.len(), limits.max_fields)?;
            validate_local_expr(input, side, limits, next_depth, expr_nodes)?;
            for value in values {
                validate_local_expr(value, side, limits, next_depth, expr_nodes)?;
            }
            Ok(())
        }
        Expr::AggregateRef { .. } => Err(IrV2Error::AggregateInLocalFilter { side }),
    }
}

fn validate_expr_v2(
    expr: &ExprV2,
    limits: &IrV2Limits,
    depth: usize,
    expr_nodes: &mut usize,
) -> Result<(), IrV2Error> {
    charge_expr_budget("expr", limits, depth, expr_nodes)?;
    let next_depth = depth.saturating_add(1);
    match expr {
        ExprV2::JoinField { field_id, .. } => {
            require_identifier(field_id, "expr.join_field.field_id", limits)
        }
        ExprV2::AliasRef { alias, .. } => require_identifier(alias, "expr.alias_ref.alias", limits),
        ExprV2::Literal { value } => validate_v2_literal(value),
        ExprV2::Compare { left, right, .. } => {
            validate_expr_v2(left, limits, next_depth, expr_nodes)?;
            validate_expr_v2(right, limits, next_depth, expr_nodes)
        }
        ExprV2::Boolean { bool_op, args } => {
            validate_boolean_arity(*bool_op, args.len(), limits)?;
            for arg in args {
                validate_expr_v2(arg, limits, next_depth, expr_nodes)?;
            }
            Ok(())
        }
        ExprV2::IsNull { input, .. } | ExprV2::Like { input, .. } => {
            validate_expr_v2(input, limits, next_depth, expr_nodes)
        }
        ExprV2::In { input, values, .. } => {
            check_limit("maxFields", "in.values", values.len(), limits.max_fields)?;
            validate_expr_v2(input, limits, next_depth, expr_nodes)?;
            for value in values {
                validate_expr_v2(value, limits, next_depth, expr_nodes)?;
            }
            Ok(())
        }
        ExprV2::AggregateRef { alias, agg, .. } => {
            require_identifier(alias, "expr.aggregate_ref.alias", limits)?;
            require_supported_statistic((*agg).into())?;
            Ok(())
        }
    }
}

fn charge_expr_budget(
    context: &str,
    limits: &IrV2Limits,
    depth: usize,
    expr_nodes: &mut usize,
) -> Result<(), IrV2Error> {
    check_limit("maxExprDepth", context, depth, limits.max_expr_depth)?;
    *expr_nodes = expr_nodes.saturating_add(1);
    check_limit("maxExprNodes", context, *expr_nodes, limits.max_expr_nodes)
}

fn validate_boolean_arity(
    bool_op: BooleanOp,
    found: usize,
    limits: &IrV2Limits,
) -> Result<(), IrV2Error> {
    check_limit("maxFields", "boolean.args", found, limits.max_fields)?;
    match bool_op {
        BooleanOp::Not if found != 1 => Err(IrV2Error::InvalidBooleanArity {
            op: bool_op.name(),
            expected: "exactly 1 argument",
            found,
        }),
        BooleanOp::And | BooleanOp::Or if found == 0 => Err(IrV2Error::InvalidBooleanArity {
            op: bool_op.name(),
            expected: "at least 1 argument",
            found: 0,
        }),
        _ => Ok(()),
    }
}

fn validate_v2_literal(lit: &LiteralValue) -> Result<(), IrV2Error> {
    validate_literal(lit).map_err(|err| match err {
        IrError::NonFiniteLiteral => IrV2Error::NonFiniteLiteral,
        IrError::InvalidExactLiteral { reason } => IrV2Error::InvalidExactLiteral { reason },
        other => IrV2Error::InvalidShape(other.to_string()),
    })
}

fn require_identifier(value: &str, context: &str, limits: &IrV2Limits) -> Result<(), IrV2Error> {
    if value.trim().is_empty() {
        return Err(IrV2Error::EmptyIdentifier {
            context: context.to_owned(),
        });
    }
    check_limit(
        "maxIdentifierBytes",
        context,
        value.len(),
        limits.max_identifier_bytes,
    )
}

fn check_limit(
    limit: &'static str,
    context: &str,
    observed: usize,
    max: usize,
) -> Result<(), IrV2Error> {
    if observed > max {
        return Err(IrV2Error::LimitExceeded {
            limit,
            context: context.to_owned(),
            observed,
            max,
        });
    }
    Ok(())
}

fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn normalize_ir_v2(ir: &mut QueryIrV2) {
    for lit in ir.parameters.values_mut() {
        normalize_literal(lit);
    }
    normalize_node_v2(&mut ir.root);
}

fn normalize_operand(operand: &mut JoinOperand) {
    match operand {
        JoinOperand::Scan { .. } => {}
        JoinOperand::Filter { input, predicate } => {
            normalize_operand(input);
            normalize_expr(predicate);
        }
    }
}

fn normalize_expr_v2(expr: &mut ExprV2) {
    match expr {
        ExprV2::Literal { value } => normalize_literal(value),
        ExprV2::Compare { left, right, .. } => {
            normalize_expr_v2(left);
            normalize_expr_v2(right);
        }
        ExprV2::Boolean { args, .. } => {
            for arg in args {
                normalize_expr_v2(arg);
            }
        }
        ExprV2::IsNull { input, .. } | ExprV2::Like { input, .. } => normalize_expr_v2(input),
        ExprV2::In { input, values, .. } => {
            normalize_expr_v2(input);
            for value in values {
                normalize_expr_v2(value);
            }
        }
        ExprV2::JoinField { .. } | ExprV2::AliasRef { .. } | ExprV2::AggregateRef { .. } => {}
    }
}

fn normalize_node_v2(node: &mut QueryNodeV2) {
    match node {
        QueryNodeV2::Join(join) => {
            normalize_operand(&mut join.left);
            normalize_operand(&mut join.right);
        }
        QueryNodeV2::Filter { input, predicate } => {
            normalize_node_v2(input);
            normalize_expr_v2(predicate);
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            normalize_node_v2(input);
            for key in keys {
                normalize_expr_v2(&mut key.expr);
            }
            for measure in measures {
                if let Some(expr) = &mut measure.expr {
                    normalize_expr_v2(expr);
                }
            }
        }
        QueryNodeV2::Project { input, fields } => {
            normalize_node_v2(input);
            for field in fields {
                normalize_expr_v2(&mut field.expr);
            }
        }
        QueryNodeV2::Sort { input, keys } => {
            normalize_node_v2(input);
            for key in keys {
                normalize_expr_v2(&mut key.expr);
            }
        }
        QueryNodeV2::Limit { input, .. } => normalize_node_v2(input),
    }
}
