//! Conservative static read footprint derivation for every `data-query-ir/v1` node (`F02`: `EF01`).
//!
//! Walks typed `data-query-ir/v1` query plans (`Scan`, `Filter`, `Group`, `Project`,
//! `Sort`, `Limit`) backward from requested outputs to derive a canonical
//! [`EvidenceFootprint`] (`ken.evidence-footprint/v1`) together with per-node
//! diagnostic snapshots and located filter predicates for downstream domain
//! containment (`F03`).
//!
//! **Safe intermediate state:** This module emits diagnostics and canonical
//! footprints only. It takes no history provider, constructs no
//! [`crate::AdmittedPlan`], and cannot authorize or invoke scans. Any unsupported
//! operator, unratified statistic, depth overrun, or static semantic violation is
//! refused prior to any I/O.
//!
//! # Examples
//!
//! ```
//! use std::collections::{BTreeMap, BTreeSet};
//! use ken_compiler::evidence::{EvidenceSubject, ObservationKind};
//! use ken_compiler::footprint::{FootprintRequest, derive_query_footprint};
//! use ken_compiler::{
//!     DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, FieldMeta, Layer, MeasureLaw,
//!     QueryIr, QueryNode, RelationMeta, RelationRef,
//! };
//! use ken_numeric::EXACT_PROFILE_ID;
//!
//! let mut fields = BTreeMap::new();
//! fields.insert(
//!     "day".to_owned(),
//!     FieldMeta {
//!         field_id: "day".to_owned(),
//!         quantity_kind: "CalendarDay".to_owned(),
//!         unit: "day".to_owned(),
//!         currency: None,
//!         temporal_role: None,
//!         law: MeasureLaw::NonAdditive,
//!         additive_across: BTreeSet::new(),
//!     },
//! );
//! let catalog = BTreeMap::from([(
//!     "daily".to_owned(),
//!     RelationMeta {
//!         name: "daily".to_owned(),
//!         grain: vec!["day".to_owned()],
//!         fields,
//!     },
//! )]);
//! let subject = EvidenceSubject {
//!     provider_kind: "parley-vous".to_owned(),
//!     namespace: "demo".to_owned(),
//!     native_cut_digest: "a".repeat(64),
//!     resolver_version: "ken.resolver/v1".to_owned(),
//!     catalog_digest: "b".repeat(64),
//!     evidence_catalog_digest: None,
//!     numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
//!     numeric_profile_digest: "c".repeat(64),
//!     execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
//!     scope_digest: "d".repeat(64),
//! };
//! let ir = QueryIr {
//!     version: DATA_QUERY_IR_VERSION.to_owned(),
//!     numeric_profile: EXACT_PROFILE_ID.to_owned(),
//!     execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
//!     parameters: BTreeMap::new(),
//!     root: QueryNode::Scan {
//!         relation: RelationRef {
//!             layer: Layer::Silver,
//!             name: "daily".to_owned(),
//!             schema_digest: None,
//!         },
//!     },
//! };
//! let request = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
//! let analysis = derive_query_footprint(&ir, &request)?;
//! assert_eq!(analysis.footprint.requirements.len(), 1);
//! assert_eq!(analysis.footprint_digest.len(), 64);
//! # Ok::<(), ken_compiler::footprint::FootprintError>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::decode_strict_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::evidence::limits::precheck_json_bounds;
use crate::evidence::{
    CompletenessKind, DEFAULT_EVIDENCE_RULESET_VERSION, EVIDENCE_FOOTPRINT_DOMAIN,
    EVIDENCE_REQUIREMENT_DOMAIN, EvidenceError, EvidenceFootprint, EvidenceLimits,
    EvidenceRequirement, EvidenceSubject, ObservationKind, OperationKind, PlanAlternative,
    PlanStrategy, PopulationDomain, RequirementQualifiers, TypedFieldRef, derive_requirement_id,
    footprint_digest_hex, validate_evidence_footprint,
};
use crate::ir::{
    AggregateOp, Expr, IrError, Layer, LiteralValue, QueryIr, QueryNode, SemanticType,
    decode_query_ir_json, query_ir_digest_hex,
};
use crate::typecheck::{FieldMeta, MeasureLaw, RelationMeta, TypeCheckError, typecheck_query_ir};

/// Default maximum relational operator nesting depth in a `data-query-ir/v1` plan.
pub const MAX_IR_NODE_DEPTH: usize = 64;

/// Default maximum expression AST nesting depth within a single operator.
pub const MAX_EXPR_DEPTH: usize = 64;

/// Default maximum total expression AST nodes visited across a single query plan.
pub const MAX_EXPR_NODES: usize = 4_096;

/// Explicit recursion, expression, and record bounds for static footprint derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FootprintLimits {
    /// Maximum nesting depth of [`QueryNode`] operators.
    pub max_ir_node_depth: usize,
    /// Maximum nesting depth of [`Expr`] trees.
    pub max_expr_depth: usize,
    /// Maximum total [`Expr`] AST nodes visited across the plan.
    pub max_expr_nodes: usize,
    /// Underlying RFC 10 evidence record limits.
    pub evidence: EvidenceLimits,
}

impl FootprintLimits {
    /// Frozen default static analysis bounds for `data-query-ir/v1` footprint derivation.
    pub const DEFAULT: Self = Self {
        max_ir_node_depth: MAX_IR_NODE_DEPTH,
        max_expr_depth: MAX_EXPR_DEPTH,
        max_expr_nodes: MAX_EXPR_NODES,
        evidence: EvidenceLimits::DEFAULT,
    };
}

impl Default for FootprintLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Errors produced when statically deriving a conservative footprint from a `data-query-ir/v1` plan.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FootprintError {
    /// Strict JSON decoding or `data-query-ir/v1` structural validation failed.
    #[error("invalid query IR for footprint derivation: {0}")]
    Ir(#[from] IrError),
    /// Static semantic type checking failed (e.g. `E042` or unit/temporal mismatch).
    #[error("semantic type check failed before footprint derivation: {0}")]
    TypeCheck(#[from] TypeCheckError),
    /// Generated RFC 10 evidence record failed canonical validation.
    #[error("evidence record validation failed: {0}")]
    Evidence(#[from] EvidenceError),
    /// Query plan or JSON contained an operator not supported in `data-query-ir/v1`.
    #[error("unsupported operator {op:?} at {ir_path}: {reason}")]
    UnsupportedOperator {
        /// IR path where the unsupported operator appeared.
        ir_path: String,
        /// Operator tag or statistic name.
        op: String,
        /// Reason the operator is rejected.
        reason: String,
    },
    /// Requested analytical operation is not supported by the v1 query visitor.
    #[error("unsupported v1 footprint operation {operation:?}: {reason}")]
    UnsupportedOperation {
        /// Rejected operation kind.
        operation: OperationKind,
        /// Explanation of why v1 refuses this operation.
        reason: &'static str,
    },
    /// Subject semantic profile disagreed with the query IR profile.
    #[error("profile mismatch for {field}: subject declares {subject:?}, query IR declares {ir:?}")]
    ProfileMismatch {
        /// Profile field name (`numericProfile` or `executionProfile`).
        field: &'static str,
        /// Value declared on `EvidenceSubject`.
        subject: String,
        /// Value declared on `QueryIr`.
        ir: String,
    },
    /// Reference to an unknown column or alias within an operator's input scope.
    #[error("unknown field or alias {name:?} at {ir_path}")]
    UnknownField {
        /// IR path containing the unresolved reference.
        ir_path: String,
        /// Missing column or alias name.
        name: String,
    },
    /// Relation catalog entry declared an empty grain.
    #[error("relation {relation:?} at {ir_path} must declare a non-empty grain")]
    EmptyGrain {
        /// IR path of the scan node.
        ir_path: String,
        /// Relation name.
        relation: String,
    },
    /// Plan or expression exceeded a pinned static analysis bound.
    #[error(
        "footprint analysis limit {limit} exceeded at {ir_path}: observed {observed}, max {max}"
    )]
    LimitExceeded {
        /// Limit name (`maxIrNodeDepth`, `maxExprDepth`, `maxExprNodes`).
        limit: &'static str,
        /// IR path where the bound was exceeded.
        ir_path: String,
        /// Observed depth or node count.
        observed: usize,
        /// Configured maximum bound.
        max: usize,
    },
}

/// Classification of one of the six `data-query-ir/v1` logical operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorKind {
    /// `QueryNode::Scan`.
    Scan,
    /// `QueryNode::Filter`.
    Filter,
    /// `QueryNode::Group`.
    Group,
    /// `QueryNode::Project`.
    Project,
    /// `QueryNode::Sort`.
    Sort,
    /// `QueryNode::Limit`.
    Limit,
}

/// Inputs for static conservative footprint derivation over a `data-query-ir/v1` plan.
///
/// Carries no provider handle and cannot authorize scans.
#[derive(Debug, Clone)]
pub struct FootprintRequest<'a> {
    /// Analytical operation (v1 query visitor supports [`OperationKind::Query`]).
    pub operation: OperationKind,
    /// Requested observations (non-empty; e.g. `[ObservationKind::Values]`).
    pub requested_observations: Vec<ObservationKind>,
    /// Semantic subject binding provider, cut, catalog, numeric/execution profiles, and scope.
    pub subject: &'a EvidenceSubject,
    /// Semantic relation catalog keyed by relation name.
    pub catalog: &'a BTreeMap<String, RelationMeta>,
    /// Optional explicit `(relation_name, field_id) -> SemanticType` overrides for
    /// columns not referenced directly by typed IR expressions.
    pub field_types: BTreeMap<(String, String), SemanticType>,
    /// Static recursion, expression, and RFC 10 record bounds.
    pub limits: FootprintLimits,
}

impl<'a> FootprintRequest<'a> {
    /// Creates a v1 [`OperationKind::Query`] footprint request using [`FootprintLimits::DEFAULT`].
    #[must_use]
    pub const fn query(
        subject: &'a EvidenceSubject,
        catalog: &'a BTreeMap<String, RelationMeta>,
        requested_observations: Vec<ObservationKind>,
    ) -> Self {
        Self {
            operation: OperationKind::Query,
            requested_observations,
            subject,
            catalog,
            field_types: BTreeMap::new(),
            limits: FootprintLimits::DEFAULT,
        }
    }
}

/// A filter predicate located during static IR traversal together with its input scope.
///
/// Produced by `F02` for diagnostic inspection and downstream predicate containment
/// analysis (`F03`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocatedPredicate {
    /// IR path of the enclosing `Filter` node (e.g. `"$.root.input"`).
    pub ir_path: String,
    /// IR path of the predicate expression (`"<ir_path>.predicate"`).
    pub predicate_ir_path: String,
    /// IR path of the underlying `Scan` node this predicate ultimately constrains.
    pub scan_ir_path: String,
    /// Target scanned relation name.
    pub relation: String,
    /// Analytical layer of the underlying scan.
    pub layer: Layer,
    /// `true` when this filter sits above a `Group` operator (post-aggregation / `HAVING`);
    /// downstream solvers must not push post-group predicates below `Group` without a proven rule.
    pub post_group: bool,
    /// Predicate expression AST from the typed IR.
    pub predicate: Expr,
    /// Input column/alias names directly referenced by `predicate` in this filter's scope.
    pub referenced_scope_fields: BTreeSet<String>,
    /// Base scanned field IDs obtained by tracing `referenced_scope_fields` backward to `Scan`.
    pub resolved_base_fields: BTreeSet<String>,
    /// Mapping from each referenced scope alias to the base scanned field IDs it depends on.
    pub scope_alias_provenance: BTreeMap<String, BTreeSet<String>>,
}

/// Per-node diagnostic snapshot produced by the backward conservative footprint visitor.
///
/// Diagnostic only: carries no admission proof and cannot authorize provider scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeFootprintDiagnostic {
    /// Stable JSON-path location of this IR node (e.g. `"$.root"`, `"$.root.input"`).
    pub ir_path: String,
    /// Operator kind at this node.
    pub operator: OperatorKind,
    /// Output columns exposed by this node (sorted UTF-8 order).
    pub output_columns: Vec<String>,
    /// Columns/aliases demanded from this node's output by its parent (or root outputs).
    pub demanded_output_columns: Vec<String>,
    /// Columns/aliases directly read by this node's own expressions or tie-breaking rule.
    pub local_input_columns: Vec<String>,
    /// Columns/aliases propagated downward to this node's child (or required at `Scan`).
    pub propagated_input_columns: Vec<String>,
    /// Base scanned field IDs required by the plan from root down through this node.
    pub resolved_base_fields: Vec<String>,
    /// Provenance map from each output column of this node to its base scanned field IDs.
    pub alias_provenance: BTreeMap<String, Vec<String>>,
    /// Ordered base tie/sort fields accumulated through this node.
    pub tie_fields: Vec<String>,
    /// Whether this node requires bag row multiplicity.
    pub requires_multiplicity: bool,
    /// Whether this node requires nullability distinctions.
    pub requires_nullability: bool,
    /// `true` when this node is a `Limit` without a deterministic `Sort` or `Group` below it.
    pub unordered_limit: bool,
}

/// Diagnostic-only result of static conservative footprint derivation (`F02` / `EF01`).
///
/// **Safe intermediate state:** Emits diagnostics and the canonical [`EvidenceFootprint`]
/// only. Holds no [`crate::AdmittedPlan`] and cannot authorize or invoke provider scans.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FootprintAnalysis {
    /// Canonical `ken.evidence-footprint/v1` record (validated with self-digest populated).
    pub footprint: EvidenceFootprint,
    /// Lowercase 64-hex SHA-256 canonical digest of `footprint`.
    pub footprint_digest: String,
    /// Normalized bound parameters retained from the `QueryIr`.
    pub parameters: BTreeMap<String, LiteralValue>,
    /// Analytical layer of the scanned relation.
    pub layer: Layer,
    /// Per-node diagnostic snapshots ordered from root (`$.root`) down to `Scan`.
    pub node_diagnostics: Vec<NodeFootprintDiagnostic>,
    /// All filter predicates located in the plan with their resolved input scopes (for `F03`).
    pub located_predicates: Vec<LocatedPredicate>,
    /// Whether the plan contains an unordered `Limit` (no `Sort` or `Group` below it).
    pub has_unordered_limit: bool,
}

/// Strictly decodes a `data-query-ir/v1` JSON string and derives its conservative static footprint.
///
/// Refuses unknown relational/expression operators, unratified statistics, malformed JSON,
/// and depth/size overruns statically before any scan can occur.
///
/// # Errors
///
/// Returns [`FootprintError`] on limit overrun, unsupported operator, invalid IR,
/// typecheck failure, or RFC 10 record validation failure.
pub fn derive_footprint_from_json(
    ir_json: &str,
    request: &FootprintRequest<'_>,
) -> Result<FootprintAnalysis, FootprintError> {
    precheck_json_bounds(ir_json, &request.limits.evidence)?;
    let raw_value = decode_strict_json(ir_json.as_bytes()).map_err(IrError::from)?;
    if let Some(root) = raw_value.get("root") {
        let mut expr_nodes = 0usize;
        inspect_json_node(root, "$.root", 1, &request.limits, &mut expr_nodes)?;
    }
    let ir = decode_query_ir_json(ir_json)?;
    derive_query_footprint(&ir, request)
}

/// Derives a conservative static [`FootprintAnalysis`] for a typed `data-query-ir/v1` [`QueryIr`].
///
/// Emits diagnostics and a validated canonical [`EvidenceFootprint`] only; cannot
/// authorize provider scans.
///
/// # Errors
///
/// Returns [`FootprintError`] on unsupported operation/operator, bound overrun,
/// profile mismatch, IR validation error, semantic typecheck error, or RFC 10
/// record validation failure.
pub fn derive_query_footprint(
    ir: &QueryIr,
    request: &FootprintRequest<'_>,
) -> Result<FootprintAnalysis, FootprintError> {
    if request.operation != OperationKind::Query {
        return Err(FootprintError::UnsupportedOperation {
            operation: request.operation,
            reason: "v1 query footprint visitor only supports OperationKind::Query",
        });
    }

    let mut expr_nodes = 0usize;
    check_node_bounds_and_ops(&ir.root, "$.root", 1, &request.limits, &mut expr_nodes)?;

    let query_ir_digest = query_ir_digest_hex(ir)?;
    validate_subject_profiles(ir, request.subject)?;
    typecheck_query_ir(ir, request.catalog)?;

    let fwd = build_forward_tree(&ir.root, "$.root", request.catalog)?;
    let root_demanded: BTreeSet<String> = fwd.columns.keys().cloned().collect();

    let mut state = BackwardState::default();
    walk_backward(&ir.root, &fwd, &root_demanded, &mut state);

    let (footprint, footprint_digest) =
        build_canonical_footprint(&query_ir_digest, &fwd.scan, &state, request)?;

    Ok(FootprintAnalysis {
        footprint,
        footprint_digest,
        parameters: normalize_parameters(&ir.parameters),
        layer: fwd.scan.layer,
        node_diagnostics: state.node_diagnostics,
        located_predicates: state.located_predicates,
        has_unordered_limit: state.limits.has_unordered,
    })
}

fn validate_subject_profiles(
    ir: &QueryIr,
    subject: &EvidenceSubject,
) -> Result<(), FootprintError> {
    if subject.numeric_profile_id != ir.numeric_profile {
        return Err(FootprintError::ProfileMismatch {
            field: "numericProfile",
            subject: subject.numeric_profile_id.clone(),
            ir: ir.numeric_profile.clone(),
        });
    }
    if subject.execution_profile != ir.execution_profile {
        return Err(FootprintError::ProfileMismatch {
            field: "executionProfile",
            subject: subject.execution_profile.clone(),
            ir: ir.execution_profile.clone(),
        });
    }
    Ok(())
}

fn normalize_parameters(params: &BTreeMap<String, LiteralValue>) -> BTreeMap<String, LiteralValue> {
    params
        .iter()
        .map(|(k, v)| {
            let norm = match v {
                LiteralValue::Binary64Finite(f) if *f == 0.0 => LiteralValue::Binary64Finite(0.0),
                other => other.clone(),
            };
            (k.clone(), norm)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Pre-decode JSON operator inspection (classifies unknown ops cleanly)
// ---------------------------------------------------------------------------

fn inspect_json_node(
    val: &Value,
    ir_path: &str,
    depth: usize,
    limits: &FootprintLimits,
    expr_nodes: &mut usize,
) -> Result<(), FootprintError> {
    if depth > limits.max_ir_node_depth {
        return Err(FootprintError::LimitExceeded {
            limit: "maxIrNodeDepth",
            ir_path: ir_path.to_owned(),
            observed: depth,
            max: limits.max_ir_node_depth,
        });
    }
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    let Some(op) = obj.get("op").and_then(Value::as_str) else {
        return Ok(());
    };

    match op {
        "scan" => Ok(()),
        "filter" => {
            if let Some(input) = obj.get("input") {
                inspect_json_node(
                    input,
                    &format!("{ir_path}.input"),
                    depth.saturating_add(1),
                    limits,
                    expr_nodes,
                )?;
            }
            if let Some(pred) = obj.get("predicate") {
                inspect_json_expr(pred, &format!("{ir_path}.predicate"), 1, limits, expr_nodes)?;
            }
            Ok(())
        }
        "group" => inspect_json_group(obj, ir_path, depth, limits, expr_nodes),
        "project" => {
            if let Some(input) = obj.get("input") {
                inspect_json_node(
                    input,
                    &format!("{ir_path}.input"),
                    depth.saturating_add(1),
                    limits,
                    expr_nodes,
                )?;
            }
            if let Some(fields) = obj.get("fields").and_then(Value::as_array) {
                for (idx, field) in fields.iter().enumerate() {
                    if let Some(expr) = field.get("expr") {
                        inspect_json_expr(
                            expr,
                            &format!("{ir_path}.fields[{idx}].expr"),
                            1,
                            limits,
                            expr_nodes,
                        )?;
                    }
                }
            }
            Ok(())
        }
        "sort" => {
            if let Some(input) = obj.get("input") {
                inspect_json_node(
                    input,
                    &format!("{ir_path}.input"),
                    depth.saturating_add(1),
                    limits,
                    expr_nodes,
                )?;
            }
            if let Some(keys) = obj.get("keys").and_then(Value::as_array) {
                for (idx, key) in keys.iter().enumerate() {
                    if let Some(expr) = key.get("expr") {
                        inspect_json_expr(
                            expr,
                            &format!("{ir_path}.keys[{idx}].expr"),
                            1,
                            limits,
                            expr_nodes,
                        )?;
                    }
                }
            }
            Ok(())
        }
        "limit" => {
            if let Some(input) = obj.get("input") {
                inspect_json_node(
                    input,
                    &format!("{ir_path}.input"),
                    depth.saturating_add(1),
                    limits,
                    expr_nodes,
                )?;
            }
            Ok(())
        }
        unknown => Err(FootprintError::UnsupportedOperator {
            ir_path: ir_path.to_owned(),
            op: unknown.to_owned(),
            reason: "operator is not part of data-query-ir/v1".to_owned(),
        }),
    }
}

fn inspect_json_group(
    obj: &serde_json::Map<String, Value>,
    ir_path: &str,
    depth: usize,
    limits: &FootprintLimits,
    expr_nodes: &mut usize,
) -> Result<(), FootprintError> {
    if let Some(input) = obj.get("input") {
        inspect_json_node(
            input,
            &format!("{ir_path}.input"),
            depth.saturating_add(1),
            limits,
            expr_nodes,
        )?;
    }
    if let Some(keys) = obj.get("keys").and_then(Value::as_array) {
        for (idx, key) in keys.iter().enumerate() {
            if let Some(expr) = key.get("expr") {
                inspect_json_expr(
                    expr,
                    &format!("{ir_path}.keys[{idx}].expr"),
                    1,
                    limits,
                    expr_nodes,
                )?;
            }
        }
    }
    if let Some(measures) = obj.get("measures").and_then(Value::as_array) {
        for (idx, measure) in measures.iter().enumerate() {
            let m_path = format!("{ir_path}.measures[{idx}]");
            if let Some(agg_op) = measure.get("op").and_then(Value::as_str)
                && !is_ratified_agg_name(agg_op)
            {
                return Err(FootprintError::UnsupportedOperator {
                    ir_path: m_path,
                    op: agg_op.to_owned(),
                    reason: "aggregate operator is not ratified in data-query-ir/v1".to_owned(),
                });
            }
            if let Some(expr) = measure.get("expr")
                && !expr.is_null()
            {
                inspect_json_expr(expr, &format!("{m_path}.expr"), 1, limits, expr_nodes)?;
            }
        }
    }
    Ok(())
}

fn inspect_json_expr(
    val: &Value,
    ir_path: &str,
    depth: usize,
    limits: &FootprintLimits,
    expr_nodes: &mut usize,
) -> Result<(), FootprintError> {
    check_expr_budget(ir_path, depth, limits, expr_nodes)?;
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    let Some(op) = obj.get("op").and_then(Value::as_str) else {
        return Ok(());
    };

    let next_depth = depth.saturating_add(1);
    match op {
        "field" | "literal" => Ok(()),
        "compare" => {
            if let Some(left) = obj.get("left") {
                inspect_json_expr(
                    left,
                    &format!("{ir_path}.left"),
                    next_depth,
                    limits,
                    expr_nodes,
                )?;
            }
            if let Some(right) = obj.get("right") {
                inspect_json_expr(
                    right,
                    &format!("{ir_path}.right"),
                    next_depth,
                    limits,
                    expr_nodes,
                )?;
            }
            Ok(())
        }
        "boolean" => {
            if let Some(args) = obj.get("args").and_then(Value::as_array) {
                for (idx, arg) in args.iter().enumerate() {
                    inspect_json_expr(
                        arg,
                        &format!("{ir_path}.args[{idx}]"),
                        next_depth,
                        limits,
                        expr_nodes,
                    )?;
                }
            }
            Ok(())
        }
        "is_null" | "like" => {
            if let Some(input) = obj.get("input") {
                inspect_json_expr(
                    input,
                    &format!("{ir_path}.input"),
                    next_depth,
                    limits,
                    expr_nodes,
                )?;
            }
            Ok(())
        }
        "in" => {
            if let Some(input) = obj.get("input") {
                inspect_json_expr(
                    input,
                    &format!("{ir_path}.input"),
                    next_depth,
                    limits,
                    expr_nodes,
                )?;
            }
            if let Some(values) = obj.get("values").and_then(Value::as_array) {
                for (idx, item) in values.iter().enumerate() {
                    inspect_json_expr(
                        item,
                        &format!("{ir_path}.values[{idx}]"),
                        next_depth,
                        limits,
                        expr_nodes,
                    )?;
                }
            }
            Ok(())
        }
        "aggregate_ref" => {
            if let Some(agg) = obj.get("agg").and_then(Value::as_str)
                && !is_ratified_agg_name(agg)
            {
                return Err(FootprintError::UnsupportedOperator {
                    ir_path: ir_path.to_owned(),
                    op: agg.to_owned(),
                    reason: "aggregate operator is not ratified in data-query-ir/v1".to_owned(),
                });
            }
            Ok(())
        }
        unknown => Err(FootprintError::UnsupportedOperator {
            ir_path: ir_path.to_owned(),
            op: unknown.to_owned(),
            reason: "expression operator is not part of data-query-ir/v1".to_owned(),
        }),
    }
}

fn is_ratified_agg_name(name: &str) -> bool {
    matches!(name, "SUM" | "COUNT" | "AVG" | "MIN" | "MAX" | "MEDIAN")
}

// ---------------------------------------------------------------------------
// Typed IR recursion/work bounds & operator capability checks
// ---------------------------------------------------------------------------

fn check_node_bounds_and_ops(
    node: &QueryNode,
    ir_path: &str,
    depth: usize,
    limits: &FootprintLimits,
    expr_nodes: &mut usize,
) -> Result<(), FootprintError> {
    if depth > limits.max_ir_node_depth {
        return Err(FootprintError::LimitExceeded {
            limit: "maxIrNodeDepth",
            ir_path: ir_path.to_owned(),
            observed: depth,
            max: limits.max_ir_node_depth,
        });
    }
    let next_depth = depth.saturating_add(1);
    let child_path = format!("{ir_path}.input");

    match node {
        QueryNode::Scan { .. } => Ok(()),
        QueryNode::Filter { input, predicate } => {
            check_expr_bounds_and_ops(
                predicate,
                &format!("{ir_path}.predicate"),
                1,
                limits,
                expr_nodes,
            )?;
            check_node_bounds_and_ops(input, &child_path, next_depth, limits, expr_nodes)
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            for (idx, key) in keys.iter().enumerate() {
                check_expr_bounds_and_ops(
                    &key.expr,
                    &format!("{ir_path}.keys[{idx}].expr"),
                    1,
                    limits,
                    expr_nodes,
                )?;
            }
            for (idx, measure) in measures.iter().enumerate() {
                let m_path = format!("{ir_path}.measures[{idx}]");
                require_ratified_aggregate(measure.op, &m_path)?;
                if let Some(expr) = &measure.expr {
                    check_expr_bounds_and_ops(
                        expr,
                        &format!("{m_path}.expr"),
                        1,
                        limits,
                        expr_nodes,
                    )?;
                }
            }
            check_node_bounds_and_ops(input, &child_path, next_depth, limits, expr_nodes)
        }
        QueryNode::Project { input, fields } => {
            for (idx, field) in fields.iter().enumerate() {
                check_expr_bounds_and_ops(
                    &field.expr,
                    &format!("{ir_path}.fields[{idx}].expr"),
                    1,
                    limits,
                    expr_nodes,
                )?;
            }
            check_node_bounds_and_ops(input, &child_path, next_depth, limits, expr_nodes)
        }
        QueryNode::Sort { input, keys } => {
            for (idx, key) in keys.iter().enumerate() {
                check_expr_bounds_and_ops(
                    &key.expr,
                    &format!("{ir_path}.keys[{idx}].expr"),
                    1,
                    limits,
                    expr_nodes,
                )?;
            }
            check_node_bounds_and_ops(input, &child_path, next_depth, limits, expr_nodes)
        }
        QueryNode::Limit { input, .. } => {
            check_node_bounds_and_ops(input, &child_path, next_depth, limits, expr_nodes)
        }
    }
}

fn check_expr_bounds_and_ops(
    expr: &Expr,
    ir_path: &str,
    depth: usize,
    limits: &FootprintLimits,
    expr_nodes: &mut usize,
) -> Result<(), FootprintError> {
    check_expr_budget(ir_path, depth, limits, expr_nodes)?;
    let next = depth.saturating_add(1);
    match expr {
        Expr::Field { .. } | Expr::Literal { .. } => Ok(()),
        Expr::Compare { left, right, .. } => {
            check_expr_bounds_and_ops(left, &format!("{ir_path}.left"), next, limits, expr_nodes)?;
            check_expr_bounds_and_ops(right, &format!("{ir_path}.right"), next, limits, expr_nodes)
        }
        Expr::Boolean { args, .. } => {
            for (idx, arg) in args.iter().enumerate() {
                check_expr_bounds_and_ops(
                    arg,
                    &format!("{ir_path}.args[{idx}]"),
                    next,
                    limits,
                    expr_nodes,
                )?;
            }
            Ok(())
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            check_expr_bounds_and_ops(input, &format!("{ir_path}.input"), next, limits, expr_nodes)
        }
        Expr::In { input, values, .. } => {
            check_expr_bounds_and_ops(
                input,
                &format!("{ir_path}.input"),
                next,
                limits,
                expr_nodes,
            )?;
            for (idx, item) in values.iter().enumerate() {
                check_expr_bounds_and_ops(
                    item,
                    &format!("{ir_path}.values[{idx}]"),
                    next,
                    limits,
                    expr_nodes,
                )?;
            }
            Ok(())
        }
        Expr::AggregateRef { agg, .. } => require_ratified_aggregate(*agg, ir_path),
    }
}

fn check_expr_budget(
    ir_path: &str,
    depth: usize,
    limits: &FootprintLimits,
    expr_nodes: &mut usize,
) -> Result<(), FootprintError> {
    if depth > limits.max_expr_depth {
        return Err(FootprintError::LimitExceeded {
            limit: "maxExprDepth",
            ir_path: ir_path.to_owned(),
            observed: depth,
            max: limits.max_expr_depth,
        });
    }
    *expr_nodes = expr_nodes.saturating_add(1);
    if *expr_nodes > limits.max_expr_nodes {
        return Err(FootprintError::LimitExceeded {
            limit: "maxExprNodes",
            ir_path: ir_path.to_owned(),
            observed: *expr_nodes,
            max: limits.max_expr_nodes,
        });
    }
    Ok(())
}

fn require_ratified_aggregate(op: AggregateOp, ir_path: &str) -> Result<(), FootprintError> {
    match op {
        AggregateOp::Sum
        | AggregateOp::Count
        | AggregateOp::Avg
        | AggregateOp::Min
        | AggregateOp::Max
        | AggregateOp::Median => Ok(()),
        other => Err(FootprintError::UnsupportedOperator {
            ir_path: ir_path.to_owned(),
            op: format!("{other:?}"),
            reason: "aggregate operator is not ratified in data-query-ir/v1".to_owned(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Pass 1 (Forward / bottom-up): schema & alias provenance tree
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ColumnInfo {
    base_fields: BTreeSet<String>,
    direct_base_field: Option<String>,
}

#[derive(Debug, Clone)]
struct ScanInfo {
    scan_ir_path: String,
    relation_name: String,
    layer: Layer,
    grain: Vec<String>,
    observed_types: BTreeMap<String, SemanticType>,
}

#[derive(Debug)]
struct ForwardNode {
    ir_path: String,
    operator: OperatorKind,
    columns: BTreeMap<String, ColumnInfo>,
    scan: ScanInfo,
    post_group: bool,
    has_deterministic_order: bool,
    child: Option<Box<Self>>,
}

fn build_forward_tree(
    node: &QueryNode,
    ir_path: &str,
    catalog: &BTreeMap<String, RelationMeta>,
) -> Result<ForwardNode, FootprintError> {
    let child_path = format!("{ir_path}.input");
    match node {
        QueryNode::Scan { relation } => build_forward_scan(relation, ir_path, catalog),
        QueryNode::Filter { input, predicate } => {
            let mut child = build_forward_tree(input, &child_path, catalog)?;
            let refs = collect_expr_refs(
                predicate,
                &format!("{ir_path}.predicate"),
                &child.columns,
                &mut child.scan,
                !child.post_group,
                child.post_group,
            )?;
            validate_refs_in_scope(&refs, &child.columns, &format!("{ir_path}.predicate"))?;
            Ok(forward_passthrough(
                ir_path,
                OperatorKind::Filter,
                child,
                None,
            ))
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => build_forward_group(input, keys, measures, ir_path, &child_path, catalog),
        QueryNode::Project { input, fields } => {
            build_forward_project(input, fields, ir_path, &child_path, catalog)
        }
        QueryNode::Sort { input, keys } => {
            let mut child = build_forward_tree(input, &child_path, catalog)?;
            for (idx, key) in keys.iter().enumerate() {
                let k_path = format!("{ir_path}.keys[{idx}].expr");
                let refs = collect_expr_refs(
                    &key.expr,
                    &k_path,
                    &child.columns,
                    &mut child.scan,
                    !child.post_group,
                    child.post_group,
                )?;
                validate_refs_in_scope(&refs, &child.columns, &k_path)?;
            }
            Ok(forward_passthrough(
                ir_path,
                OperatorKind::Sort,
                child,
                Some(true),
            ))
        }
        QueryNode::Limit { input, .. } => {
            let child = build_forward_tree(input, &child_path, catalog)?;
            Ok(forward_passthrough(
                ir_path,
                OperatorKind::Limit,
                child,
                None,
            ))
        }
    }
}

fn forward_passthrough(
    ir_path: &str,
    operator: OperatorKind,
    child: ForwardNode,
    override_order: Option<bool>,
) -> ForwardNode {
    let columns = child.columns.clone();
    let scan = child.scan.clone();
    let post_group = child.post_group;
    let has_deterministic_order = override_order.unwrap_or(child.has_deterministic_order);
    ForwardNode {
        ir_path: ir_path.to_owned(),
        operator,
        columns,
        scan,
        post_group,
        has_deterministic_order,
        child: Some(Box::new(child)),
    }
}

fn build_forward_scan(
    relation: &crate::ir::RelationRef,
    ir_path: &str,
    catalog: &BTreeMap<String, RelationMeta>,
) -> Result<ForwardNode, FootprintError> {
    let Some(meta) = catalog.get(&relation.name) else {
        return Err(FootprintError::TypeCheck(TypeCheckError::UnknownRelation {
            relation: relation.name.clone(),
        }));
    };
    if meta.grain.is_empty() {
        return Err(FootprintError::EmptyGrain {
            ir_path: ir_path.to_owned(),
            relation: relation.name.clone(),
        });
    }
    let columns = meta
        .fields
        .keys()
        .map(|field_id| {
            (
                field_id.clone(),
                ColumnInfo {
                    base_fields: BTreeSet::from([field_id.clone()]),
                    direct_base_field: Some(field_id.clone()),
                },
            )
        })
        .collect();
    Ok(ForwardNode {
        ir_path: ir_path.to_owned(),
        operator: OperatorKind::Scan,
        columns,
        scan: ScanInfo {
            scan_ir_path: ir_path.to_owned(),
            relation_name: relation.name.clone(),
            layer: relation.layer,
            grain: meta.grain.clone(),
            observed_types: BTreeMap::new(),
        },
        post_group: false,
        has_deterministic_order: false,
        child: None,
    })
}

fn build_forward_group(
    input: &QueryNode,
    keys: &[crate::ir::GroupKey],
    measures: &[crate::ir::Measure],
    ir_path: &str,
    child_path: &str,
    catalog: &BTreeMap<String, RelationMeta>,
) -> Result<ForwardNode, FootprintError> {
    let mut child = build_forward_tree(input, child_path, catalog)?;
    let mut columns = BTreeMap::new();
    for (idx, key) in keys.iter().enumerate() {
        let k_path = format!("{ir_path}.keys[{idx}].expr");
        let refs = collect_expr_refs(
            &key.expr,
            &k_path,
            &child.columns,
            &mut child.scan,
            !child.post_group,
            child.post_group,
        )?;
        let base_fields = resolve_refs_checked(&refs, &child.columns, &k_path)?;
        columns.insert(
            key.alias.clone(),
            ColumnInfo {
                base_fields,
                direct_base_field: None,
            },
        );
    }
    for (idx, measure) in measures.iter().enumerate() {
        let base_fields = if let Some(expr) = &measure.expr {
            let m_path = format!("{ir_path}.measures[{idx}].expr");
            let refs = collect_expr_refs(
                expr,
                &m_path,
                &child.columns,
                &mut child.scan,
                !child.post_group,
                child.post_group,
            )?;
            resolve_refs_checked(&refs, &child.columns, &m_path)?
        } else {
            BTreeSet::new()
        };
        columns.insert(
            measure.alias.clone(),
            ColumnInfo {
                base_fields,
                direct_base_field: None,
            },
        );
    }
    let scan = child.scan.clone();
    Ok(ForwardNode {
        ir_path: ir_path.to_owned(),
        operator: OperatorKind::Group,
        columns,
        scan,
        post_group: true,
        has_deterministic_order: true,
        child: Some(Box::new(child)),
    })
}

fn build_forward_project(
    input: &QueryNode,
    fields: &[crate::ir::ProjectedField],
    ir_path: &str,
    child_path: &str,
    catalog: &BTreeMap<String, RelationMeta>,
) -> Result<ForwardNode, FootprintError> {
    let mut child = build_forward_tree(input, child_path, catalog)?;
    let mut columns = BTreeMap::new();
    for (idx, field) in fields.iter().enumerate() {
        let f_path = format!("{ir_path}.fields[{idx}].expr");
        let refs = collect_expr_refs(
            &field.expr,
            &f_path,
            &child.columns,
            &mut child.scan,
            !child.post_group,
            child.post_group,
        )?;
        let base_fields = resolve_refs_checked(&refs, &child.columns, &f_path)?;
        let direct_base_field = match &field.expr {
            Expr::Field { field_id, .. } if !child.post_group => child
                .columns
                .get(field_id)
                .and_then(|info| info.direct_base_field.clone()),
            _ => None,
        };
        columns.insert(
            field.alias.clone(),
            ColumnInfo {
                base_fields,
                direct_base_field,
            },
        );
    }
    let scan = child.scan.clone();
    let post_group = child.post_group;
    let has_deterministic_order = child.has_deterministic_order;
    Ok(ForwardNode {
        ir_path: ir_path.to_owned(),
        operator: OperatorKind::Project,
        columns,
        scan,
        post_group,
        has_deterministic_order,
        child: Some(Box::new(child)),
    })
}

fn validate_refs_in_scope(
    refs: &[String],
    columns: &BTreeMap<String, ColumnInfo>,
    ir_path: &str,
) -> Result<(), FootprintError> {
    for name in refs {
        if !columns.contains_key(name) {
            return Err(FootprintError::UnknownField {
                ir_path: ir_path.to_owned(),
                name: name.clone(),
            });
        }
    }
    Ok(())
}

fn resolve_refs_checked(
    refs: &[String],
    columns: &BTreeMap<String, ColumnInfo>,
    ir_path: &str,
) -> Result<BTreeSet<String>, FootprintError> {
    let mut base = BTreeSet::new();
    for name in refs {
        let Some(info) = columns.get(name) else {
            return Err(FootprintError::UnknownField {
                ir_path: ir_path.to_owned(),
                name: name.clone(),
            });
        };
        base.extend(info.base_fields.iter().cloned());
    }
    Ok(base)
}

struct ExprRefContext<'a> {
    ir_path: &'a str,
    columns: &'a BTreeMap<String, ColumnInfo>,
    scan: &'a mut ScanInfo,
    record_base_types: bool,
    allow_agg_ref: bool,
}

fn collect_expr_refs(
    expr: &Expr,
    ir_path: &str,
    columns: &BTreeMap<String, ColumnInfo>,
    scan: &mut ScanInfo,
    record_base_types: bool,
    allow_agg_ref: bool,
) -> Result<Vec<String>, FootprintError> {
    let mut out = Vec::new();
    let mut ctx = ExprRefContext {
        ir_path,
        columns,
        scan,
        record_base_types,
        allow_agg_ref,
    };
    collect_expr_refs_inner(expr, &mut ctx, &mut out)?;
    Ok(out)
}

fn collect_expr_refs_inner(
    expr: &Expr,
    ctx: &mut ExprRefContext<'_>,
    out: &mut Vec<String>,
) -> Result<(), FootprintError> {
    match expr {
        Expr::Field {
            field_id,
            semantic_type,
        } => {
            if ctx.record_base_types
                && *semantic_type != SemanticType::Null
                && let Some(base_field) = ctx
                    .columns
                    .get(field_id)
                    .and_then(|info| info.direct_base_field.as_deref())
            {
                // Prefer non-String explicit types when SQL frontend uses String as placeholder.
                ctx.scan
                    .observed_types
                    .entry(base_field.to_owned())
                    .and_modify(|existing| {
                        if *existing == SemanticType::String
                            && *semantic_type != SemanticType::String
                        {
                            *existing = *semantic_type;
                        }
                    })
                    .or_insert(*semantic_type);
            }
            out.push(field_id.clone());
            Ok(())
        }
        Expr::AggregateRef { alias, .. } => {
            if !ctx.allow_agg_ref {
                return Err(FootprintError::UnsupportedOperator {
                    ir_path: ctx.ir_path.to_owned(),
                    op: "aggregate_ref".to_owned(),
                    reason: "aggregate_ref is only valid above a Group operator".to_owned(),
                });
            }
            out.push(alias.clone());
            Ok(())
        }
        Expr::Literal { .. } => Ok(()),
        Expr::Compare { left, right, .. } => {
            collect_expr_refs_inner(left, ctx, out)?;
            collect_expr_refs_inner(right, ctx, out)
        }
        Expr::Boolean { args, .. } => {
            for arg in args {
                collect_expr_refs_inner(arg, ctx, out)?;
            }
            Ok(())
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            collect_expr_refs_inner(input, ctx, out)
        }
        Expr::In { input, values, .. } => {
            collect_expr_refs_inner(input, ctx, out)?;
            for item in values {
                collect_expr_refs_inner(item, ctx, out)?;
            }
            Ok(())
        }
    }
}

fn collect_expr_refs_readonly(expr: &Expr) -> Vec<String> {
    let mut out = Vec::new();
    collect_expr_refs_readonly_inner(expr, &mut out);
    out
}

fn collect_expr_refs_readonly_inner(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Field { field_id, .. } => out.push(field_id.clone()),
        Expr::AggregateRef { alias, .. } => out.push(alias.clone()),
        Expr::Literal { .. } => {}
        Expr::Compare { left, right, .. } => {
            collect_expr_refs_readonly_inner(left, out);
            collect_expr_refs_readonly_inner(right, out);
        }
        Expr::Boolean { args, .. } => {
            for arg in args {
                collect_expr_refs_readonly_inner(arg, out);
            }
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            collect_expr_refs_readonly_inner(input, out);
        }
        Expr::In { input, values, .. } => {
            collect_expr_refs_readonly_inner(input, out);
            for item in values {
                collect_expr_refs_readonly_inner(item, out);
            }
        }
    }
}

fn expr_uses_null_semantics(expr: &Expr) -> bool {
    match expr {
        Expr::Field { .. } | Expr::Literal { .. } | Expr::AggregateRef { .. } => false,
        Expr::IsNull { .. } | Expr::Compare { .. } | Expr::In { .. } | Expr::Like { .. } => true,
        Expr::Boolean { args, .. } => args.iter().any(expr_uses_null_semantics),
    }
}

// ---------------------------------------------------------------------------
// Pass 2 (Backward / top-down): conservative read, tie-input & qualifier walk
// ---------------------------------------------------------------------------

#[derive(Default)]
struct LimitObservations {
    has_unordered: bool,
    has_ordered: bool,
}

#[derive(Default)]
struct BackwardState {
    node_diagnostics: Vec<NodeFootprintDiagnostic>,
    located_predicates: Vec<LocatedPredicate>,
    tie_fields: Vec<String>,
    tie_field_set: BTreeSet<String>,
    group_order_fallback_fields: Vec<String>,
    requires_multiplicity: bool,
    requires_nullability: bool,
    limits: LimitObservations,
    final_base_fields: BTreeSet<String>,
}

impl BackwardState {
    fn push_tie_field(&mut self, field_id: &str) {
        if self.tie_field_set.insert(field_id.to_owned()) {
            self.tie_fields.push(field_id.to_owned());
        }
    }
}

fn walk_backward(
    node: &QueryNode,
    fwd: &ForwardNode,
    demanded_outputs: &BTreeSet<String>,
    state: &mut BackwardState,
) {
    match node {
        QueryNode::Scan { .. } => walk_scan(fwd, demanded_outputs, state),
        QueryNode::Filter { input, predicate } => {
            walk_filter(input, predicate, fwd, demanded_outputs, state);
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => walk_group(input, keys, measures, fwd, demanded_outputs, state),
        QueryNode::Project { input, fields } => {
            walk_project(input, fields, fwd, demanded_outputs, state);
        }
        QueryNode::Sort { input, keys } => walk_sort(input, keys, fwd, demanded_outputs, state),
        QueryNode::Limit { input, .. } => walk_limit(input, fwd, demanded_outputs, state),
    }
}

fn walk_scan(fwd: &ForwardNode, demanded_outputs: &BTreeSet<String>, state: &mut BackwardState) {
    let grain_set: BTreeSet<String> = fwd.scan.grain.iter().cloned().collect();
    let mut propagated = demanded_outputs.clone();
    propagated.extend(grain_set.iter().cloned());

    state.final_base_fields.clone_from(&propagated);
    push_node_diagnostic(
        fwd,
        demanded_outputs,
        &grain_set,
        &propagated,
        &propagated,
        false,
        false,
        false,
        state,
    );
}

fn walk_filter(
    input: &QueryNode,
    predicate: &Expr,
    fwd: &ForwardNode,
    demanded_outputs: &BTreeSet<String>,
    state: &mut BackwardState,
) {
    let Some(child_fwd) = fwd.child.as_deref() else {
        return;
    };
    let pred_refs: BTreeSet<String> = collect_expr_refs_readonly(predicate).into_iter().collect();
    let pred_base = resolve_set_to_base(&pred_refs, &child_fwd.columns);

    let mut scope_alias_provenance = BTreeMap::new();
    for name in &pred_refs {
        if let Some(info) = child_fwd.columns.get(name) {
            scope_alias_provenance.insert(name.clone(), info.base_fields.clone());
        }
    }

    state.located_predicates.push(LocatedPredicate {
        ir_path: fwd.ir_path.clone(),
        predicate_ir_path: format!("{}.predicate", fwd.ir_path),
        scan_ir_path: fwd.scan.scan_ir_path.clone(),
        relation: fwd.scan.relation_name.clone(),
        layer: fwd.scan.layer,
        post_group: fwd.post_group,
        predicate: predicate.clone(),
        referenced_scope_fields: pred_refs.clone(),
        resolved_base_fields: pred_base,
        scope_alias_provenance,
    });

    state.requires_nullability = true;
    let mut propagated = demanded_outputs.clone();
    propagated.extend(pred_refs.iter().cloned());
    let resolved_base = resolve_set_to_base(&propagated, &child_fwd.columns);

    push_node_diagnostic(
        fwd,
        demanded_outputs,
        &pred_refs,
        &propagated,
        &resolved_base,
        false,
        true,
        false,
        state,
    );
    walk_backward(input, child_fwd, &propagated, state);
}

fn walk_group(
    input: &QueryNode,
    keys: &[crate::ir::GroupKey],
    measures: &[crate::ir::Measure],
    fwd: &ForwardNode,
    demanded_outputs: &BTreeSet<String>,
    state: &mut BackwardState,
) {
    let Some(child_fwd) = fwd.child.as_deref() else {
        return;
    };
    let mut local_inputs = BTreeSet::new();
    let mut node_mult = false;
    let mut node_null = !keys.is_empty();

    for key in keys {
        let refs = collect_expr_refs_readonly(&key.expr);
        for r in &refs {
            if let Some(info) = child_fwd.columns.get(r) {
                for b in &info.base_fields {
                    if !state.group_order_fallback_fields.contains(b) {
                        state.group_order_fallback_fields.push(b.clone());
                    }
                }
            }
        }
        local_inputs.extend(refs);
    }

    for measure in measures {
        match measure.op {
            AggregateOp::Count => {
                node_mult = true;
                if let Some(expr) = &measure.expr {
                    node_null = true;
                    local_inputs.extend(collect_expr_refs_readonly(expr));
                }
            }
            AggregateOp::Sum | AggregateOp::Avg | AggregateOp::Median => {
                node_mult = true;
                node_null = true;
                if let Some(expr) = &measure.expr {
                    local_inputs.extend(collect_expr_refs_readonly(expr));
                }
            }
            AggregateOp::Min | AggregateOp::Max => {
                node_null = true;
                if let Some(expr) = &measure.expr {
                    local_inputs.extend(collect_expr_refs_readonly(expr));
                }
            }
            _ => {}
        }
    }

    state.requires_multiplicity |= node_mult;
    state.requires_nullability |= node_null;

    let resolved_base = resolve_set_to_base(&local_inputs, &child_fwd.columns);
    push_node_diagnostic(
        fwd,
        demanded_outputs,
        &local_inputs,
        &local_inputs,
        &resolved_base,
        node_mult,
        node_null,
        false,
        state,
    );
    walk_backward(input, child_fwd, &local_inputs, state);
}

fn walk_project(
    input: &QueryNode,
    fields: &[crate::ir::ProjectedField],
    fwd: &ForwardNode,
    demanded_outputs: &BTreeSet<String>,
    state: &mut BackwardState,
) {
    let Some(child_fwd) = fwd.child.as_deref() else {
        return;
    };
    let mut local_inputs = BTreeSet::new();
    let mut node_null = false;

    // `ken-exec` evaluates every projected field unconditionally with no dead-column
    // pruning, so retain operands and nullability from every field in `fields`.
    for field in fields {
        if expr_uses_null_semantics(&field.expr) {
            node_null = true;
        }
        local_inputs.extend(collect_expr_refs_readonly(&field.expr));
    }

    state.requires_nullability |= node_null;
    let resolved_base = resolve_set_to_base(&local_inputs, &child_fwd.columns);

    push_node_diagnostic(
        fwd,
        demanded_outputs,
        &local_inputs,
        &local_inputs,
        &resolved_base,
        false,
        node_null,
        false,
        state,
    );
    walk_backward(input, child_fwd, &local_inputs, state);
}

fn walk_sort(
    input: &QueryNode,
    keys: &[crate::ir::SortKey],
    fwd: &ForwardNode,
    demanded_outputs: &BTreeSet<String>,
    state: &mut BackwardState,
) {
    let Some(child_fwd) = fwd.child.as_deref() else {
        return;
    };
    state.requires_nullability = true;
    let mut local_inputs = BTreeSet::new();

    // 1. Explicit SortKey expressions in declared priority order.
    for key in keys {
        let ordered_refs = collect_expr_refs_readonly(&key.expr);
        for name in ordered_refs {
            if let Some(info) = child_fwd.columns.get(&name) {
                for base in &info.base_fields {
                    state.push_tie_field(base);
                }
            }
            local_inputs.insert(name);
        }
    }

    // 2. Executor canonical tie-breaker (`Row::canonical_tie_key`) reads every column
    // present in Sort's input row in deterministic UTF-8 column-name (`BTreeMap`) order.
    for (col_name, info) in &child_fwd.columns {
        local_inputs.insert(col_name.clone());
        for base in &info.base_fields {
            state.push_tie_field(base);
        }
    }

    let mut propagated = demanded_outputs.clone();
    propagated.extend(local_inputs.iter().cloned());
    let resolved_base = resolve_set_to_base(&propagated, &child_fwd.columns);

    push_node_diagnostic(
        fwd,
        demanded_outputs,
        &local_inputs,
        &propagated,
        &resolved_base,
        false,
        true,
        false,
        state,
    );
    walk_backward(input, child_fwd, &propagated, state);
}

fn walk_limit(
    input: &QueryNode,
    fwd: &ForwardNode,
    demanded_outputs: &BTreeSet<String>,
    state: &mut BackwardState,
) {
    let Some(child_fwd) = fwd.child.as_deref() else {
        return;
    };
    state.requires_multiplicity = true;
    let unordered = !child_fwd.has_deterministic_order;
    let propagated = if unordered {
        state.limits.has_unordered = true;
        child_fwd.columns.keys().cloned().collect()
    } else {
        state.limits.has_ordered = true;
        demanded_outputs.clone()
    };
    let local_inputs = if unordered {
        propagated.clone()
    } else {
        BTreeSet::new()
    };
    let resolved_base = resolve_set_to_base(&propagated, &child_fwd.columns);

    push_node_diagnostic(
        fwd,
        demanded_outputs,
        &local_inputs,
        &propagated,
        &resolved_base,
        true,
        false,
        unordered,
        state,
    );
    walk_backward(input, child_fwd, &propagated, state);
}

fn resolve_set_to_base(
    scope_cols: &BTreeSet<String>,
    columns: &BTreeMap<String, ColumnInfo>,
) -> BTreeSet<String> {
    let mut base = BTreeSet::new();
    for col in scope_cols {
        if let Some(info) = columns.get(col) {
            base.extend(info.base_fields.iter().cloned());
        }
    }
    base
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal diagnostic snapshot builder maps one-to-one to NodeFootprintDiagnostic fields"
)]
fn push_node_diagnostic(
    fwd: &ForwardNode,
    demanded_outputs: &BTreeSet<String>,
    local_inputs: &BTreeSet<String>,
    propagated: &BTreeSet<String>,
    resolved_base: &BTreeSet<String>,
    requires_multiplicity: bool,
    requires_nullability: bool,
    unordered_limit: bool,
    state: &mut BackwardState,
) {
    let alias_provenance = fwd
        .columns
        .iter()
        .map(|(k, v)| (k.clone(), v.base_fields.iter().cloned().collect()))
        .collect();

    state.node_diagnostics.push(NodeFootprintDiagnostic {
        ir_path: fwd.ir_path.clone(),
        operator: fwd.operator,
        output_columns: fwd.columns.keys().cloned().collect(),
        demanded_output_columns: demanded_outputs.iter().cloned().collect(),
        local_input_columns: local_inputs.iter().cloned().collect(),
        propagated_input_columns: propagated.iter().cloned().collect(),
        resolved_base_fields: resolved_base.iter().cloned().collect(),
        alias_provenance,
        tie_fields: state.tie_fields.clone(),
        requires_multiplicity,
        requires_nullability,
        unordered_limit,
    });
}

// ---------------------------------------------------------------------------
// Canonical RFC 10 EvidenceFootprint assembly
// ---------------------------------------------------------------------------

fn build_canonical_footprint(
    query_ir_digest: &str,
    scan: &ScanInfo,
    state: &BackwardState,
    request: &FootprintRequest<'_>,
) -> Result<(EvidenceFootprint, String), FootprintError> {
    let observations = canonicalize_requested_observations(&request.requested_observations)?;
    let (req, strategy, alt_id) = build_scan_requirement(scan, state, &observations, request)?;
    let req_id = req.id.clone();

    let mut footprint = EvidenceFootprint {
        format: EVIDENCE_FOOTPRINT_DOMAIN.to_owned(),
        operation: request.operation,
        requested_observations: observations,
        subjects: vec![request.subject.clone()],
        query_ir_digest: query_ir_digest.to_owned(),
        rule_set_version: DEFAULT_EVIDENCE_RULESET_VERSION.to_owned(),
        scenario_digest: None,
        requirements: vec![req],
        alternatives: vec![PlanAlternative {
            alternative_id: alt_id.to_owned(),
            strategy,
            requirement_ids: vec![req_id],
        }],
        footprint_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };

    let digest = footprint_digest_hex(&footprint)?;
    footprint.footprint_digest = Some(digest.clone());
    validate_evidence_footprint(&footprint, &request.limits.evidence)?;

    Ok((footprint, digest))
}

fn canonicalize_requested_observations(
    requested: &[ObservationKind],
) -> Result<Vec<ObservationKind>, FootprintError> {
    if requested.is_empty() {
        return Err(FootprintError::Evidence(EvidenceError::EmptyIdentifier {
            context: "$.requestedObservations".to_owned(),
        }));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(requested.len());
    for &obs in requested {
        if !seen.insert(obs.as_wire_str()) {
            return Err(FootprintError::Evidence(EvidenceError::DuplicateId {
                kind: "observation",
                id: obs.as_wire_str().to_owned(),
                context: "$.requestedObservations".to_owned(),
            }));
        }
        out.push(obs);
    }
    out.sort_by(|a, b| a.as_wire_str().as_bytes().cmp(b.as_wire_str().as_bytes()));
    Ok(out)
}

fn build_scan_requirement(
    scan: &ScanInfo,
    state: &BackwardState,
    observations: &[ObservationKind],
    request: &FootprintRequest<'_>,
) -> Result<(EvidenceRequirement, PlanStrategy, &'static str), FootprintError> {
    let Some(rel_meta) = request.catalog.get(&scan.relation_name) else {
        return Err(FootprintError::TypeCheck(TypeCheckError::UnknownRelation {
            relation: scan.relation_name.clone(),
        }));
    };

    let has_row_multiplicity = observations.contains(&ObservationKind::RowMultiplicity);
    let has_row_order = observations.contains(&ObservationKind::RowOrder);
    let has_lineage = observations.contains(&ObservationKind::Lineage)
        || observations.contains(&ObservationKind::PerGrainExplanation);
    let has_resolution_history = observations.contains(&ObservationKind::ResolutionHistory);

    let mut tie_fields = state.tie_fields.clone();
    if (has_row_order || state.limits.has_ordered) && tie_fields.is_empty() {
        tie_fields.clone_from(&state.group_order_fallback_fields);
    }

    let typed_fields = build_typed_field_refs(scan, rel_meta, state, &request.field_types)?;
    let (kind, strategy, alt_id) = if has_resolution_history {
        (
            CompletenessKind::ResolutionHistory,
            PlanStrategy::SourceReplay,
            "alt-source-replay",
        )
    } else {
        (
            CompletenessKind::CompleteRelation,
            PlanStrategy::FullScan,
            "alt-full-scan",
        )
    };

    let mut req = EvidenceRequirement {
        format: EVIDENCE_REQUIREMENT_DOMAIN.to_owned(),
        id: String::new(),
        ir_path: scan.scan_ir_path.clone(),
        kind,
        relation: scan.relation_name.clone(),
        layer: scan.layer,
        grain: scan.grain.clone(),
        fields: typed_fields,
        domain: PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        },
        qualifiers: RequirementQualifiers {
            requires_multiplicity: state.requires_multiplicity || has_row_multiplicity,
            requires_nullability: state.requires_nullability,
            requires_lineage: has_lineage,
            requires_resolution_history: has_resolution_history,
            tie_fields,
        },
        signatures: Vec::new(),
        metadata: None,
    };
    req.id = derive_requirement_id(&req)?;
    Ok((req, strategy, alt_id))
}

fn build_typed_field_refs(
    scan: &ScanInfo,
    rel_meta: &RelationMeta,
    state: &BackwardState,
    overrides: &BTreeMap<(String, String), SemanticType>,
) -> Result<Vec<TypedFieldRef>, FootprintError> {
    let mut typed_fields = Vec::with_capacity(state.final_base_fields.len());
    for field_id in &state.final_base_fields {
        let Some(meta) = rel_meta.fields.get(field_id) else {
            return Err(FootprintError::UnknownField {
                ir_path: scan.scan_ir_path.clone(),
                name: field_id.clone(),
            });
        };
        let semantic_type = resolve_semantic_type(
            &scan.relation_name,
            meta,
            scan.observed_types.get(field_id).copied(),
            overrides,
        );
        typed_fields.push(TypedFieldRef {
            field_id: field_id.clone(),
            semantic_type,
            unit: Some(meta.unit.clone()),
            currency: meta.currency.clone(),
            temporal_role: meta.temporal_role,
        });
    }
    Ok(typed_fields)
}

fn resolve_semantic_type(
    relation: &str,
    meta: &FieldMeta,
    observed: Option<SemanticType>,
    overrides: &BTreeMap<(String, String), SemanticType>,
) -> SemanticType {
    if let Some(&explicit) = overrides.get(&(relation.to_owned(), meta.field_id.clone())) {
        return explicit;
    }
    if meta.law == MeasureLaw::Ratio {
        return SemanticType::ExactRational;
    }
    if meta.unit == "timestamp" {
        return SemanticType::Timestamp;
    }
    if meta.law == MeasureLaw::Sum || meta.unit == "count" {
        return match observed {
            Some(SemanticType::Binary64Finite) => SemanticType::Binary64Finite,
            Some(SemanticType::ExactRational) => SemanticType::ExactRational,
            _ => SemanticType::ExactInt,
        };
    }
    observed.unwrap_or(SemanticType::String)
}
