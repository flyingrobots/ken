//! Predicate normalization solver computing safe scan demand domains and disjoint cells (`F03`).
//!
//! This module owns walking located `Filter` predicates in a validated `data-query-ir/v1` plan,
//! normalizing supported conjunctions of typed equality, bounded finite key sets, half-open
//! intervals, and separate `NULL` constraints on each scan's typed axes, widening unrecognized
//! or over-budget constraints conservatively while retaining every residual predicate for
//! execution, and emitting canonical [`EvidenceFootprint`] alternatives (`PartitionedCoverage`
//! preferred, `FullScan` fallback).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::domain::algebra::{
    AxisDomain, AxisSpec, DomainBudget, DomainConflict, DomainSatisfiability, IntervalBound,
    NonNullDomain, TypedInterval, evaluate_population_domain,
};
use crate::domain::error::DomainError;
use crate::domain::order::{LiteralConversionFailure, literal_to_canonical_value};
use crate::evidence::{
    CanonicalValue, CompletenessKind, DEFAULT_EVIDENCE_RULESET_VERSION, EVIDENCE_FOOTPRINT_DOMAIN,
    EVIDENCE_REQUIREMENT_DOMAIN, EvidenceFootprint, EvidenceRequirement, FieldEquality,
    FieldInterval, FieldKeySet, FieldNullConstraint, NullConstraintKind, ObservationKind,
    PlanAlternative, PlanStrategy, PopulationDomain, RequirementQualifiers, TypedFieldRef,
    derive_requirement_id, footprint_digest_hex, validate_evidence_footprint,
};
use crate::footprint::{
    FootprintAnalysis, FootprintRequest, derive_footprint_from_json, derive_query_footprint,
};
use crate::ir::{
    BooleanOp, CompareOp, Expr, Layer, LiteralValue, QueryIr, QueryNode, SemanticType,
    decode_query_ir_json,
};
use crate::typecheck::{FieldMeta, MeasureLaw, RelationMeta, TemporalRole};

/// Typed reason a predicate or bound was widened instead of narrowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum WideningReason {
    /// `LIKE` / `ILIKE` / `NOT LIKE` cannot be safely narrowed to a range or finite set.
    UnsupportedLike {
        /// Referenced field identifier when the `LIKE` operand was a direct column.
        field_id: Option<String>,
    },
    /// `OR` disjunction is outside the first-solver conjunction fragment.
    UnsupportedDisjunction,
    /// `NOT` negation is outside the first-solver conjunction fragment.
    UnsupportedNegation,
    /// `!=` inequality leaves a non-contiguous complement outside single-interval narrowing.
    UnsupportedInequality {
        /// Field constrained by `!=`.
        field_id: String,
    },
    /// `NOT IN (...)` complement is outside positive key-set narrowing.
    UnsupportedNegatedIn {
        /// Field constrained by `NOT IN`.
        field_id: Option<String>,
    },
    /// Predicates mixed `EVENT_TIME` and `OBSERVATION_TIME` value constraints.
    MixedTemporalBasis {
        /// First temporal field identifier.
        first_field: String,
        /// First temporal role.
        first_role: TemporalRole,
        /// Conflicting temporal field identifier.
        second_field: String,
        /// Conflicting temporal role.
        second_role: TemporalRole,
    },
    /// Filter sits above `Group` and must not be pushed down without a proven rule.
    PostGroupPredicate,
    /// Filter sits above `Limit` and must not be pushed below `Limit`.
    PostLimitPredicate,
    /// Filter references a computed `Project` alias rather than a pure base column rename.
    ComputedAliasOperand {
        /// Scope alias name that could not be mapped 1-to-1 to a base column.
        alias: String,
    },
    /// Predicate compares two fields rather than a field against a constant literal.
    CrossFieldPredicate,
    /// Predicate operand is not a constant literal value.
    NonLiteralOperand,
    /// Strict lower bound (`>`) on a dense axis relaxed to inclusive (`>=`) half-open bound.
    StrictBoundRelaxedToHalfOpen {
        /// Field whose strict lower bound was relaxed.
        field_id: String,
    },
    /// Closed upper bound (`<=`) on a dense or max-boundary axis widened to unbounded upper.
    ClosedUpperBoundWidened {
        /// Field whose closed upper bound was widened.
        field_id: String,
    },
    /// Literal bound could not be represented canonically without loss.
    UnrepresentableBound {
        /// Field identifier when known.
        field_id: Option<String>,
        /// Diagnostic detail.
        detail: String,
    },
    /// Literal type disagreed with the field's resolved semantic type.
    TypeMismatch {
        /// Field identifier.
        field_id: String,
        /// Expected semantic type.
        expected: SemanticType,
        /// Observed literal kind.
        found: String,
    },
    /// Explicit [`DomainBudget`] cap was reached; remaining constraints widened conservatively.
    BudgetExceeded {
        /// Budget dimension name.
        limit: String,
        /// Observed count.
        observed: usize,
        /// Configured cap.
        max: usize,
    },
    /// Cartesian product of finite key sets exceeded `max_cells`; some key sets stayed unsplit.
    CellSplitBudgetExceeded {
        /// Full Cartesian product cell count.
        required_cells: usize,
        /// Effective maximum disjoint cell cap.
        max_cells: usize,
    },
}

/// Ordered record of a widening decision taken during normalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WideningEvent {
    /// IR path of the filter or expression that triggered widening.
    pub ir_path: String,
    /// Typed widening reason.
    pub reason: WideningReason,
}

/// Filter predicate retained for execution after coverage discharge.
///
/// Widened predicates remain in `residual_predicates` so execution never accidentally
/// treats a widened predicate as `TRUE` for every row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResidualPredicate {
    /// IR path of the enclosing `Filter` node.
    pub ir_path: String,
    /// IR path of the predicate expression.
    pub predicate_ir_path: String,
    /// `true` when this filter sits above `Group`.
    pub post_group: bool,
    /// `true` when this filter sits above `Limit`.
    pub post_limit: bool,
    /// `true` when one or more conjuncts of this predicate were widened.
    pub widened: bool,
    /// Original typed predicate expression to evaluate at execution time.
    pub predicate: Expr,
}

/// One normalized, mutually disjoint coverage demand cell for a scan (`F03` -> `F06`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DemandCell {
    /// Stable deterministic cell identifier (e.g. `"cell-0000"`).
    pub cell_id: String,
    /// RFC 10 completeness requirement kind for this cell.
    pub kind: CompletenessKind,
    /// Canonical population domain of this cell.
    pub domain: PopulationDomain,
    /// Canonical `ken.evidence-requirement/v1` record derived for this cell.
    pub requirement: EvidenceRequirement,
}

/// Safe normalized population demand computed for a single `Scan` node (`F03`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDemand {
    /// IR path of the target `Scan` node.
    pub scan_ir_path: String,
    /// Catalog relation name.
    pub relation: String,
    /// Analytical layer of the scan.
    pub layer: Layer,
    /// Ordered grain dimensions of the scanned relation.
    pub grain: Vec<String>,
    /// Canonical typed field references required by the query.
    pub fields: Vec<TypedFieldRef>,
    /// Semantic qualifiers inherited from F02 static footprint derivation.
    pub qualifiers: RequirementQualifiers,
    /// Per-attribute internal constraints (sorted by UTF-8 `field_id`).
    pub axes: BTreeMap<String, AxisDomain>,
    /// Static satisfiability status (`Satisfiable` vs provably `Unsatisfiable`).
    pub satisfiability: DomainSatisfiability,
    /// Merged canonical RFC 10 [`PopulationDomain`] for the scan.
    pub domain: PopulationDomain,
    /// Mutually disjoint normalized demand cells (empty when `Unsatisfiable`).
    pub cells: Vec<DemandCell>,
    /// `true` when any predicate or bound had to be widened.
    pub widened: bool,
    /// Ordered widening events (first entry is the first widening reason).
    pub widening_reasons: Vec<WideningEvent>,
    /// Filter predicates retained for execution so widened predicates are never dropped.
    pub residual_predicates: Vec<ResidualPredicate>,
    /// Cumulative normalization work steps consumed against [`DomainBudget::max_work_steps`].
    pub work_steps_used: usize,
}

impl ScanDemand {
    /// Returns the first recorded [`WideningEvent`], if any widening occurred.
    #[must_use]
    pub fn first_widening_reason(&self) -> Option<&WideningEvent> {
        self.widening_reasons.first()
    }

    /// Tests whether a typed candidate row lies inside this scan's normalized demand.
    ///
    /// Returns `false` for every row when `satisfiability` is `Unsatisfiable`, and
    /// evaluates the canonical [`PopulationDomain`] otherwise.
    #[must_use]
    pub fn contains_row(&self, row: &BTreeMap<String, CanonicalValue>) -> bool {
        if matches!(
            self.satisfiability,
            DomainSatisfiability::Unsatisfiable { .. }
        ) {
            return false;
        }
        evaluate_population_domain(row, &self.domain)
    }
}

/// Complete F03 normalization result combining F02 static analysis, safe [`ScanDemand`],
/// and a validated canonical [`EvidenceFootprint`] carrying preferred and fallback alternatives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainNormalization {
    /// Underlying F02 static footprint analysis.
    pub analysis: FootprintAnalysis,
    /// Safe normalized scan demand and disjoint cells.
    pub scan_demand: ScanDemand,
    /// Canonical `ken.evidence-footprint/v1` record with normalized cell requirements
    /// (`PartitionedCoverage` preferred when narrowed, `FullScan` fallback always retained).
    pub footprint: EvidenceFootprint,
    /// Lowercase 64-hex SHA-256 canonical digest of `footprint`.
    pub footprint_digest: String,
}

/// Strictly decodes a `data-query-ir/v1` JSON document and normalizes its scan demand domain.
///
/// # Errors
///
/// Returns [`DomainError`] if F02 validation, domain algebra, or RFC 10 record validation fails.
pub fn solve_demand_from_json(
    ir_json: &str,
    request: &FootprintRequest<'_>,
    budget: &DomainBudget,
) -> Result<DomainNormalization, DomainError> {
    let analysis = derive_footprint_from_json(ir_json, request)?;
    let ir = decode_query_ir_json(ir_json).map_err(crate::footprint::FootprintError::from)?;
    normalize_with_analysis(&ir, analysis, request, budget)
}

/// Derives the F02 static footprint and computes the F03 safe scan demand for `ir`.
///
/// # Errors
///
/// Returns [`DomainError`] if F02 static derivation, typecheck, or RFC 10 validation fails.
pub fn solve_query_demand(
    ir: &QueryIr,
    request: &FootprintRequest<'_>,
    budget: &DomainBudget,
) -> Result<DomainNormalization, DomainError> {
    let analysis = derive_query_footprint(ir, request)?;
    normalize_with_analysis(ir, analysis, request, budget)
}

// ---------------------------------------------------------------------------
// Filter scope extraction (tracks post_group, post_limit, and pure renames)
// ---------------------------------------------------------------------------

struct FilterContext {
    ir_path: String,
    predicate_ir_path: String,
    post_group: bool,
    post_limit: bool,
    rename_map: BTreeMap<String, Option<String>>,
    predicate: Expr,
}

struct ScopeSummary {
    post_group: bool,
    post_limit: bool,
    rename_map: BTreeMap<String, Option<String>>,
}

fn collect_filter_contexts(
    node: &QueryNode,
    ir_path: &str,
    rel_meta: &RelationMeta,
    out: &mut Vec<FilterContext>,
) -> ScopeSummary {
    let child_path = format!("{ir_path}.input");
    match node {
        QueryNode::Scan { .. } => {
            let rename_map = rel_meta
                .fields
                .keys()
                .map(|k| (k.clone(), Some(k.clone())))
                .collect();
            ScopeSummary {
                post_group: false,
                post_limit: false,
                rename_map,
            }
        }
        QueryNode::Filter { input, predicate } => {
            let child = collect_filter_contexts(input, &child_path, rel_meta, out);
            out.push(FilterContext {
                ir_path: ir_path.to_owned(),
                predicate_ir_path: format!("{ir_path}.predicate"),
                post_group: child.post_group,
                post_limit: child.post_limit,
                rename_map: child.rename_map.clone(),
                predicate: predicate.clone(),
            });
            child
        }
        QueryNode::Project { input, fields } => {
            let child = collect_filter_contexts(input, &child_path, rel_meta, out);
            let mut rename_map = BTreeMap::new();
            for field in fields {
                let mapped = match &field.expr {
                    Expr::Field { field_id, .. } => {
                        child.rename_map.get(field_id).cloned().flatten()
                    }
                    _ => None,
                };
                rename_map.insert(field.alias.clone(), mapped);
            }
            ScopeSummary {
                post_group: child.post_group,
                post_limit: child.post_limit,
                rename_map,
            }
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let child = collect_filter_contexts(input, &child_path, rel_meta, out);
            let mut rename_map = BTreeMap::new();
            for k in keys {
                rename_map.insert(k.alias.clone(), None);
            }
            for m in measures {
                rename_map.insert(m.alias.clone(), None);
            }
            ScopeSummary {
                post_group: true,
                post_limit: child.post_limit,
                rename_map,
            }
        }
        QueryNode::Sort { input, .. } => collect_filter_contexts(input, &child_path, rel_meta, out),
        QueryNode::Limit { input, .. } => {
            let mut child = collect_filter_contexts(input, &child_path, rel_meta, out);
            child.post_limit = true;
            child
        }
    }
}

// ---------------------------------------------------------------------------
// Core normalization state & conjunct solver
// ---------------------------------------------------------------------------

struct SolverState<'a> {
    rel_meta: &'a RelationMeta,
    field_types: BTreeMap<String, SemanticType>,
    budget: &'a DomainBudget,
    axes: BTreeMap<String, AxisDomain>,
    conflict: Option<DomainConflict>,
    widening_reasons: Vec<WideningEvent>,
    residual_predicates: Vec<ResidualPredicate>,
    conjuncts_seen: usize,
    work_steps: usize,
}

impl SolverState<'_> {
    fn charge_work(&mut self, ir_path: &str, units: usize) -> bool {
        let next = self.work_steps.saturating_add(units);
        if next > self.budget.max_work_steps {
            self.record_widening(
                ir_path,
                WideningReason::BudgetExceeded {
                    limit: "maxWorkSteps".to_owned(),
                    observed: next,
                    max: self.budget.max_work_steps,
                },
            );
            return false;
        }
        self.work_steps = next;
        true
    }

    fn record_widening(&mut self, ir_path: &str, reason: WideningReason) {
        self.widening_reasons.push(WideningEvent {
            ir_path: ir_path.to_owned(),
            reason,
        });
    }

    fn axis_spec_for(&self, base_field_id: &str) -> Result<AxisSpec, DomainError> {
        let Some(meta) = self.rel_meta.fields.get(base_field_id) else {
            return Err(DomainError::UnknownField {
                relation: self.rel_meta.name.clone(),
                field_id: base_field_id.to_owned(),
            });
        };
        let ty = self
            .field_types
            .get(base_field_id)
            .copied()
            .unwrap_or_else(|| resolve_fallback_type(meta));
        Ok(AxisSpec::from_field_meta(meta, ty))
    }

    fn intersect_axis(&mut self, ir_path: &str, next: AxisDomain) -> Result<(), DomainError> {
        if !self.charge_work(ir_path, 1) {
            return Ok(());
        }
        let field_id = next.spec.field_id.clone();
        if !self.axes.contains_key(&field_id)
            && self.axes.len() >= self.budget.max_constrained_fields
        {
            self.record_widening(
                ir_path,
                WideningReason::BudgetExceeded {
                    limit: "maxConstrainedFields".to_owned(),
                    observed: self.axes.len().saturating_add(1),
                    max: self.budget.max_constrained_fields,
                },
            );
            return Ok(());
        }
        let combined = if let Some(existing) = self.axes.get(&field_id) {
            existing.intersect(&next)?
        } else {
            next
        };
        if combined.is_empty() && self.conflict.is_none() {
            self.conflict = Some(DomainConflict {
                field_id: field_id.clone(),
                reason: format!("conjunction on field `{field_id}` has empty intersection"),
            });
        }
        self.axes.insert(field_id, combined);
        Ok(())
    }

    fn set_constant_conflict(&mut self, reason: &str) {
        if self.conflict.is_none() {
            self.conflict = Some(DomainConflict {
                field_id: "$".to_owned(),
                reason: reason.to_owned(),
            });
        }
    }
}

fn normalize_with_analysis(
    ir: &QueryIr,
    analysis: FootprintAnalysis,
    request: &FootprintRequest<'_>,
    budget: &DomainBudget,
) -> Result<DomainNormalization, DomainError> {
    let base_req = analysis
        .footprint
        .requirements
        .first()
        .ok_or_else(|| DomainError::InvalidSlice {
            reason: "footprint analysis contained no scan requirement".to_owned(),
        })?
        .clone();

    let Some(rel_meta) = request.catalog.get(&base_req.relation) else {
        return Err(DomainError::UnknownRelation {
            relation: base_req.relation,
        });
    };

    let mut field_types: BTreeMap<String, SemanticType> = base_req
        .fields
        .iter()
        .map(|f| (f.field_id.clone(), f.semantic_type))
        .collect();
    for ((rel, field_id), &ty) in &request.field_types {
        if rel == &base_req.relation {
            field_types.insert(field_id.clone(), ty);
        }
    }

    let mut filters = Vec::new();
    let _ = collect_filter_contexts(&ir.root, "$.root", rel_meta, &mut filters);

    let mut state = SolverState {
        rel_meta,
        field_types,
        budget,
        axes: BTreeMap::new(),
        conflict: None,
        widening_reasons: Vec::new(),
        residual_predicates: Vec::new(),
        conjuncts_seen: 0,
        work_steps: 0,
    };

    process_filters(&mut state, &filters, budget)?;

    let post_loop_widening_before = state.widening_reasons.len();
    let temporal_role = enforce_single_temporal_basis(&mut state, &base_req.ir_path);
    let satisfiability = if let Some(conflict) = state.conflict.clone() {
        DomainSatisfiability::Unsatisfiable { conflict }
    } else {
        DomainSatisfiability::Satisfiable
    };

    let (domain, cells) = if matches!(satisfiability, DomainSatisfiability::Unsatisfiable { .. }) {
        (unrestricted_domain(), Vec::new())
    } else {
        let lowered = lower_axes_to_domain(&mut state, temporal_role)?;
        let cells = split_domain_into_cells(&mut state, &base_req, &lowered, request)?;
        (lowered, cells)
    };

    if state.widening_reasons.len() > post_loop_widening_before {
        for residual in &mut state.residual_predicates {
            if !residual.post_group && !residual.post_limit {
                residual.widened = true;
            }
        }
    }

    let widened = !state.widening_reasons.is_empty();
    let scan_demand = ScanDemand {
        scan_ir_path: base_req.ir_path.clone(),
        relation: base_req.relation.clone(),
        layer: base_req.layer,
        grain: base_req.grain.clone(),
        fields: base_req.fields.clone(),
        qualifiers: base_req.qualifiers.clone(),
        axes: state.axes,
        satisfiability,
        domain,
        cells,
        widened,
        widening_reasons: state.widening_reasons,
        residual_predicates: state.residual_predicates,
        work_steps_used: state.work_steps,
    };

    let (footprint, footprint_digest) =
        build_normalized_footprint(&analysis, &base_req, &scan_demand, request)?;

    Ok(DomainNormalization {
        analysis,
        scan_demand,
        footprint,
        footprint_digest,
    })
}

fn process_filters(
    state: &mut SolverState<'_>,
    filters: &[FilterContext],
    budget: &DomainBudget,
) -> Result<(), DomainError> {
    for filter in filters {
        let widen_before = state.widening_reasons.len();
        if filter.post_group {
            state.record_widening(&filter.ir_path, WideningReason::PostGroupPredicate);
        } else if filter.post_limit {
            state.record_widening(&filter.ir_path, WideningReason::PostLimitPredicate);
        } else {
            let mut conjuncts = Vec::new();
            flatten_conjuncts(&filter.predicate, &mut conjuncts);
            for expr in conjuncts {
                state.conjuncts_seen = state.conjuncts_seen.saturating_add(1);
                if state.conjuncts_seen > budget.max_conjuncts {
                    state.record_widening(
                        &filter.predicate_ir_path,
                        WideningReason::BudgetExceeded {
                            limit: "maxConjuncts".to_owned(),
                            observed: state.conjuncts_seen,
                            max: budget.max_conjuncts,
                        },
                    );
                    break;
                }
                apply_conjunct(state, filter, expr)?;
            }
        }
        let widened_this_filter = state.widening_reasons.len() > widen_before;
        state.residual_predicates.push(ResidualPredicate {
            ir_path: filter.ir_path.clone(),
            predicate_ir_path: filter.predicate_ir_path.clone(),
            post_group: filter.post_group,
            post_limit: filter.post_limit,
            widened: widened_this_filter,
            predicate: filter.predicate.clone(),
        });
    }
    Ok(())
}

fn flatten_conjuncts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    match expr {
        Expr::Boolean {
            bool_op: BooleanOp::And,
            args,
        } => {
            for arg in args {
                flatten_conjuncts(arg, out);
            }
        }
        other => out.push(other),
    }
}

fn apply_conjunct(
    state: &mut SolverState<'_>,
    filter: &FilterContext,
    expr: &Expr,
) -> Result<(), DomainError> {
    if !state.charge_work(&filter.predicate_ir_path, 1) {
        return Ok(());
    }
    match expr {
        Expr::Compare { cmp, left, right } => apply_compare(state, filter, *cmp, left, right),
        Expr::IsNull { input, negated } => apply_is_null(state, filter, input, *negated),
        Expr::In {
            input,
            values,
            negated,
        } => apply_in(state, filter, input, values, *negated),
        Expr::Like { input, .. } => {
            let field_id = match input.as_ref() {
                Expr::Field { field_id, .. } => filter
                    .rename_map
                    .get(field_id)
                    .cloned()
                    .flatten()
                    .or_else(|| Some(field_id.clone())),
                _ => None,
            };
            state.record_widening(
                &filter.predicate_ir_path,
                WideningReason::UnsupportedLike { field_id },
            );
            Ok(())
        }
        Expr::Boolean {
            bool_op: BooleanOp::Or,
            ..
        } => {
            state.record_widening(
                &filter.predicate_ir_path,
                WideningReason::UnsupportedDisjunction,
            );
            Ok(())
        }
        Expr::Boolean {
            bool_op: BooleanOp::Not,
            ..
        } => {
            state.record_widening(
                &filter.predicate_ir_path,
                WideningReason::UnsupportedNegation,
            );
            Ok(())
        }
        Expr::Boolean {
            bool_op: BooleanOp::And,
            args,
        } => {
            for arg in args {
                apply_conjunct(state, filter, arg)?;
            }
            Ok(())
        }
        Expr::Field { field_id, .. } => apply_bare_field(state, filter, field_id),
        Expr::Literal { value } => {
            match value {
                LiteralValue::Bool(true) => {}
                LiteralValue::Bool(false) | LiteralValue::Null => {
                    state.set_constant_conflict("constant false or NULL filter predicate");
                }
                _ => state
                    .record_widening(&filter.predicate_ir_path, WideningReason::NonLiteralOperand),
            }
            Ok(())
        }
        Expr::AggregateRef { .. } => {
            state.record_widening(
                &filter.predicate_ir_path,
                WideningReason::PostGroupPredicate,
            );
            Ok(())
        }
    }
}

fn apply_compare(
    state: &mut SolverState<'_>,
    filter: &FilterContext,
    cmp: CompareOp,
    left: &Expr,
    right: &Expr,
) -> Result<(), DomainError> {
    match (left, right) {
        (Expr::Field { field_id, .. }, Expr::Literal { value }) => {
            apply_field_cmp_lit(state, filter, field_id, cmp, value)
        }
        (Expr::Literal { value }, Expr::Field { field_id, .. }) => {
            apply_field_cmp_lit(state, filter, field_id, flip_compare_op(cmp), value)
        }
        (Expr::Field { .. }, Expr::Field { .. }) => {
            state.record_widening(
                &filter.predicate_ir_path,
                WideningReason::CrossFieldPredicate,
            );
            Ok(())
        }
        (Expr::Literal { value: l }, Expr::Literal { value: r }) => {
            apply_lit_cmp_lit(state, filter, cmp, l, r);
            Ok(())
        }
        _ => {
            state.record_widening(&filter.predicate_ir_path, WideningReason::NonLiteralOperand);
            Ok(())
        }
    }
}

fn apply_field_cmp_lit(
    state: &mut SolverState<'_>,
    filter: &FilterContext,
    scope_field: &str,
    cmp: CompareOp,
    lit: &LiteralValue,
) -> Result<(), DomainError> {
    let Some(base_field) = resolve_pure_field(state, filter, scope_field) else {
        return Ok(());
    };
    let spec = state.axis_spec_for(&base_field)?;
    if matches!(lit, LiteralValue::Null) {
        return state.intersect_axis(&filter.predicate_ir_path, AxisDomain::empty(spec));
    }
    if cmp == CompareOp::Ne {
        state.record_widening(
            &filter.predicate_ir_path,
            WideningReason::UnsupportedInequality {
                field_id: base_field,
            },
        );
        return Ok(());
    }
    let val = match literal_to_canonical_value(lit, spec.semantic_type) {
        Ok(v) => v,
        Err(LiteralConversionFailure::TypeMismatch { expected, found }) => {
            state.record_widening(
                &filter.predicate_ir_path,
                WideningReason::TypeMismatch {
                    field_id: base_field,
                    expected,
                    found: found.to_owned(),
                },
            );
            return Ok(());
        }
        Err(LiteralConversionFailure::Unrepresentable(detail)) => {
            state.record_widening(
                &filter.predicate_ir_path,
                WideningReason::UnrepresentableBound {
                    field_id: Some(base_field),
                    detail,
                },
            );
            return Ok(());
        }
    };

    let dom = match cmp {
        CompareOp::Eq => AxisDomain::equality(spec, val),
        CompareOp::Lt => AxisDomain::interval(
            spec,
            None,
            Some(IntervalBound {
                value: val,
                inclusive: false,
            }),
        ),
        CompareOp::Lte => AxisDomain::interval(
            spec,
            None,
            Some(IntervalBound {
                value: val,
                inclusive: true,
            }),
        ),
        CompareOp::Gt => AxisDomain::interval(
            spec,
            Some(IntervalBound {
                value: val,
                inclusive: false,
            }),
            None,
        ),
        CompareOp::Gte => AxisDomain::interval(
            spec,
            Some(IntervalBound {
                value: val,
                inclusive: true,
            }),
            None,
        ),
        CompareOp::Ne => AxisDomain::unrestricted(spec),
    };
    state.intersect_axis(&filter.predicate_ir_path, dom)
}

fn apply_lit_cmp_lit(
    state: &mut SolverState<'_>,
    filter: &FilterContext,
    cmp: CompareOp,
    l: &LiteralValue,
    r: &LiteralValue,
) {
    if matches!(l, LiteralValue::Null) || matches!(r, LiteralValue::Null) {
        state.set_constant_conflict("comparison with NULL literal is always UNKNOWN");
        return;
    }
    let Some(ty) = literal_semantic_type(l) else {
        return;
    };
    let (Ok(cl), Ok(cr)) = (
        literal_to_canonical_value(l, ty),
        literal_to_canonical_value(r, ty),
    ) else {
        state.record_widening(&filter.predicate_ir_path, WideningReason::NonLiteralOperand);
        return;
    };
    let Some(ord) = crate::domain::order::compare_canonical_values(&cl, &cr) else {
        state.record_widening(&filter.predicate_ir_path, WideningReason::NonLiteralOperand);
        return;
    };
    let ok = match cmp {
        CompareOp::Eq => ord == std::cmp::Ordering::Equal,
        CompareOp::Ne => ord != std::cmp::Ordering::Equal,
        CompareOp::Lt => ord == std::cmp::Ordering::Less,
        CompareOp::Lte => ord != std::cmp::Ordering::Greater,
        CompareOp::Gt => ord == std::cmp::Ordering::Greater,
        CompareOp::Gte => ord != std::cmp::Ordering::Less,
    };
    if !ok {
        state.set_constant_conflict("constant comparison evaluated to false");
    }
}

fn apply_is_null(
    state: &mut SolverState<'_>,
    filter: &FilterContext,
    input: &Expr,
    negated: bool,
) -> Result<(), DomainError> {
    match input {
        Expr::Field { field_id, .. } => {
            let Some(base_field) = resolve_pure_field(state, filter, field_id) else {
                return Ok(());
            };
            let spec = state.axis_spec_for(&base_field)?;
            let dom = if negated {
                AxisDomain::not_null(spec)
            } else {
                AxisDomain::only_null(spec)
            };
            state.intersect_axis(&filter.predicate_ir_path, dom)
        }
        Expr::Literal { value } => {
            let is_null = matches!(value, LiteralValue::Null);
            let passes = if negated { !is_null } else { is_null };
            if !passes {
                state.set_constant_conflict("constant IS [NOT] NULL predicate evaluated to false");
            }
            Ok(())
        }
        _ => {
            state.record_widening(&filter.predicate_ir_path, WideningReason::NonLiteralOperand);
            Ok(())
        }
    }
}

fn apply_in(
    state: &mut SolverState<'_>,
    filter: &FilterContext,
    input: &Expr,
    values: &[Expr],
    negated: bool,
) -> Result<(), DomainError> {
    let field_opt = match input {
        Expr::Field { field_id, .. } => Some(field_id.as_str()),
        _ => None,
    };
    if negated {
        let resolved = field_opt.and_then(|f| filter.rename_map.get(f).cloned().flatten());
        state.record_widening(
            &filter.predicate_ir_path,
            WideningReason::UnsupportedNegatedIn { field_id: resolved },
        );
        return Ok(());
    }
    let Some(scope_field) = field_opt else {
        state.record_widening(&filter.predicate_ir_path, WideningReason::NonLiteralOperand);
        return Ok(());
    };
    let Some(base_field) = resolve_pure_field(state, filter, scope_field) else {
        return Ok(());
    };
    if values.len() > state.budget.max_key_set_members {
        state.record_widening(
            &filter.predicate_ir_path,
            WideningReason::BudgetExceeded {
                limit: "maxKeySetMembers".to_owned(),
                observed: values.len(),
                max: state.budget.max_key_set_members,
            },
        );
        return Ok(());
    }
    if !state.charge_work(&filter.predicate_ir_path, values.len()) {
        return Ok(());
    }

    let spec = state.axis_spec_for(&base_field)?;
    let mut converted = Vec::with_capacity(values.len());
    for item in values {
        let Expr::Literal { value: lit } = item else {
            state.record_widening(&filter.predicate_ir_path, WideningReason::NonLiteralOperand);
            return Ok(());
        };
        if matches!(lit, LiteralValue::Null) {
            continue;
        }
        match literal_to_canonical_value(lit, spec.semantic_type) {
            Ok(v) => converted.push(v),
            Err(LiteralConversionFailure::TypeMismatch { expected, found }) => {
                state.record_widening(
                    &filter.predicate_ir_path,
                    WideningReason::TypeMismatch {
                        field_id: base_field,
                        expected,
                        found: found.to_owned(),
                    },
                );
                return Ok(());
            }
            Err(LiteralConversionFailure::Unrepresentable(detail)) => {
                state.record_widening(
                    &filter.predicate_ir_path,
                    WideningReason::UnrepresentableBound {
                        field_id: Some(base_field),
                        detail,
                    },
                );
                return Ok(());
            }
        }
    }
    let dom = AxisDomain::key_set(spec, converted);
    state.intersect_axis(&filter.predicate_ir_path, dom)
}

fn apply_bare_field(
    state: &mut SolverState<'_>,
    filter: &FilterContext,
    scope_field: &str,
) -> Result<(), DomainError> {
    let Some(base_field) = resolve_pure_field(state, filter, scope_field) else {
        return Ok(());
    };
    let spec = state.axis_spec_for(&base_field)?;
    if spec.semantic_type == SemanticType::Bool {
        state.intersect_axis(
            &filter.predicate_ir_path,
            AxisDomain::equality(spec, CanonicalValue::Bool(true)),
        )
    } else {
        state.record_widening(
            &filter.predicate_ir_path,
            WideningReason::TypeMismatch {
                field_id: base_field,
                expected: SemanticType::Bool,
                found: "non_bool_field".to_owned(),
            },
        );
        Ok(())
    }
}

fn resolve_pure_field(
    state: &mut SolverState<'_>,
    filter: &FilterContext,
    scope_field: &str,
) -> Option<String> {
    if let Some(Some(base)) = filter.rename_map.get(scope_field) {
        Some(base.clone())
    } else {
        state.record_widening(
            &filter.predicate_ir_path,
            WideningReason::ComputedAliasOperand {
                alias: scope_field.to_owned(),
            },
        );
        None
    }
}

const fn flip_compare_op(cmp: CompareOp) -> CompareOp {
    match cmp {
        CompareOp::Eq => CompareOp::Eq,
        CompareOp::Ne => CompareOp::Ne,
        CompareOp::Lt => CompareOp::Gt,
        CompareOp::Lte => CompareOp::Gte,
        CompareOp::Gt => CompareOp::Lt,
        CompareOp::Gte => CompareOp::Lte,
    }
}

const fn literal_semantic_type(lit: &LiteralValue) -> Option<SemanticType> {
    match lit {
        LiteralValue::Null => None,
        LiteralValue::Bool(_) => Some(SemanticType::Bool),
        LiteralValue::String(_) => Some(SemanticType::String),
        LiteralValue::ExactInt(_) => Some(SemanticType::ExactInt),
        LiteralValue::ExactRational(_) => Some(SemanticType::ExactRational),
        LiteralValue::Binary64Finite(_) => Some(SemanticType::Binary64Finite),
    }
}

fn resolve_fallback_type(meta: &FieldMeta) -> SemanticType {
    if meta.law == MeasureLaw::Ratio {
        SemanticType::ExactRational
    } else if meta.unit == "timestamp" {
        SemanticType::Timestamp
    } else if meta.law == MeasureLaw::Sum || meta.unit == "count" {
        SemanticType::ExactInt
    } else {
        SemanticType::String
    }
}

// ---------------------------------------------------------------------------
// Temporal basis isolation, RFC 10 half-open lowering, and cell splitting
// ---------------------------------------------------------------------------

fn enforce_single_temporal_basis(
    state: &mut SolverState<'_>,
    scan_ir_path: &str,
) -> Option<TemporalRole> {
    let mut first: Option<(String, TemporalRole)> = None;
    let mut conflict: Option<(String, TemporalRole)> = None;

    for (field_id, axis) in &state.axes {
        if !axis.has_value_constraint() {
            continue;
        }
        let Some(role) = axis.spec.temporal_role else {
            continue;
        };
        if let Some((_, first_role)) = &first {
            if *first_role != role {
                conflict = Some((field_id.clone(), role));
                break;
            }
        } else {
            first = Some((field_id.clone(), role));
        }
    }

    if let (Some((f1, r1)), Some((f2, r2))) = (&first, &conflict) {
        state.record_widening(
            scan_ir_path,
            WideningReason::MixedTemporalBasis {
                first_field: f1.clone(),
                first_role: *r1,
                second_field: f2.clone(),
                second_role: *r2,
            },
        );
        // Widen all temporal value-constrained axes so no single-basis slice can discharge it.
        let temporal_fields: Vec<String> = state
            .axes
            .iter()
            .filter(|(_, a)| a.spec.temporal_role.is_some() && a.has_value_constraint())
            .map(|(k, _)| k.clone())
            .collect();
        for f in temporal_fields {
            if let Some(axis) = state.axes.get(&f) {
                let spec = axis.spec.clone();
                state.axes.insert(f, AxisDomain::unrestricted(spec));
            }
        }
        return None;
    }

    first.map(|(_, role)| role)
}

fn lower_axes_to_domain(
    state: &mut SolverState<'_>,
    temporal_role: Option<TemporalRole>,
) -> Result<PopulationDomain, DomainError> {
    let mut equalities = Vec::new();
    let mut key_sets = Vec::new();
    let mut intervals = Vec::new();
    let mut null_constraints = Vec::new();

    let field_ids: Vec<String> = state.axes.keys().cloned().collect();
    for field_id in field_ids {
        let Some(axis) = state.axes.get(&field_id).cloned() else {
            continue;
        };
        if axis.is_unrestricted() {
            continue;
        }
        match (&axis.allows_null, &axis.non_null) {
            (true, NonNullDomain::Empty) => {
                null_constraints.push(FieldNullConstraint {
                    field_id,
                    constraint: NullConstraintKind::IsNull,
                });
            }
            (false, NonNullDomain::Any) => {
                null_constraints.push(FieldNullConstraint {
                    field_id,
                    constraint: NullConstraintKind::IsNotNull,
                });
            }
            (false, NonNullDomain::KeySet(vals)) => {
                if let [single] = vals.as_slice() {
                    equalities.push(FieldEquality {
                        field_id,
                        value: single.clone(),
                    });
                } else {
                    let sorted_jcs = sort_values_by_jcs(vals)?;
                    key_sets.push(FieldKeySet {
                        field_id,
                        values: sorted_jcs,
                    });
                }
            }
            (false, NonNullDomain::Interval(iv)) => {
                lower_interval_axis(
                    state,
                    field_id,
                    axis.spec,
                    iv,
                    &mut intervals,
                    &mut null_constraints,
                );
            }
            _ => {
                state
                    .axes
                    .insert(field_id, AxisDomain::unrestricted(axis.spec));
            }
        }
    }

    let unrestricted = equalities.is_empty()
        && key_sets.is_empty()
        && intervals.is_empty()
        && null_constraints.is_empty();

    Ok(PopulationDomain {
        equalities,
        key_sets,
        intervals,
        null_constraints,
        temporal_role: if unrestricted { None } else { temporal_role },
        unrestricted,
    })
}

fn lower_interval_axis(
    state: &mut SolverState<'_>,
    field_id: String,
    spec: AxisSpec,
    iv: &TypedInterval,
    intervals: &mut Vec<FieldInterval>,
    null_constraints: &mut Vec<FieldNullConstraint>,
) {
    let lower_inclusive = match &iv.lower {
        None => None,
        Some(b) if b.inclusive => Some(b.value.clone()),
        Some(b) => {
            state.record_widening(
                &field_id,
                WideningReason::StrictBoundRelaxedToHalfOpen {
                    field_id: field_id.clone(),
                },
            );
            Some(b.value.clone())
        }
    };
    let upper_exclusive = match &iv.upper {
        None => None,
        Some(b) if !b.inclusive => Some(b.value.clone()),
        Some(_) => {
            state.record_widening(
                &field_id,
                WideningReason::ClosedUpperBoundWidened {
                    field_id: field_id.clone(),
                },
            );
            None
        }
    };
    if lower_inclusive.is_none() && upper_exclusive.is_none() {
        state
            .axes
            .insert(field_id.clone(), AxisDomain::not_null(spec));
        null_constraints.push(FieldNullConstraint {
            field_id,
            constraint: NullConstraintKind::IsNotNull,
        });
    } else {
        state.axes.insert(
            field_id.clone(),
            AxisDomain {
                spec,
                allows_null: false,
                non_null: NonNullDomain::Interval(TypedInterval {
                    lower: lower_inclusive.clone().map(|value| IntervalBound {
                        value,
                        inclusive: true,
                    }),
                    upper: upper_exclusive.clone().map(|value| IntervalBound {
                        value,
                        inclusive: false,
                    }),
                }),
            },
        );
        intervals.push(FieldInterval {
            field_id,
            lower_inclusive,
            upper_exclusive,
        });
    }
}

fn sort_values_by_jcs(values: &[CanonicalValue]) -> Result<Vec<CanonicalValue>, DomainError> {
    let mut keyed: Vec<(Vec<u8>, CanonicalValue)> = Vec::with_capacity(values.len());
    for (idx, v) in values.iter().enumerate() {
        let bytes = v.canonical_jcs_bytes(&format!("keySet[{idx}]"))?;
        keyed.push((bytes, v.clone()));
    }
    keyed.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(keyed.into_iter().map(|(_, v)| v).collect())
}

fn split_domain_into_cells(
    state: &mut SolverState<'_>,
    base_req: &EvidenceRequirement,
    domain: &PopulationDomain,
    request: &FootprintRequest<'_>,
) -> Result<Vec<DemandCell>, DomainError> {
    let has_resolution_history = request
        .requested_observations
        .contains(&ObservationKind::ResolutionHistory);

    if domain.unrestricted || domain.key_sets.is_empty() {
        let cell = build_demand_cell(0, base_req, domain.clone(), has_resolution_history)?;
        return Ok(vec![cell]);
    }

    let max_from_limits = request
        .limits
        .evidence
        .max_requirements
        .saturating_sub(1)
        .min(request.limits.evidence.max_proof_steps.saturating_sub(1));
    let effective_cap = state.budget.max_cells.min(max_from_limits).max(1);

    let mut split_count = 0usize;
    let mut product = 1usize;
    let mut full_product = 1usize;
    let mut exceeded = false;

    for ks in &domain.key_sets {
        full_product = full_product.saturating_mul(ks.values.len());
        if !exceeded {
            let next_prod = product.saturating_mul(ks.values.len());
            if next_prod <= effective_cap {
                product = next_prod;
                split_count = split_count.saturating_add(1);
            } else {
                exceeded = true;
            }
        }
    }

    if exceeded {
        state.record_widening(
            &base_req.ir_path,
            WideningReason::CellSplitBudgetExceeded {
                required_cells: full_product,
                max_cells: effective_cap,
            },
        );
    }

    let split_sets = &domain.key_sets[..split_count];
    let unsplit_sets = domain.key_sets[split_count..].to_vec();

    let mut combos: Vec<Vec<FieldEquality>> = vec![Vec::new()];
    for ks in split_sets {
        let mut next_combos = Vec::with_capacity(combos.len().saturating_mul(ks.values.len()));
        for prefix in &combos {
            for val in &ks.values {
                let mut entry = prefix.clone();
                entry.push(FieldEquality {
                    field_id: ks.field_id.clone(),
                    value: val.clone(),
                });
                next_combos.push(entry);
            }
        }
        combos = next_combos;
    }

    let mut cells = Vec::with_capacity(combos.len());
    for (idx, extra_eqs) in combos.into_iter().enumerate() {
        let mut equalities = domain.equalities.clone();
        equalities.extend(extra_eqs);
        equalities.sort_by(|a, b| a.field_id.as_bytes().cmp(b.field_id.as_bytes()));

        let cell_domain = PopulationDomain {
            equalities,
            key_sets: unsplit_sets.clone(),
            intervals: domain.intervals.clone(),
            null_constraints: domain.null_constraints.clone(),
            temporal_role: domain.temporal_role,
            unrestricted: false,
        };
        cells.push(build_demand_cell(
            idx,
            base_req,
            cell_domain,
            has_resolution_history,
        )?);
    }

    Ok(cells)
}

fn build_demand_cell(
    idx: usize,
    base_req: &EvidenceRequirement,
    domain: PopulationDomain,
    has_resolution_history: bool,
) -> Result<DemandCell, DomainError> {
    let kind = classify_demand_kind(&domain, has_resolution_history);
    let mut req = EvidenceRequirement {
        format: EVIDENCE_REQUIREMENT_DOMAIN.to_owned(),
        id: String::new(),
        ir_path: base_req.ir_path.clone(),
        kind,
        relation: base_req.relation.clone(),
        layer: base_req.layer,
        grain: base_req.grain.clone(),
        fields: base_req.fields.clone(),
        domain: domain.clone(),
        qualifiers: base_req.qualifiers.clone(),
        signatures: Vec::new(),
        metadata: None,
    };
    req.id = derive_requirement_id(&req)?;
    Ok(DemandCell {
        cell_id: format!("cell-{idx:04}"),
        kind,
        domain,
        requirement: req,
    })
}

const fn classify_demand_kind(
    domain: &PopulationDomain,
    has_resolution_history: bool,
) -> CompletenessKind {
    if has_resolution_history {
        CompletenessKind::ResolutionHistory
    } else if domain.unrestricted {
        CompletenessKind::CompleteRelation
    } else if !domain.intervals.is_empty() {
        CompletenessKind::CompleteRange
    } else if !domain.key_sets.is_empty() {
        CompletenessKind::CompleteKeySet
    } else {
        CompletenessKind::CompleteRange
    }
}

fn build_normalized_footprint(
    analysis: &FootprintAnalysis,
    full_scan_req: &EvidenceRequirement,
    demand: &ScanDemand,
    request: &FootprintRequest<'_>,
) -> Result<(EvidenceFootprint, String), DomainError> {
    let has_resolution_history = request
        .requested_observations
        .contains(&ObservationKind::ResolutionHistory);

    let is_narrowed_satisfiable =
        matches!(demand.satisfiability, DomainSatisfiability::Satisfiable)
            && !demand.domain.unrestricted
            && !demand.cells.is_empty()
            && !has_resolution_history;

    let (requirements, alternatives) = if is_narrowed_satisfiable {
        let mut req_map: BTreeMap<String, EvidenceRequirement> = BTreeMap::new();
        let mut cell_ids = Vec::with_capacity(demand.cells.len());
        for cell in &demand.cells {
            cell_ids.push(cell.requirement.id.clone());
            req_map.insert(cell.requirement.id.clone(), cell.requirement.clone());
        }
        cell_ids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        req_map.insert(full_scan_req.id.clone(), full_scan_req.clone());

        let requirements: Vec<EvidenceRequirement> = req_map.into_values().collect();
        let alternatives = vec![
            PlanAlternative {
                alternative_id: "alt-partitioned-coverage".to_owned(),
                strategy: PlanStrategy::PartitionedCoverage,
                requirement_ids: cell_ids,
            },
            PlanAlternative {
                alternative_id: "alt-full-scan".to_owned(),
                strategy: PlanStrategy::FullScan,
                requirement_ids: vec![full_scan_req.id.clone()],
            },
        ];
        (requirements, alternatives)
    } else {
        (
            analysis.footprint.requirements.clone(),
            analysis.footprint.alternatives.clone(),
        )
    };

    let mut footprint = EvidenceFootprint {
        format: EVIDENCE_FOOTPRINT_DOMAIN.to_owned(),
        operation: analysis.footprint.operation,
        requested_observations: analysis.footprint.requested_observations.clone(),
        subjects: analysis.footprint.subjects.clone(),
        query_ir_digest: analysis.footprint.query_ir_digest.clone(),
        rule_set_version: DEFAULT_EVIDENCE_RULESET_VERSION.to_owned(),
        scenario_digest: analysis.footprint.scenario_digest.clone(),
        requirements,
        alternatives,
        footprint_digest: None,
        signatures: Vec::new(),
        metadata: None,
    };
    let digest = footprint_digest_hex(&footprint)?;
    footprint.footprint_digest = Some(digest.clone());
    validate_evidence_footprint(&footprint, &request.limits.evidence)?;
    Ok((footprint, digest))
}

const fn unrestricted_domain() -> PopulationDomain {
    PopulationDomain {
        equalities: Vec::new(),
        key_sets: Vec::new(),
        intervals: Vec::new(),
        null_constraints: Vec::new(),
        temporal_role: None,
        unrestricted: true,
    }
}
