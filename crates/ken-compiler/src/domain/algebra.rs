//! Per-attribute typed constraint lattice, NULL separation, and single-slice discharge (`F03`).
//!
//! This module owns the internal domain representation for one typed attribute ([`AxisDomain`]),
//! exact intersection of equalities, bounded finite key sets, half-open/closed intervals, and
//! separate `NULL` branches, plus evaluating [`PopulationDomain`] membership and checking whether
//! a single candidate [`SliceSpec`] can discharge a normalized [`crate::domain::ScanDemand`].

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::domain::error::DomainError;
use crate::domain::order::{
    DiscreteAxis, canonical_values_equal, compare_canonical_values, discrete_axis_for_field,
    step_next_discrete,
};
use crate::domain::solver::ScanDemand;
use crate::evidence::{
    CanonicalValue, FieldInterval, MAX_KEY_SET_MEMBERS, NullConstraintKind, PopulationDomain,
    TemporalAxis,
};
use crate::ir::{Layer, SemanticType};
use crate::typecheck::{FieldMeta, MeasureLaw, RelationMeta, TemporalRole};

/// Default maximum top-level conjuncts analyzed before widening remaining conjuncts.
pub const DEFAULT_MAX_CONJUNCTS: usize = 256;
/// Default maximum distinct constrained attributes tracked simultaneously.
pub const DEFAULT_MAX_CONSTRAINED_FIELDS: usize = 64;
/// Default maximum members in a single finite key set (`IN (...)`) before widening.
pub const DEFAULT_MAX_KEY_SET_MEMBERS: usize = MAX_KEY_SET_MEMBERS;
/// Default maximum disjoint demand cells emitted when splitting finite key sets.
pub const DEFAULT_MAX_CELLS: usize = 64;
/// Default maximum cumulative normalization work steps before widening conservatively.
pub const DEFAULT_MAX_WORK_STEPS: usize = 16_384;

/// Explicit complexity budget for F03 typed population constraint normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainBudget {
    /// Maximum top-level conjuncts analyzed per scan before widening remaining conjuncts.
    pub max_conjuncts: usize,
    /// Maximum constrained fields tracked simultaneously before widening extra fields.
    pub max_constrained_fields: usize,
    /// Maximum members in a single finite key set before widening that attribute.
    pub max_key_set_members: usize,
    /// Maximum disjoint demand cells produced when splitting finite key sets.
    pub max_cells: usize,
    /// Maximum cumulative algebra work steps before widening remaining constraints.
    pub max_work_steps: usize,
}

impl DomainBudget {
    /// Frozen default complexity budget aligned with RFC 10 [`crate::evidence::EvidenceLimits`].
    pub const DEFAULT: Self = Self {
        max_conjuncts: DEFAULT_MAX_CONJUNCTS,
        max_constrained_fields: DEFAULT_MAX_CONSTRAINED_FIELDS,
        max_key_set_members: DEFAULT_MAX_KEY_SET_MEMBERS,
        max_cells: DEFAULT_MAX_CELLS,
        max_work_steps: DEFAULT_MAX_WORK_STEPS,
    };
}

impl Default for DomainBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// One typed endpoint of a [`TypedInterval`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntervalBound {
    /// Non-null scalar endpoint value.
    pub value: CanonicalValue,
    /// `true` for inclusive (`>=` / `<=`), `false` for strict (`>` / `<`).
    pub inclusive: bool,
}

/// Non-empty typed interval over a single ordered attribute axis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypedInterval {
    /// Optional lower endpoint.
    pub lower: Option<IntervalBound>,
    /// Optional upper endpoint.
    pub upper: Option<IntervalBound>,
}

impl TypedInterval {
    /// Returns `true` if `value` (non-null) satisfies both declared bounds.
    #[must_use]
    pub fn contains(&self, value: &CanonicalValue) -> bool {
        if matches!(value, CanonicalValue::Null) {
            return false;
        }
        if let Some(lo) = &self.lower {
            let Some(ord) = compare_canonical_values(value, &lo.value) else {
                return false;
            };
            let ok = if lo.inclusive {
                ord != Ordering::Less
            } else {
                ord == Ordering::Greater
            };
            if !ok {
                return false;
            }
        }
        if let Some(hi) = &self.upper {
            let Some(ord) = compare_canonical_values(value, &hi.value) else {
                return false;
            };
            let ok = if hi.inclusive {
                ord != Ordering::Greater
            } else {
                ord == Ordering::Less
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

/// Non-null value constraint component of an [`AxisDomain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum NonNullDomain {
    /// Every non-null value of the attribute is permitted.
    Any,
    /// Non-null values lying within a non-empty typed interval.
    Interval(TypedInterval),
    /// Non-empty finite sorted set of unique non-null scalar values (len 1 = equality).
    KeySet(Vec<CanonicalValue>),
    /// No non-null values satisfy the constraint.
    Empty,
}

/// Typed axis identity pinning semantic type, units, currency, quantity kind, and temporal role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxisSpec {
    /// Base scanned field identifier.
    pub field_id: String,
    /// Resolved semantic scalar type.
    pub semantic_type: SemanticType,
    /// Discrete stepping capability (`ExactInt`, `CalendarDay`, `Bool`, or `Dense`).
    pub discrete_axis: DiscreteAxis,
    /// Declared physical or logical unit.
    pub unit: String,
    /// Optional ISO-4217 currency code.
    pub currency: Option<String>,
    /// Declared nominal quantity kind.
    pub quantity_kind: String,
    /// Optional temporal basis (`EVENT_TIME` vs `OBSERVATION_TIME`).
    pub temporal_role: Option<TemporalRole>,
}

impl AxisSpec {
    /// Builds an [`AxisSpec`] from catalog [`FieldMeta`] and a resolved [`SemanticType`].
    #[must_use]
    pub fn from_field_meta(meta: &FieldMeta, semantic_type: SemanticType) -> Self {
        Self {
            field_id: meta.field_id.clone(),
            semantic_type,
            discrete_axis: discrete_axis_for_field(meta, semantic_type),
            unit: meta.unit.clone(),
            currency: meta.currency.clone(),
            quantity_kind: meta.quantity_kind.clone(),
            temporal_role: meta.temporal_role,
        }
    }

    /// Verifies that two axis specifications share the same typed semantic axis.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::MixedTemporalBasis`] on temporal role mismatch, or
    /// [`DomainError::IncompatibleAxis`] on field, type, unit, currency, or quantity-kind mismatch.
    pub fn require_compatible(&self, other: &Self) -> Result<(), DomainError> {
        if self.temporal_role != other.temporal_role
            && let (Some(r1), Some(r2)) = (self.temporal_role, other.temporal_role)
        {
            return Err(DomainError::MixedTemporalBasis {
                first_field: self.field_id.clone(),
                first_role: r1,
                second_field: other.field_id.clone(),
                second_role: r2,
            });
        }
        if self.field_id != other.field_id {
            return Err(DomainError::IncompatibleAxis {
                field_id: self.field_id.clone(),
                reason: format!(
                    "cannot combine distinct fields {:?} and {:?}",
                    self.field_id, other.field_id
                ),
            });
        }
        if self.semantic_type != other.semantic_type {
            return Err(DomainError::IncompatibleAxis {
                field_id: self.field_id.clone(),
                reason: format!(
                    "semantic type mismatch ({:?} vs {:?})",
                    self.semantic_type, other.semantic_type
                ),
            });
        }
        if self.unit != other.unit
            || self.currency != other.currency
            || self.quantity_kind != other.quantity_kind
            || self.temporal_role != other.temporal_role
        {
            return Err(DomainError::IncompatibleAxis {
                field_id: self.field_id.clone(),
                reason: format!(
                    "semantic metadata mismatch (unit={:?}/{:?}, currency={:?}/{:?}, kind={:?}/{:?})",
                    self.unit,
                    other.unit,
                    self.currency,
                    other.currency,
                    self.quantity_kind,
                    other.quantity_kind
                ),
            });
        }
        Ok(())
    }
}

/// Normalized per-attribute constraint keeping the `NULL` branch separate from non-null values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxisDomain {
    /// Typed axis metadata.
    pub spec: AxisSpec,
    /// `true` when `NULL` values of this field can satisfy the constraint.
    pub allows_null: bool,
    /// Allowed non-null values of this field.
    pub non_null: NonNullDomain,
}

impl AxisDomain {
    /// Unrestricted domain accepting every non-null value and `NULL`.
    #[must_use]
    pub const fn unrestricted(spec: AxisSpec) -> Self {
        Self {
            spec,
            allows_null: true,
            non_null: NonNullDomain::Any,
        }
    }

    /// Provably empty domain accepting neither `NULL` nor any non-null value.
    #[must_use]
    pub const fn empty(spec: AxisSpec) -> Self {
        Self {
            spec,
            allows_null: false,
            non_null: NonNullDomain::Empty,
        }
    }

    /// Domain accepting only `NULL` (`field IS NULL`).
    #[must_use]
    pub const fn only_null(spec: AxisSpec) -> Self {
        Self {
            spec,
            allows_null: true,
            non_null: NonNullDomain::Empty,
        }
    }

    /// Domain accepting any non-null value and rejecting `NULL` (`field IS NOT NULL`).
    #[must_use]
    pub const fn not_null(spec: AxisSpec) -> Self {
        Self {
            spec,
            allows_null: false,
            non_null: NonNullDomain::Any,
        }
    }

    /// Domain accepting a single non-null value (`field = value`).
    ///
    /// If `value` is [`CanonicalValue::Null`], returns [`Self::empty`] under SQL 3-valued logic.
    #[must_use]
    pub fn equality(spec: AxisSpec, value: CanonicalValue) -> Self {
        if matches!(value, CanonicalValue::Null) {
            return Self::empty(spec);
        }
        Self {
            spec,
            allows_null: false,
            non_null: NonNullDomain::KeySet(vec![value]),
        }
    }

    /// Domain accepting a finite set of non-null values (`field IN (...)`).
    ///
    /// Filters out `NULL`, deduplicates, and sorts by semantic value order.
    #[must_use]
    pub fn key_set(spec: AxisSpec, values: Vec<CanonicalValue>) -> Self {
        let mut sorted: Vec<CanonicalValue> = values
            .into_iter()
            .filter(|v| !matches!(v, CanonicalValue::Null))
            .collect();
        sorted.sort_by(|a, b| compare_canonical_values(a, b).unwrap_or(Ordering::Equal));
        sorted.dedup_by(|a, b| canonical_values_equal(a, b));
        if sorted.is_empty() {
            return Self::empty(spec);
        }
        Self {
            spec,
            allows_null: false,
            non_null: NonNullDomain::KeySet(sorted),
        }
    }

    /// Domain accepting a typed interval (`<`, `<=`, `>`, `>=`), normalized on discrete axes.
    #[must_use]
    pub fn interval(
        spec: AxisSpec,
        lower: Option<IntervalBound>,
        upper: Option<IntervalBound>,
    ) -> Self {
        let non_null = normalize_interval(lower, upper, spec.discrete_axis);
        Self {
            spec,
            allows_null: false,
            non_null,
        }
    }

    /// Returns `true` when no value (neither `NULL` nor non-null) can satisfy this domain.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.allows_null && matches!(self.non_null, NonNullDomain::Empty)
    }

    /// Returns `true` when both `NULL` and every non-null value are permitted.
    #[must_use]
    pub const fn is_unrestricted(&self) -> bool {
        self.allows_null && matches!(self.non_null, NonNullDomain::Any)
    }

    /// Returns `true` when this domain constrains non-null values (equality, key set, or interval).
    #[must_use]
    pub const fn has_value_constraint(&self) -> bool {
        matches!(
            self.non_null,
            NonNullDomain::Interval(_) | NonNullDomain::KeySet(_)
        )
    }

    /// Tests whether a scalar value (including `NULL`) lies inside this [`AxisDomain`].
    #[must_use]
    pub fn contains_value(&self, value: &CanonicalValue) -> bool {
        if matches!(value, CanonicalValue::Null) {
            return self.allows_null;
        }
        match &self.non_null {
            NonNullDomain::Any => true,
            NonNullDomain::Empty => false,
            NonNullDomain::Interval(iv) => iv.contains(value),
            NonNullDomain::KeySet(vals) => vals.iter().any(|v| canonical_values_equal(value, v)),
        }
    }

    /// Intersects `self` with `other` on the same typed axis, keeping `NULL` separate.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `self.spec` and `other.spec` are incompatible.
    pub fn intersect(&self, other: &Self) -> Result<Self, DomainError> {
        self.spec.require_compatible(&other.spec)?;
        let allows_null = self.allows_null && other.allows_null;
        let non_null = intersect_non_null(&self.non_null, &other.non_null, self.spec.discrete_axis);
        Ok(Self {
            spec: self.spec.clone(),
            allows_null,
            non_null,
        })
    }

    /// Returns `true` if every value (including `NULL`) permitted by `self` is also permitted by `other`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `self.spec` and `other.spec` are incompatible.
    pub fn is_subset_of(&self, other: &Self) -> Result<bool, DomainError> {
        self.spec.require_compatible(&other.spec)?;
        if self.is_empty() {
            return Ok(true);
        }
        if self.allows_null && !other.allows_null {
            return Ok(false);
        }
        Ok(non_null_is_subset(
            &self.non_null,
            &other.non_null,
            self.spec.discrete_axis,
        ))
    }
}

/// Explanation of a provable contradiction within a recognized typed conjunction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainConflict {
    /// Field identifier (or `"$"` for constant false literal) where the contradiction arose.
    pub field_id: String,
    /// Human-readable description of the contradiction.
    pub reason: String,
}

/// Static satisfiability classification of a normalized [`ScanDemand`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DomainSatisfiability {
    /// At least one candidate row may satisfy the normalized demand.
    Satisfiable,
    /// Recognized typed predicates contradict each other (zero rows can ever pass).
    Unsatisfiable {
        /// First detected contradiction.
        conflict: DomainConflict,
    },
}

/// Alias matching contract tests for [`DomainSatisfiability`].
pub type DemandSatisfiability = DomainSatisfiability;

/// Single candidate coverage slice tested for discharging a normalized [`ScanDemand`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SliceSpec {
    /// Relation covered by this slice.
    pub relation: String,
    /// Analytical layer (`bronze`, `silver`, or `gold`) of the slice.
    pub layer: Layer,
    /// Normalized population domain attested or reconstructed for this slice.
    pub domain: PopulationDomain,
    /// Optional explicit temporal axis pinned on this slice.
    pub temporal_axis: Option<TemporalAxis>,
}

/// Structured reason a candidate [`SliceSpec`] cannot discharge a [`ScanDemand`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum DischargeRefusal {
    /// Slice covers a different relation than the scan demand.
    RelationMismatch {
        /// Required relation name.
        demand_relation: String,
        /// Offered slice relation name.
        slice_relation: String,
    },
    /// Slice covers a different analytical layer (e.g. Bronze cannot discharge Silver).
    LayerMismatch {
        /// Required layer.
        demand_layer: Layer,
        /// Offered slice layer.
        slice_layer: Layer,
    },
    /// Demand and slice operate on conflicting temporal roles (`EVENT_TIME` vs `OBSERVATION_TIME`).
    MixedTemporalBasis {
        /// Temporal role required by the query demand.
        demand_role: TemporalRole,
        /// Temporal role carried by the offered slice.
        slice_role: TemporalRole,
    },
    /// Demand allows `NULL` on `field_id` while the slice excludes `NULL`.
    NullNotCovered {
        /// Field whose `NULL` branch is missing from the slice.
        field_id: String,
    },
    /// Demand admits candidate values outside the offered slice on `field_id`.
    DemandWiderThanSlice {
        /// Field (or `"*"` for full relation) where demand exceeds slice coverage.
        field_id: String,
        /// Diagnostic detail.
        reason: String,
    },
}

/// Outcome of checking whether a single [`SliceSpec`] covers a normalized [`ScanDemand`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DischargeVerdict {
    /// The slice covers every candidate row in the demand on the matching layer and time basis.
    Discharged,
    /// The slice cannot discharge the demand for the stated typed reason.
    Refused(DischargeRefusal),
}

/// Evaluates an RFC 10 [`PopulationDomain`] against a typed row map under SQL 3-valued logic.
///
/// `NULL` never satisfies equality, key-set, or interval constraints; only `unrestricted: true`
/// or an explicit `IS NULL` constraint accepts `NULL` on a constrained field.
#[must_use]
pub fn evaluate_population_domain(
    row: &BTreeMap<String, CanonicalValue>,
    domain: &PopulationDomain,
) -> bool {
    if domain.unrestricted {
        return true;
    }
    for eq in &domain.equalities {
        let Some(actual) = row.get(&eq.field_id) else {
            return false;
        };
        if !canonical_values_equal(actual, &eq.value) {
            return false;
        }
    }
    for ks in &domain.key_sets {
        let Some(actual) = row.get(&ks.field_id) else {
            return false;
        };
        if !ks.values.iter().any(|v| canonical_values_equal(actual, v)) {
            return false;
        }
    }
    for iv in &domain.intervals {
        let Some(actual) = row.get(&iv.field_id) else {
            return false;
        };
        if !matches_half_open_interval(actual, iv) {
            return false;
        }
    }
    for nc in &domain.null_constraints {
        let Some(actual) = row.get(&nc.field_id) else {
            return false;
        };
        let is_null = matches!(actual, CanonicalValue::Null);
        match nc.constraint {
            NullConstraintKind::IsNull if !is_null => return false,
            NullConstraintKind::IsNotNull if is_null => return false,
            NullConstraintKind::IsNull | NullConstraintKind::IsNotNull => {}
        }
    }
    true
}

/// Checks whether a single candidate [`SliceSpec`] can discharge `demand`.
///
/// Rejects relation mismatches, layer mismatches (e.g. Bronze raw rows cannot discharge
/// Silver resolved queries), mixed temporal bases (`EVENT_TIME` vs `OBSERVATION_TIME`),
/// uncovered `NULL` branches, and demands wider than the slice (including widened `LIKE`
/// demands that require the full relation).
///
/// # Errors
///
/// Returns [`DomainError`] if the catalog lacks the relation/fields or `slice` is malformed.
pub fn check_slice_discharge(
    demand: &ScanDemand,
    slice: &SliceSpec,
    catalog: &BTreeMap<String, RelationMeta>,
) -> Result<DischargeVerdict, DomainError> {
    if slice.relation != demand.relation {
        return Ok(DischargeVerdict::Refused(
            DischargeRefusal::RelationMismatch {
                demand_relation: demand.relation.clone(),
                slice_relation: slice.relation.clone(),
            },
        ));
    }
    if slice.layer != demand.layer {
        return Ok(DischargeVerdict::Refused(DischargeRefusal::LayerMismatch {
            demand_layer: demand.layer,
            slice_layer: slice.layer,
        }));
    }
    let Some(rel_meta) = catalog.get(&demand.relation) else {
        return Err(DomainError::UnknownRelation {
            relation: demand.relation.clone(),
        });
    };

    let mut field_types: BTreeMap<&str, SemanticType> = demand
        .fields
        .iter()
        .map(|f| (f.field_id.as_str(), f.semantic_type))
        .collect();
    for (field_id, axis) in &demand.axes {
        field_types
            .entry(field_id.as_str())
            .or_insert(axis.spec.semantic_type);
    }
    let (slice_axes, slice_role) = parse_slice_axes(slice, rel_meta, &field_types)?;

    if let (Some(d_role), Some(s_role)) = (demand.domain.temporal_role, slice_role)
        && d_role != s_role
    {
        return Ok(DischargeVerdict::Refused(
            DischargeRefusal::MixedTemporalBasis {
                demand_role: d_role,
                slice_role: s_role,
            },
        ));
    }

    for (field_id, slice_axis) in &slice_axes {
        if let Some(demand_axis) = demand.axes.get(field_id) {
            demand_axis.spec.require_compatible(&slice_axis.spec)?;
        }
    }

    if matches!(
        demand.satisfiability,
        DemandSatisfiability::Unsatisfiable { .. }
    ) {
        return Ok(DischargeVerdict::Discharged);
    }

    if slice.domain.unrestricted {
        return Ok(DischargeVerdict::Discharged);
    }

    if demand.domain.unrestricted {
        let first_field = slice_axes
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| "*".to_owned());
        return Ok(DischargeVerdict::Refused(
            DischargeRefusal::DemandWiderThanSlice {
                field_id: first_field,
                reason: "demand requires unrestricted full relation".to_owned(),
            },
        ));
    }

    let normalized_demand = parse_domain_axes(&demand.domain, rel_meta, &field_types)?;

    for (field_id, slice_axis) in &slice_axes {
        let demand_axis = normalized_demand
            .get(field_id)
            .cloned()
            .unwrap_or_else(|| AxisDomain::unrestricted(slice_axis.spec.clone()));
        demand_axis.spec.require_compatible(&slice_axis.spec)?;
        if !non_null_is_subset(
            &demand_axis.non_null,
            &slice_axis.non_null,
            demand_axis.spec.discrete_axis,
        ) {
            return Ok(DischargeVerdict::Refused(
                DischargeRefusal::DemandWiderThanSlice {
                    field_id: field_id.clone(),
                    reason: format!("demand on field `{field_id}` exceeds offered slice"),
                },
            ));
        }
        if !demand_axis.is_empty() && demand_axis.allows_null && !slice_axis.allows_null {
            return Ok(DischargeVerdict::Refused(
                DischargeRefusal::NullNotCovered {
                    field_id: field_id.clone(),
                },
            ));
        }
    }

    Ok(DischargeVerdict::Discharged)
}

fn parse_domain_axes(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<&str, SemanticType>,
) -> Result<BTreeMap<String, AxisDomain>, DomainError> {
    let mut inferred_role = domain.temporal_role;
    let mut axes: BTreeMap<String, AxisDomain> = BTreeMap::new();

    parse_domain_equalities(domain, rel_meta, field_types, &mut axes, &mut inferred_role)?;
    parse_domain_key_sets(domain, rel_meta, field_types, &mut axes, &mut inferred_role)?;
    parse_domain_intervals(domain, rel_meta, field_types, &mut axes, &mut inferred_role)?;
    parse_domain_null_constraints(domain, rel_meta, field_types, &mut axes)?;

    Ok(axes)
}

fn parse_slice_axes(
    slice: &SliceSpec,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<&str, SemanticType>,
) -> Result<(BTreeMap<String, AxisDomain>, Option<TemporalRole>), DomainError> {
    let has_constraints = !slice.domain.equalities.is_empty()
        || !slice.domain.key_sets.is_empty()
        || !slice.domain.intervals.is_empty()
        || !slice.domain.null_constraints.is_empty();
    if slice.domain.unrestricted && has_constraints {
        return Err(DomainError::InvalidSlice {
            reason: "unrestricted slice must not declare predicate constraints".to_owned(),
        });
    }
    if !slice.domain.unrestricted && !has_constraints {
        return Err(DomainError::InvalidSlice {
            reason: "non-unrestricted slice must declare at least one predicate constraint"
                .to_owned(),
        });
    }

    let mut inferred_role = resolve_slice_temporal_axis(slice, rel_meta)?;
    let mut axes: BTreeMap<String, AxisDomain> = BTreeMap::new();

    parse_domain_equalities(
        &slice.domain,
        rel_meta,
        field_types,
        &mut axes,
        &mut inferred_role,
    )?;
    parse_domain_key_sets(
        &slice.domain,
        rel_meta,
        field_types,
        &mut axes,
        &mut inferred_role,
    )?;
    parse_domain_intervals(
        &slice.domain,
        rel_meta,
        field_types,
        &mut axes,
        &mut inferred_role,
    )?;
    parse_domain_null_constraints(&slice.domain, rel_meta, field_types, &mut axes)?;

    for (field_id, axis) in &axes {
        if axis.is_empty() {
            return Err(DomainError::InvalidSlice {
                reason: format!(
                    "contradictory slice constraints on field `{field_id}` yield an empty domain"
                ),
            });
        }
    }

    Ok((axes, inferred_role))
}

fn resolve_slice_temporal_axis(
    slice: &SliceSpec,
    rel_meta: &RelationMeta,
) -> Result<Option<TemporalRole>, DomainError> {
    let mut inferred_role = slice.domain.temporal_role;
    if let Some(axis) = &slice.temporal_axis {
        let meta = lookup_field_meta(rel_meta, &axis.field_id)?;
        if meta.temporal_role != Some(axis.temporal_role) {
            return Err(DomainError::InvalidSlice {
                reason: format!(
                    "temporal_axis role {:?} disagrees with catalog field `{}` role {:?}",
                    axis.temporal_role, axis.field_id, meta.temporal_role
                ),
            });
        }
        if let Some(existing) = inferred_role
            && existing != axis.temporal_role
        {
            return Err(DomainError::MixedTemporalBasis {
                first_field: axis.field_id.clone(),
                first_role: existing,
                second_field: axis.field_id.clone(),
                second_role: axis.temporal_role,
            });
        }
        inferred_role = Some(axis.temporal_role);
    }
    Ok(inferred_role)
}

fn parse_domain_equalities(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<&str, SemanticType>,
    axes: &mut BTreeMap<String, AxisDomain>,
    inferred_role: &mut Option<TemporalRole>,
) -> Result<(), DomainError> {
    for eq in &domain.equalities {
        let spec = slice_axis_spec(rel_meta, &eq.field_id, field_types)?;
        validate_slice_value(&eq.field_id, spec.semantic_type, &eq.value, "equality")?;
        record_slice_role(inferred_role, &spec)?;
        let dom = AxisDomain::equality(spec, eq.value.clone());
        merge_axis(axes, dom)?;
    }
    Ok(())
}

fn parse_domain_key_sets(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<&str, SemanticType>,
    axes: &mut BTreeMap<String, AxisDomain>,
    inferred_role: &mut Option<TemporalRole>,
) -> Result<(), DomainError> {
    for ks in &domain.key_sets {
        if ks.values.is_empty() {
            return Err(DomainError::InvalidSlice {
                reason: format!("empty key_set for field `{}`", ks.field_id),
            });
        }
        let spec = slice_axis_spec(rel_meta, &ks.field_id, field_types)?;
        for val in &ks.values {
            validate_slice_value(&ks.field_id, spec.semantic_type, val, "key_set member")?;
        }
        record_slice_role(inferred_role, &spec)?;
        let dom = AxisDomain::key_set(spec, ks.values.clone());
        merge_axis(axes, dom)?;
    }
    Ok(())
}

fn parse_domain_intervals(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<&str, SemanticType>,
    axes: &mut BTreeMap<String, AxisDomain>,
    inferred_role: &mut Option<TemporalRole>,
) -> Result<(), DomainError> {
    for iv in &domain.intervals {
        if iv.lower_inclusive.is_none() && iv.upper_exclusive.is_none() {
            return Err(DomainError::InvalidSlice {
                reason: format!("interval for `{}` must declare a bound", iv.field_id),
            });
        }
        let spec = slice_axis_spec(rel_meta, &iv.field_id, field_types)?;
        if let Some(lo) = &iv.lower_inclusive {
            validate_slice_value(&iv.field_id, spec.semantic_type, lo, "interval lower bound")?;
        }
        if let Some(hi) = &iv.upper_exclusive {
            validate_slice_value(&iv.field_id, spec.semantic_type, hi, "interval upper bound")?;
        }
        if let (Some(lo), Some(hi)) = (&iv.lower_inclusive, &iv.upper_exclusive)
            && compare_canonical_values(lo, hi) != Some(Ordering::Less)
        {
            return Err(DomainError::InvalidSlice {
                reason: format!(
                    "interval for field `{}` must satisfy lowerInclusive < upperExclusive",
                    iv.field_id
                ),
            });
        }
        record_slice_role(inferred_role, &spec)?;
        let lower = iv.lower_inclusive.clone().map(|v| IntervalBound {
            value: v,
            inclusive: true,
        });
        let upper = iv.upper_exclusive.clone().map(|v| IntervalBound {
            value: v,
            inclusive: false,
        });
        let dom = AxisDomain::interval(spec, lower, upper);
        merge_axis(axes, dom)?;
    }
    Ok(())
}

fn parse_domain_null_constraints(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<&str, SemanticType>,
    axes: &mut BTreeMap<String, AxisDomain>,
) -> Result<(), DomainError> {
    for nc in &domain.null_constraints {
        let spec = slice_axis_spec(rel_meta, &nc.field_id, field_types)?;
        let dom = match nc.constraint {
            NullConstraintKind::IsNull => AxisDomain::only_null(spec),
            NullConstraintKind::IsNotNull => AxisDomain::not_null(spec),
        };
        merge_axis(axes, dom)?;
    }
    Ok(())
}

fn validate_slice_value(
    field_id: &str,
    semantic_type: SemanticType,
    value: &CanonicalValue,
    context: &str,
) -> Result<(), DomainError> {
    if matches!(value, CanonicalValue::Null) {
        return Err(DomainError::InvalidSlice {
            reason: format!(
                "{context} for field `{field_id}` must not be NULL; use nullConstraints"
            ),
        });
    }
    value
        .validate_against_schema(semantic_type, false, context)
        .map_err(|err| DomainError::InvalidSlice {
            reason: format!(
                "{context} for field `{field_id}` does not match semantic type \
                 {semantic_type:?}: {err}"
            ),
        })
}

fn record_slice_role(slot: &mut Option<TemporalRole>, spec: &AxisSpec) -> Result<(), DomainError> {
    if let Some(role) = spec.temporal_role {
        if let Some(existing) = *slot
            && existing != role
        {
            return Err(DomainError::MixedTemporalBasis {
                first_field: spec.field_id.clone(),
                first_role: existing,
                second_field: spec.field_id.clone(),
                second_role: role,
            });
        }
        *slot = Some(role);
    }
    Ok(())
}

fn slice_axis_spec(
    rel_meta: &RelationMeta,
    field_id: &str,
    field_types: &BTreeMap<&str, SemanticType>,
) -> Result<AxisSpec, DomainError> {
    let meta = lookup_field_meta(rel_meta, field_id)?;
    let ty = field_types
        .get(field_id)
        .copied()
        .unwrap_or_else(|| default_semantic_type(meta));
    Ok(AxisSpec::from_field_meta(meta, ty))
}

fn lookup_field_meta<'a>(
    rel_meta: &'a RelationMeta,
    field_id: &str,
) -> Result<&'a FieldMeta, DomainError> {
    rel_meta
        .fields
        .get(field_id)
        .ok_or_else(|| DomainError::UnknownField {
            relation: rel_meta.name.clone(),
            field_id: field_id.to_owned(),
        })
}

fn default_semantic_type(meta: &FieldMeta) -> SemanticType {
    if meta.law == MeasureLaw::Ratio || meta.unit == "ratio" {
        SemanticType::ExactRational
    } else if meta.unit == "timestamp" {
        SemanticType::Timestamp
    } else if meta.law == MeasureLaw::Sum || meta.unit == "count" {
        SemanticType::ExactInt
    } else {
        SemanticType::String
    }
}

fn merge_axis(
    axes: &mut BTreeMap<String, AxisDomain>,
    next: AxisDomain,
) -> Result<(), DomainError> {
    let key = next.spec.field_id.clone();
    if let Some(existing) = axes.get(&key) {
        let intersected = existing.intersect(&next)?;
        axes.insert(key, intersected);
    } else {
        axes.insert(key, next);
    }
    Ok(())
}

fn matches_half_open_interval(actual: &CanonicalValue, iv: &FieldInterval) -> bool {
    if matches!(actual, CanonicalValue::Null) {
        return false;
    }
    if let Some(lo) = &iv.lower_inclusive {
        match compare_canonical_values(actual, lo) {
            Some(Ordering::Greater | Ordering::Equal) => {}
            _ => return false,
        }
    }
    if let Some(hi) = &iv.upper_exclusive {
        match compare_canonical_values(actual, hi) {
            Some(Ordering::Less) => {}
            _ => return false,
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Internal NonNullDomain intersection, discrete normalization, and subsetting
// ---------------------------------------------------------------------------

fn normalize_interval(
    mut lower: Option<IntervalBound>,
    mut upper: Option<IntervalBound>,
    axis: DiscreteAxis,
) -> NonNullDomain {
    // Collapse exact closed singleton `[v, v]` before discrete stepping.
    if let (Some(lo), Some(hi)) = (&lower, &upper) {
        match compare_canonical_values(&lo.value, &hi.value) {
            Some(Ordering::Greater) => return NonNullDomain::Empty,
            Some(Ordering::Equal) => {
                if lo.inclusive && hi.inclusive {
                    return NonNullDomain::KeySet(vec![lo.value.clone()]);
                }
                return NonNullDomain::Empty;
            }
            Some(Ordering::Less) | None => {}
        }
    }

    if axis == DiscreteAxis::Bool {
        return normalize_bool_interval(lower.as_ref(), upper.as_ref());
    }

    // Normalize strict lower `> v` -> `>= next(v)` on discrete axes.
    if let Some(lo) = &lower
        && !lo.inclusive
        && let Some(next_val) = step_next_discrete(&lo.value, axis)
    {
        lower = Some(IntervalBound {
            value: next_val,
            inclusive: true,
        });
    }

    // Normalize closed upper `<= v` -> `< next(v)` on discrete axes.
    if let Some(hi) = &upper
        && hi.inclusive
        && let Some(next_val) = step_next_discrete(&hi.value, axis)
    {
        upper = Some(IntervalBound {
            value: next_val,
            inclusive: false,
        });
    }

    if let (Some(lo), Some(hi)) = (&lower, &upper) {
        match compare_canonical_values(&lo.value, &hi.value) {
            Some(Ordering::Greater) => return NonNullDomain::Empty,
            Some(Ordering::Equal) => {
                if lo.inclusive && hi.inclusive {
                    return NonNullDomain::KeySet(vec![lo.value.clone()]);
                }
                return NonNullDomain::Empty;
            }
            Some(Ordering::Less) | None => {}
        }
    }

    if lower.is_none() && upper.is_none() {
        return NonNullDomain::Any;
    }

    NonNullDomain::Interval(TypedInterval { lower, upper })
}

fn normalize_bool_interval(
    lower: Option<&IntervalBound>,
    upper: Option<&IntervalBound>,
) -> NonNullDomain {
    let iv = TypedInterval {
        lower: lower.cloned(),
        upper: upper.cloned(),
    };
    let mut vals = Vec::new();
    for b in [false, true] {
        let v = CanonicalValue::Bool(b);
        if iv.contains(&v) {
            vals.push(v);
        }
    }
    match vals.len() {
        0 => NonNullDomain::Empty,
        2 => NonNullDomain::Any,
        _ => NonNullDomain::KeySet(vals),
    }
}

fn intersect_non_null(a: &NonNullDomain, b: &NonNullDomain, axis: DiscreteAxis) -> NonNullDomain {
    match (a, b) {
        (NonNullDomain::Empty, _) | (_, NonNullDomain::Empty) => NonNullDomain::Empty,
        (NonNullDomain::Any, other) | (other, NonNullDomain::Any) => other.clone(),
        (NonNullDomain::KeySet(xs), NonNullDomain::KeySet(ys)) => {
            let kept: Vec<CanonicalValue> = xs
                .iter()
                .filter(|x| ys.iter().any(|y| canonical_values_equal(x, y)))
                .cloned()
                .collect();
            if kept.is_empty() {
                NonNullDomain::Empty
            } else {
                NonNullDomain::KeySet(kept)
            }
        }
        (NonNullDomain::KeySet(xs), NonNullDomain::Interval(iv))
        | (NonNullDomain::Interval(iv), NonNullDomain::KeySet(xs)) => {
            let kept: Vec<CanonicalValue> = xs.iter().filter(|x| iv.contains(x)).cloned().collect();
            if kept.is_empty() {
                NonNullDomain::Empty
            } else {
                NonNullDomain::KeySet(kept)
            }
        }
        (NonNullDomain::Interval(iv1), NonNullDomain::Interval(iv2)) => {
            let lower = max_lower(iv1.lower.as_ref(), iv2.lower.as_ref());
            let upper = min_upper(iv1.upper.as_ref(), iv2.upper.as_ref());
            normalize_interval(lower, upper, axis)
        }
    }
}

fn max_lower(a: Option<&IntervalBound>, b: Option<&IntervalBound>) -> Option<IntervalBound> {
    match (a, b) {
        (None, other) | (other, None) => other.cloned(),
        (Some(x), Some(y)) => match compare_canonical_values(&x.value, &y.value) {
            Some(Ordering::Less) => Some(y.clone()),
            Some(Ordering::Equal) => Some(IntervalBound {
                value: x.value.clone(),
                inclusive: x.inclusive && y.inclusive,
            }),
            Some(Ordering::Greater) | None => Some(x.clone()),
        },
    }
}

fn min_upper(a: Option<&IntervalBound>, b: Option<&IntervalBound>) -> Option<IntervalBound> {
    match (a, b) {
        (None, other) | (other, None) => other.cloned(),
        (Some(x), Some(y)) => match compare_canonical_values(&x.value, &y.value) {
            Some(Ordering::Greater) => Some(y.clone()),
            Some(Ordering::Equal) => Some(IntervalBound {
                value: x.value.clone(),
                inclusive: x.inclusive && y.inclusive,
            }),
            Some(Ordering::Less) | None => Some(x.clone()),
        },
    }
}

fn non_null_is_subset(a: &NonNullDomain, b: &NonNullDomain, axis: DiscreteAxis) -> bool {
    match (a, b) {
        (NonNullDomain::Empty, _) | (_, NonNullDomain::Any) => true,
        (_, NonNullDomain::Empty) | (NonNullDomain::Any, NonNullDomain::Interval(_)) => false,
        (NonNullDomain::KeySet(xs), NonNullDomain::KeySet(ys)) => xs
            .iter()
            .all(|x| ys.iter().any(|y| canonical_values_equal(x, y))),
        (NonNullDomain::KeySet(xs), NonNullDomain::Interval(iv)) => {
            xs.iter().all(|x| iv.contains(x))
        }
        (NonNullDomain::Interval(iv_a), NonNullDomain::Interval(iv_b)) => {
            interval_is_subset(iv_a, iv_b)
        }
        (NonNullDomain::Interval(iv_a), NonNullDomain::KeySet(ys)) => {
            discrete_interval_subset_of_key_set(iv_a, ys, axis)
        }
        (NonNullDomain::Any, NonNullDomain::KeySet(ys)) => {
            axis == DiscreteAxis::Bool
                && ys.contains(&CanonicalValue::Bool(false))
                && ys.contains(&CanonicalValue::Bool(true))
        }
    }
}

fn interval_is_subset(a: &TypedInterval, b: &TypedInterval) -> bool {
    if let Some(b_lo) = &b.lower {
        let Some(a_lo) = &a.lower else {
            return false;
        };
        let Some(ord) = compare_canonical_values(&a_lo.value, &b_lo.value) else {
            return false;
        };
        let lo_ok = match ord {
            Ordering::Greater => true,
            Ordering::Equal => b_lo.inclusive || !a_lo.inclusive,
            Ordering::Less => false,
        };
        if !lo_ok {
            return false;
        }
    }
    if let Some(b_hi) = &b.upper {
        let Some(a_hi) = &a.upper else {
            return false;
        };
        let Some(ord) = compare_canonical_values(&a_hi.value, &b_hi.value) else {
            return false;
        };
        let hi_ok = match ord {
            Ordering::Less => true,
            Ordering::Equal => b_hi.inclusive || !a_hi.inclusive,
            Ordering::Greater => false,
        };
        if !hi_ok {
            return false;
        }
    }
    true
}

fn discrete_interval_subset_of_key_set(
    iv: &TypedInterval,
    ys: &[CanonicalValue],
    axis: DiscreteAxis,
) -> bool {
    if axis == DiscreteAxis::Dense {
        return false;
    }
    let (Some(lo), Some(hi)) = (&iv.lower, &iv.upper) else {
        return false;
    };
    let mut cur = if lo.inclusive {
        lo.value.clone()
    } else {
        let Some(next) = step_next_discrete(&lo.value, axis) else {
            return false;
        };
        next
    };
    let mut steps = 0usize;
    loop {
        let Some(ord) = compare_canonical_values(&cur, &hi.value) else {
            return false;
        };
        let inside = if hi.inclusive {
            ord != Ordering::Greater
        } else {
            ord == Ordering::Less
        };
        if !inside {
            return true;
        }
        if steps >= ys.len() {
            return false;
        }
        if !ys.iter().any(|y| canonical_values_equal(&cur, y)) {
            return false;
        }
        steps = steps.saturating_add(1);
        let Some(next) = step_next_discrete(&cur, axis) else {
            return false;
        };
        cur = next;
    }
}
