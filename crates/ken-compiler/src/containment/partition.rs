//! Exact multi-axis endpoint partitioning and atomic cell algebra for F06 containment.
//!
//! This module owns decomposing a demanded [`PopulationDomain`] and any intersecting
//! candidate segments into mutually disjoint [`AtomicCell`]s using exact typed cut points
//! (`NegInf`, `At(v)`, `After(v)`, `PosInf`) with separate `NULL` atoms, enforcing explicit
//! endpoint and cell budgets before allocating.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::domain::algebra::{
    AxisDomain, AxisSpec, DomainSatisfiability, IntervalBound, NonNullDomain,
    evaluate_population_domain,
};
use crate::domain::order::{
    DiscreteAxis, canonical_values_equal, compare_canonical_values, is_valid_iso_day,
    step_next_discrete,
};
use crate::domain::solver::ScanDemand;
use crate::evidence::{
    CanonicalValue, CompletenessKind, ContentRef, FieldEquality, FieldInterval,
    FieldNullConstraint, NullConstraintKind, PopulationDomain, SegmentDescriptor, TemporalAxis,
    TypedFieldRef,
};
use crate::ir::SemanticType;
use crate::typecheck::{FieldMeta, MeasureLaw, RelationMeta, TemporalRole};

/// Maximum valid canonical ISO-8601 calendar day (`YYYY-MM-DD`).
const MAX_CALENDAR_DAY: &str = "9999-12-31";

/// Explicit bounds for endpoint partitioning and Cartesian cell generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionBudget {
    /// Maximum unique cut points allowed on any single axis before refusing.
    pub max_endpoints_per_axis: usize,
    /// Maximum atomic cells allowed in the Cartesian partition of one requirement.
    pub max_partition_cells: usize,
    /// Maximum cumulative partitioning work steps before refusing.
    pub max_steps: usize,
}

/// Failure encountered while parsing or partitioning a requirement or segment domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PartitionFailure {
    /// A configured proof budget cap was exceeded.
    BudgetExceeded {
        budget: &'static str,
        observed: usize,
        max: usize,
    },
    /// Domain was malformed or violated catalog constraints.
    MalformedDomain { reason: String },
    /// Domain mixed `EVENT_TIME` and `OBSERVATION_TIME` constraints.
    MixedTemporalBasis {
        first_role: TemporalRole,
        second_role: TemporalRole,
    },
}

/// Extended half-open cut point along a single typed ordered axis.
///
/// On discrete axes (`CalendarDay`, `ExactInt`, `Bool`), `After(v)` is normalized
/// directly to `At(next(v))` whenever a successor exists, preventing phantom open gaps
/// between adjacent discrete values.
#[derive(Debug, Clone, PartialEq)]
pub enum CutPoint {
    /// Unbounded negative infinity (`-∞`).
    NegInf,
    /// Half-open boundary immediately before `value` (`[value, ...)` / `(..., value)`).
    At(CanonicalValue),
    /// Boundary immediately after `value` (`(value, ...)` / `(..., value]`), used for
    /// dense singletons or discrete maximum values lacking a successor.
    After(CanonicalValue),
    /// Unbounded positive infinity (`+∞`).
    PosInf,
}

impl CutPoint {
    /// Constructs a canonical cut point immediately after `value` on `axis`.
    #[must_use]
    pub fn after(value: CanonicalValue, axis: DiscreteAxis) -> Self {
        if let Some(next) = step_next_discrete(&value, axis) {
            Self::At(next)
        } else {
            Self::After(value)
        }
    }

    /// Exact total comparison between two cut points on the same typed axis.
    ///
    /// Returns `None` if the wrapped scalar values have incompatible types.
    #[must_use]
    pub fn cmp_on_axis(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Self::NegInf, Self::NegInf) | (Self::PosInf, Self::PosInf) => Some(Ordering::Equal),
            (Self::NegInf, _) | (_, Self::PosInf) => Some(Ordering::Less),
            (Self::PosInf, _) | (_, Self::NegInf) => Some(Ordering::Greater),
            (Self::At(a), Self::At(b)) | (Self::After(a), Self::After(b)) => {
                compare_canonical_values(a, b)
            }
            (Self::At(a), Self::After(b)) => {
                let ord = compare_canonical_values(a, b)?;
                Some(if ord == Ordering::Equal {
                    Ordering::Less
                } else {
                    ord
                })
            }
            (Self::After(a), Self::At(b)) => {
                let ord = compare_canonical_values(a, b)?;
                Some(if ord == Ordering::Equal {
                    Ordering::Greater
                } else {
                    ord
                })
            }
        }
    }
}

/// One half-open cut span `[lower, upper)` with `lower < upper`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CutSpan {
    pub(crate) lower: CutPoint,
    pub(crate) upper: CutPoint,
}

impl CutSpan {
    /// Returns `true` when `self` completely contains `[atom_lo, atom_hi)`.
    pub(crate) fn contains_span(&self, atom_lo: &CutPoint, atom_hi: &CutPoint) -> bool {
        let lo_ok = matches!(
            self.lower.cmp_on_axis(atom_lo),
            Some(Ordering::Less | Ordering::Equal)
        );
        let hi_ok = matches!(
            atom_hi.cmp_on_axis(&self.upper),
            Some(Ordering::Less | Ordering::Equal)
        );
        lo_ok && hi_ok
    }

    /// Returns `true` when non-null `value` lies inside `[lower, upper)`.
    pub(crate) fn contains_value(&self, value: &CanonicalValue) -> bool {
        if matches!(value, CanonicalValue::Null) {
            return false;
        }
        let lo_ok = match &self.lower {
            CutPoint::NegInf => true,
            CutPoint::PosInf => false,
            CutPoint::At(v) => matches!(
                compare_canonical_values(value, v),
                Some(Ordering::Greater | Ordering::Equal)
            ),
            CutPoint::After(v) => compare_canonical_values(value, v) == Some(Ordering::Greater),
        };
        if !lo_ok {
            return false;
        }
        match &self.upper {
            CutPoint::PosInf => true,
            CutPoint::NegInf => false,
            CutPoint::At(v) => compare_canonical_values(value, v) == Some(Ordering::Less),
            CutPoint::After(v) => matches!(
                compare_canonical_values(value, v),
                Some(Ordering::Less | Ordering::Equal)
            ),
        }
    }
}

/// Single mutually disjoint atomic piece along one typed axis.
#[derive(Debug, Clone, PartialEq)]
pub enum AxisAtom {
    /// The `NULL` branch for this attribute (`field IS NULL`).
    Null,
    /// A non-empty half-open non-null span `[lower, upper)`.
    CutSpan {
        /// Lower cut point.
        lower: CutPoint,
        /// Upper cut point (`lower < upper`).
        upper: CutPoint,
    },
}

impl AxisAtom {
    /// Returns `true` if `value` (including `NULL`) belongs to this atomic piece.
    #[must_use]
    pub fn contains_value(&self, value: &CanonicalValue) -> bool {
        match self {
            Self::Null => matches!(value, CanonicalValue::Null),
            Self::CutSpan { lower, upper } => CutSpan {
                lower: lower.clone(),
                upper: upper.clone(),
            }
            .contains_value(value),
        }
    }
}

/// One mutually disjoint atomic cell in the Cartesian partition of a requirement's domain.
#[derive(Debug, Clone, PartialEq)]
pub struct AtomicCell {
    /// Zero-based deterministic cell index in canonical partition order.
    pub cell_index: usize,
    /// Per-split-axis atomic pieces (sorted by UTF-8 `field_id`).
    pub atoms: BTreeMap<String, AxisAtom>,
    /// Canonical RFC 10 [`PopulationDomain`] representing this cell (exact when
    /// [`Self::domain_is_exact`] is `true`, otherwise a conservative half-open superset of
    /// [`Self::atoms`]).
    pub domain: PopulationDomain,
    /// Whether [`Self::domain`] represents [`Self::atoms`] exactly (`true`) or is a conservative
    /// half-open superset because a dense open-lower (`After(v)`) or non-singleton closed-upper
    /// cut point cannot be expressed in RFC 10 `[lowerInclusive, upperExclusive)` intervals.
    pub domain_is_exact: bool,
    /// Field identifier if this cell represents a `NULL` branch atom (for gap classification).
    pub null_branch_field: Option<String>,
}

/// Parsed typed domain over catalog axes with exact `CutSpan` decomposition.
#[derive(Debug, Clone)]
pub(crate) struct ParsedDomain {
    pub(crate) unrestricted: bool,
    pub(crate) temporal_role: Option<TemporalRole>,
    pub(crate) axes: BTreeMap<String, AxisDomain>,
}

impl ParsedDomain {
    /// Returns the effective [`AxisDomain`] for `field_id` given `spec` (unrestricted if omitted).
    pub(crate) fn axis_or_unrestricted(&self, field_id: &str, spec: &AxisSpec) -> AxisDomain {
        self.axes
            .get(field_id)
            .cloned()
            .unwrap_or_else(|| AxisDomain::unrestricted(spec.clone()))
    }
}

/// Parses a canonical [`PopulationDomain`] into typed [`AxisDomain`]s using `rel_meta` and
/// `field_types`, rejecting contradictory or malformed bounds.
pub(crate) fn parse_population_domain(
    domain: &PopulationDomain,
    temporal_axis: Option<&TemporalAxis>,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, SemanticType>,
) -> Result<ParsedDomain, PartitionFailure> {
    if domain.unrestricted
        && (!domain.equalities.is_empty()
            || !domain.key_sets.is_empty()
            || !domain.intervals.is_empty()
            || !domain.null_constraints.is_empty())
    {
        return Err(PartitionFailure::MalformedDomain {
            reason: "unrestricted domain must not declare predicate constraints".to_owned(),
        });
    }
    if !domain.unrestricted
        && domain.equalities.is_empty()
        && domain.key_sets.is_empty()
        && domain.intervals.is_empty()
        && domain.null_constraints.is_empty()
    {
        return Err(PartitionFailure::MalformedDomain {
            reason: "non-unrestricted domain must declare at least one predicate constraint"
                .to_owned(),
        });
    }

    let mut inferred_role = domain.temporal_role;
    if let Some(axis) = temporal_axis {
        let meta = lookup_field(rel_meta, &axis.field_id)?;
        if meta.temporal_role != Some(axis.temporal_role) {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!(
                    "temporalAxis role {:?} disagrees with catalog field `{}` role {:?}",
                    axis.temporal_role, axis.field_id, meta.temporal_role
                ),
            });
        }
        record_role(&mut inferred_role, axis.temporal_role)?;
    }

    let mut axes: BTreeMap<String, AxisDomain> = BTreeMap::new();
    parse_equalities(domain, rel_meta, field_types, &mut axes, &mut inferred_role)?;
    parse_key_sets(domain, rel_meta, field_types, &mut axes, &mut inferred_role)?;
    parse_intervals(domain, rel_meta, field_types, &mut axes, &mut inferred_role)?;
    parse_null_constraints(domain, rel_meta, field_types, &mut axes)?;

    for (field_id, axis) in &axes {
        if axis.is_empty() {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!("contradictory domain constraints on field `{field_id}`"),
            });
        }
    }

    Ok(ParsedDomain {
        unrestricted: domain.unrestricted,
        temporal_role: inferred_role,
        axes,
    })
}

fn parse_equalities(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, SemanticType>,
    axes: &mut BTreeMap<String, AxisDomain>,
    inferred_role: &mut Option<TemporalRole>,
) -> Result<(), PartitionFailure> {
    for eq in &domain.equalities {
        let spec = resolve_axis_spec(rel_meta, &eq.field_id, field_types)?;
        validate_domain_value(&spec, &eq.value, "equality")?;
        if let Some(role) = spec.temporal_role {
            record_role(inferred_role, role)?;
        }
        let dom = AxisDomain::equality(spec, eq.value.clone());
        if dom.is_empty() {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!("equality on `{}` produced an empty domain", eq.field_id),
            });
        }
        merge_parsed_axis(axes, dom)?;
    }
    Ok(())
}

fn parse_key_sets(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, SemanticType>,
    axes: &mut BTreeMap<String, AxisDomain>,
    inferred_role: &mut Option<TemporalRole>,
) -> Result<(), PartitionFailure> {
    for ks in &domain.key_sets {
        if ks.values.is_empty() {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!("empty key_set for field `{}`", ks.field_id),
            });
        }
        let spec = resolve_axis_spec(rel_meta, &ks.field_id, field_types)?;
        for val in &ks.values {
            validate_domain_value(&spec, val, "key_set member")?;
        }
        if let Some(role) = spec.temporal_role {
            record_role(inferred_role, role)?;
        }
        let dom = AxisDomain::key_set(spec, ks.values.clone());
        if dom.is_empty() {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!("key_set on `{}` produced an empty domain", ks.field_id),
            });
        }
        merge_parsed_axis(axes, dom)?;
    }
    Ok(())
}

fn parse_intervals(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, SemanticType>,
    axes: &mut BTreeMap<String, AxisDomain>,
    inferred_role: &mut Option<TemporalRole>,
) -> Result<(), PartitionFailure> {
    for iv in &domain.intervals {
        if iv.lower_inclusive.is_none() && iv.upper_exclusive.is_none() {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!(
                    "interval on `{}` must declare at least one bound",
                    iv.field_id
                ),
            });
        }
        let spec = resolve_axis_spec(rel_meta, &iv.field_id, field_types)?;
        if let Some(lo) = &iv.lower_inclusive {
            validate_domain_value(&spec, lo, "interval lower bound")?;
        }
        if let Some(hi) = &iv.upper_exclusive {
            validate_domain_value(&spec, hi, "interval upper bound")?;
        }
        if let Some(role) = spec.temporal_role {
            record_role(inferred_role, role)?;
        }
        validate_half_open_bounds(iv, &spec)?;
        let lower = iv.lower_inclusive.clone().map(|v| IntervalBound {
            value: v,
            inclusive: true,
        });
        let upper = iv.upper_exclusive.clone().map(|v| IntervalBound {
            value: v,
            inclusive: false,
        });
        let dom = AxisDomain::interval(spec, lower, upper);
        if dom.is_empty() {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!("interval on `{}` is empty or inverted", iv.field_id),
            });
        }
        merge_parsed_axis(axes, dom)?;
    }
    Ok(())
}

fn parse_null_constraints(
    domain: &PopulationDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, SemanticType>,
    axes: &mut BTreeMap<String, AxisDomain>,
) -> Result<(), PartitionFailure> {
    for nc in &domain.null_constraints {
        let spec = resolve_axis_spec(rel_meta, &nc.field_id, field_types)?;
        let dom = match nc.constraint {
            NullConstraintKind::IsNull => AxisDomain::only_null(spec),
            NullConstraintKind::IsNotNull => AxisDomain::not_null(spec),
        };
        merge_parsed_axis(axes, dom)?;
    }
    Ok(())
}

/// Converts a [`NonNullDomain`] into its canonical sorted list of disjoint [`CutSpan`]s.
pub(crate) fn non_null_to_cut_spans(
    non_null: &NonNullDomain,
    discrete: DiscreteAxis,
) -> Result<Vec<CutSpan>, PartitionFailure> {
    match non_null {
        NonNullDomain::Empty => Ok(Vec::new()),
        NonNullDomain::Any => match discrete {
            DiscreteAxis::Bool => Ok(vec![CutSpan {
                lower: CutPoint::At(CanonicalValue::Bool(false)),
                upper: CutPoint::After(CanonicalValue::Bool(true)),
            }]),
            DiscreteAxis::CalendarDay => Ok(vec![CutSpan {
                lower: CutPoint::NegInf,
                upper: CutPoint::After(CanonicalValue::String(MAX_CALENDAR_DAY.to_owned())),
            }]),
            DiscreteAxis::Dense | DiscreteAxis::ExactInt => Ok(vec![CutSpan {
                lower: CutPoint::NegInf,
                upper: CutPoint::PosInf,
            }]),
        },
        NonNullDomain::Interval(iv) => {
            let lower = match &iv.lower {
                None => {
                    if discrete == DiscreteAxis::Bool {
                        CutPoint::At(CanonicalValue::Bool(false))
                    } else {
                        CutPoint::NegInf
                    }
                }
                Some(b) if b.inclusive => CutPoint::At(b.value.clone()),
                Some(b) => CutPoint::after(b.value.clone(), discrete),
            };
            let upper = match &iv.upper {
                None => match discrete {
                    DiscreteAxis::Bool => CutPoint::After(CanonicalValue::Bool(true)),
                    DiscreteAxis::CalendarDay => {
                        CutPoint::After(CanonicalValue::String(MAX_CALENDAR_DAY.to_owned()))
                    }
                    DiscreteAxis::Dense | DiscreteAxis::ExactInt => CutPoint::PosInf,
                },
                Some(b) if !b.inclusive => CutPoint::At(b.value.clone()),
                Some(b) => CutPoint::after(b.value.clone(), discrete),
            };
            if lower.cmp_on_axis(&upper) != Some(Ordering::Less) {
                return Err(PartitionFailure::MalformedDomain {
                    reason: "interval lower bound is not strictly less than upper bound".to_owned(),
                });
            }
            Ok(vec![CutSpan { lower, upper }])
        }
        NonNullDomain::KeySet(vals) => {
            let mut spans = Vec::with_capacity(vals.len());
            for v in vals {
                spans.push(CutSpan {
                    lower: CutPoint::At(v.clone()),
                    upper: CutPoint::after(v.clone(), discrete),
                });
            }
            Ok(spans)
        }
    }
}

/// Checks whether a candidate segment's [`ParsedDomain`] has a non-empty intersection with `req`.
pub(crate) fn segment_intersects_requirement(
    req: &ParsedDomain,
    seg: &ParsedDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, SemanticType>,
) -> Result<bool, PartitionFailure> {
    let mut all_fields: Vec<&String> = req.axes.keys().chain(seg.axes.keys()).collect();
    all_fields.sort();
    all_fields.dedup();

    for field_id in all_fields {
        let spec = match (req.axes.get(field_id), seg.axes.get(field_id)) {
            (Some(r), _) => r.spec.clone(),
            (None, Some(s)) => s.spec.clone(),
            (None, None) => resolve_axis_spec(rel_meta, field_id, field_types)?,
        };
        let r_axis = req.axis_or_unrestricted(field_id, &spec);
        let s_axis = seg.axis_or_unrestricted(field_id, &spec);
        let inter = r_axis
            .intersect(&s_axis)
            .map_err(|err| PartitionFailure::MalformedDomain {
                reason: err.to_string(),
            })?;
        if inter.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Checks whether a candidate segment's [`ParsedDomain`] is completely contained inside `req`
/// (`seg ⊆ req`), used to prevent overhanging sufficient-statistics cohorts from being sliced
/// (`RFC 10 §4`, `EF05`).
pub(crate) fn segment_subset_of_requirement(
    seg: &ParsedDomain,
    req: &ParsedDomain,
    rel_meta: &RelationMeta,
    field_types: &BTreeMap<String, SemanticType>,
) -> Result<bool, PartitionFailure> {
    if req.unrestricted {
        return Ok(true);
    }
    if seg.unrestricted {
        return Ok(false);
    }
    for (field_id, r_axis) in &req.axes {
        let spec = r_axis.spec.clone();
        let s_axis = seg.axis_or_unrestricted(field_id, &spec);
        let subset =
            s_axis
                .is_subset_of(r_axis)
                .map_err(|err| PartitionFailure::MalformedDomain {
                    reason: err.to_string(),
                })?;
        if !subset {
            return Ok(false);
        }
    }
    let _ = (rel_meta, field_types);
    Ok(true)
}

/// Partitions `req` against all intersecting `segments` into mutually disjoint [`AtomicCell`]s.
///
/// Every returned cell has the property that for every segment `S`, either `S` completely covers
/// the cell or `S` is completely disjoint from it.
pub(crate) fn partition_requirement_domain(
    req_domain: &PopulationDomain,
    req_parsed: &ParsedDomain,
    segments: &[ParsedDomain],
    budget: &PartitionBudget,
    steps_used: &mut usize,
) -> Result<(Vec<AtomicCell>, usize), PartitionFailure> {
    // Identify every axis where at least one intersecting segment restricts or splits `req`.
    let split_specs = collect_split_axis_specs(req_parsed, segments)?;
    if split_specs.is_empty() {
        charge_step(steps_used, 1, budget.max_steps)?;
        let cell = AtomicCell {
            cell_index: 0,
            atoms: BTreeMap::new(),
            domain: req_domain.clone(),
            domain_is_exact: true,
            null_branch_field: None,
        };
        return Ok((vec![cell], 0));
    }

    let mut per_axis_atoms: Vec<(String, DiscreteAxis, Vec<AxisAtom>)> =
        Vec::with_capacity(split_specs.len());
    let mut max_endpoints_observed = 0usize;

    for (field_id, spec) in &split_specs {
        let r_axis = req_parsed.axis_or_unrestricted(field_id, spec);
        let mut clipped_segments = Vec::with_capacity(segments.len());
        for seg in segments {
            let seg_axis = seg.axis_or_unrestricted(field_id, spec);
            let inter =
                r_axis
                    .intersect(&seg_axis)
                    .map_err(|err| PartitionFailure::MalformedDomain {
                        reason: err.to_string(),
                    })?;
            clipped_segments.push(inter);
        }
        let (atoms, endpoints) = build_axis_atoms(
            &r_axis,
            &clipped_segments,
            budget.max_endpoints_per_axis,
            steps_used,
            budget.max_steps,
        )?;
        max_endpoints_observed = max_endpoints_observed.max(endpoints);
        per_axis_atoms.push((field_id.clone(), spec.discrete_axis, atoms));
    }

    // Pre-check Cartesian cell count BEFORE allocating.
    let mut total_cells = 1usize;
    for (_, _, atoms) in &per_axis_atoms {
        total_cells = total_cells.saturating_mul(atoms.len());
        if total_cells > budget.max_partition_cells {
            return Err(PartitionFailure::BudgetExceeded {
                budget: "maxPartitionCells",
                observed: total_cells,
                max: budget.max_partition_cells,
            });
        }
    }

    let mut combos: Vec<BTreeMap<String, AxisAtom>> = vec![BTreeMap::new()];
    for (field_id, _, atoms) in &per_axis_atoms {
        let mut next = Vec::with_capacity(combos.len().saturating_mul(atoms.len()));
        for prefix in &combos {
            for atom in atoms {
                charge_step(steps_used, 1, budget.max_steps)?;
                let mut entry = prefix.clone();
                entry.insert(field_id.clone(), atom.clone());
                next.push(entry);
            }
        }
        combos = next;
    }

    let mut cells = Vec::with_capacity(combos.len());
    for (idx, atoms) in combos.into_iter().enumerate() {
        let null_branch_field = atoms
            .iter()
            .find(|(_, a)| matches!(a, AxisAtom::Null))
            .map(|(f, _)| f.clone());
        let (domain, domain_is_exact) =
            build_cell_population_domain(req_domain, &atoms, &split_specs);
        cells.push(AtomicCell {
            cell_index: idx,
            atoms,
            domain,
            domain_is_exact,
            null_branch_field,
        });
    }

    Ok((cells, max_endpoints_observed))
}

/// Tests whether a candidate segment `seg` completely covers every axis of `cell`.
pub(crate) fn segment_covers_cell(
    seg: &ParsedDomain,
    req_parsed: &ParsedDomain,
    cell: &AtomicCell,
) -> Result<bool, PartitionFailure> {
    if seg.unrestricted {
        return Ok(true);
    }

    // Check every split axis atom first.
    for (field_id, atom) in &cell.atoms {
        let Some(s_axis) = seg.axes.get(field_id) else {
            continue; // Unrestricted on this field => covers every atom including NULL.
        };
        if !axis_covers_atom(s_axis, atom)? {
            return Ok(false);
        }
    }

    // Check every unsplit axis constrained by `seg`: `req` must already be a subset of `seg`.
    for (field_id, s_axis) in &seg.axes {
        if cell.atoms.contains_key(field_id) {
            continue;
        }
        let r_axis = req_parsed.axis_or_unrestricted(field_id, &s_axis.spec);
        let is_sub =
            r_axis
                .is_subset_of(s_axis)
                .map_err(|err| PartitionFailure::MalformedDomain {
                    reason: err.to_string(),
                })?;
        if !is_sub {
            return Ok(false);
        }
    }

    Ok(true)
}

/// Evaluates whether a typed row matches an [`AtomicCell`].
#[must_use]
pub(crate) fn evaluate_atomic_cell(
    row: &BTreeMap<String, CanonicalValue>,
    cell: &AtomicCell,
) -> bool {
    // Check exact split-axis atoms first (handles open/After bounds accurately).
    for (field_id, atom) in &cell.atoms {
        let Some(val) = row.get(field_id) else {
            return false;
        };
        if !atom.contains_value(val) {
            return false;
        }
    }

    // Check remaining unsplit constraints from `cell.domain`.
    if cell.domain.unrestricted {
        return true;
    }
    for eq in &cell.domain.equalities {
        if cell.atoms.contains_key(&eq.field_id) {
            continue;
        }
        let Some(val) = row.get(&eq.field_id) else {
            return false;
        };
        if !canonical_values_equal(val, &eq.value) {
            return false;
        }
    }
    for ks in &cell.domain.key_sets {
        if cell.atoms.contains_key(&ks.field_id) {
            continue;
        }
        let Some(val) = row.get(&ks.field_id) else {
            return false;
        };
        if !ks.values.iter().any(|v| canonical_values_equal(val, v)) {
            return false;
        }
    }
    for iv in &cell.domain.intervals {
        if cell.atoms.contains_key(&iv.field_id) {
            continue;
        }
        let Some(val) = row.get(&iv.field_id) else {
            return false;
        };
        let span = CutSpan {
            lower: iv
                .lower_inclusive
                .clone()
                .map_or(CutPoint::NegInf, CutPoint::At),
            upper: iv
                .upper_exclusive
                .clone()
                .map_or(CutPoint::PosInf, CutPoint::At),
        };
        if !span.contains_value(val) {
            return false;
        }
    }
    for nc in &cell.domain.null_constraints {
        if cell.atoms.contains_key(&nc.field_id) {
            continue;
        }
        let Some(val) = row.get(&nc.field_id) else {
            return false;
        };
        let is_null = matches!(val, CanonicalValue::Null);
        match nc.constraint {
            NullConstraintKind::IsNull if !is_null => return false,
            NullConstraintKind::IsNotNull if is_null => return false,
            NullConstraintKind::IsNull | NullConstraintKind::IsNotNull => {}
        }
    }
    true
}

/// Builds the field-type map from requirement `TypedFieldRef`s and catalog metadata.
pub(crate) fn field_types_from_refs(fields: &[TypedFieldRef]) -> BTreeMap<String, SemanticType> {
    fields
        .iter()
        .map(|f| (f.field_id.clone(), f.semantic_type))
        .collect()
}

/// Merges requirement field types with additional typed fields declared on a candidate segment.
pub(crate) fn merged_field_types(
    base: &BTreeMap<String, SemanticType>,
    extra: &[TypedFieldRef],
) -> BTreeMap<String, SemanticType> {
    let mut merged = base.clone();
    for field in extra {
        merged
            .entry(field.field_id.clone())
            .or_insert(field.semantic_type);
    }
    merged
}

fn axis_covers_atom(axis: &AxisDomain, atom: &AxisAtom) -> Result<bool, PartitionFailure> {
    match atom {
        AxisAtom::Null => Ok(axis.allows_null),
        AxisAtom::CutSpan { lower, upper } => {
            let spans = non_null_to_cut_spans(&axis.non_null, axis.spec.discrete_axis)?;
            Ok(spans.iter().any(|s| s.contains_span(lower, upper)))
        }
    }
}

fn collect_split_axis_specs(
    req_parsed: &ParsedDomain,
    segments: &[ParsedDomain],
) -> Result<BTreeMap<String, AxisSpec>, PartitionFailure> {
    let mut specs: BTreeMap<String, AxisSpec> = BTreeMap::new();
    for seg in segments {
        for (field_id, s_axis) in &seg.axes {
            let r_axis = req_parsed.axis_or_unrestricted(field_id, &s_axis.spec);
            let req_sub_seg =
                r_axis
                    .is_subset_of(s_axis)
                    .map_err(|err| PartitionFailure::MalformedDomain {
                        reason: err.to_string(),
                    })?;
            if !req_sub_seg {
                specs.insert(field_id.clone(), r_axis.spec);
            }
        }
    }
    Ok(specs)
}

fn build_axis_atoms(
    req_axis: &AxisDomain,
    seg_axes: &[AxisDomain],
    max_endpoints: usize,
    steps_used: &mut usize,
    max_steps: usize,
) -> Result<(Vec<AxisAtom>, usize), PartitionFailure> {
    let discrete = req_axis.spec.discrete_axis;
    let mut atoms = Vec::new();
    if req_axis.allows_null {
        atoms.push(AxisAtom::Null);
    }

    let req_spans = non_null_to_cut_spans(&req_axis.non_null, discrete)?;
    if req_spans.is_empty() {
        return Ok((atoms, 0));
    }

    let mut cut_points: Vec<CutPoint> = Vec::new();
    for span in &req_spans {
        cut_points.push(span.lower.clone());
        cut_points.push(span.upper.clone());
    }
    for s_axis in seg_axes {
        let s_spans = non_null_to_cut_spans(&s_axis.non_null, discrete)?;
        for span in s_spans {
            cut_points.push(span.lower);
            cut_points.push(span.upper);
        }
        charge_step(steps_used, 1, max_steps)?;
    }

    // Sort and deduplicate cut points in exact axis order.
    cut_points.sort_by(|a, b| a.cmp_on_axis(b).unwrap_or(Ordering::Equal));
    cut_points.dedup_by(|a, b| a.cmp_on_axis(b) == Some(Ordering::Equal));

    if cut_points.len() > max_endpoints {
        return Err(PartitionFailure::BudgetExceeded {
            budget: "maxEndpointsPerAxis",
            observed: cut_points.len(),
            max: max_endpoints,
        });
    }

    for pair in cut_points.windows(2) {
        if let [lo, hi] = pair {
            charge_step(steps_used, 1, max_steps)?;
            if lo.cmp_on_axis(hi) != Some(Ordering::Less) {
                continue;
            }
            if req_spans.iter().any(|rs| rs.contains_span(lo, hi)) {
                atoms.push(AxisAtom::CutSpan {
                    lower: lo.clone(),
                    upper: hi.clone(),
                });
            }
        }
    }

    Ok((atoms, cut_points.len()))
}

fn build_cell_population_domain(
    base: &PopulationDomain,
    atoms: &BTreeMap<String, AxisAtom>,
    split_specs: &BTreeMap<String, AxisSpec>,
) -> (PopulationDomain, bool) {
    let mut equalities: Vec<FieldEquality> = base
        .equalities
        .iter()
        .filter(|e| !atoms.contains_key(&e.field_id))
        .cloned()
        .collect();
    let key_sets: Vec<_> = base
        .key_sets
        .iter()
        .filter(|k| !atoms.contains_key(&k.field_id))
        .cloned()
        .collect();
    let mut intervals: Vec<FieldInterval> = base
        .intervals
        .iter()
        .filter(|i| !atoms.contains_key(&i.field_id))
        .cloned()
        .collect();
    let mut null_constraints: Vec<FieldNullConstraint> = base
        .null_constraints
        .iter()
        .filter(|n| !atoms.contains_key(&n.field_id))
        .cloned()
        .collect();
    let mut domain_is_exact = true;

    for (field_id, atom) in atoms {
        match atom {
            AxisAtom::Null => {
                null_constraints.push(FieldNullConstraint {
                    field_id: field_id.clone(),
                    constraint: NullConstraintKind::IsNull,
                });
            }
            AxisAtom::CutSpan { lower, upper } => {
                let discrete = split_specs
                    .get(field_id)
                    .map_or(DiscreteAxis::Dense, |spec| spec.discrete_axis);
                let span_exact = lower_cut_span_to_domain(
                    field_id,
                    lower,
                    upper,
                    discrete,
                    &mut equalities,
                    &mut intervals,
                    &mut null_constraints,
                );
                domain_is_exact &= span_exact;
            }
        }
    }

    equalities.sort_by(|a, b| a.field_id.as_bytes().cmp(b.field_id.as_bytes()));
    intervals.sort_by(|a, b| a.field_id.as_bytes().cmp(b.field_id.as_bytes()));
    null_constraints.sort_by(|a, b| a.field_id.as_bytes().cmp(b.field_id.as_bytes()));

    let unrestricted = equalities.is_empty()
        && key_sets.is_empty()
        && intervals.is_empty()
        && null_constraints.is_empty();

    (
        PopulationDomain {
            equalities,
            key_sets,
            intervals,
            null_constraints,
            temporal_role: if unrestricted {
                None
            } else {
                base.temporal_role
            },
            unrestricted,
        },
        domain_is_exact,
    )
}

fn validate_half_open_bounds(iv: &FieldInterval, spec: &AxisSpec) -> Result<(), PartitionFailure> {
    if let (Some(lo), Some(hi)) = (&iv.lower_inclusive, &iv.upper_exclusive) {
        let Some(ord) = compare_canonical_values(lo, hi) else {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!(
                    "interval bounds on `{}` have incompatible types",
                    spec.field_id
                ),
            });
        };
        if ord != Ordering::Less {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!(
                    "half-open interval on `{}` must have lowerInclusive < upperExclusive",
                    spec.field_id
                ),
            });
        }
    }
    Ok(())
}

fn merge_parsed_axis(
    axes: &mut BTreeMap<String, AxisDomain>,
    next: AxisDomain,
) -> Result<(), PartitionFailure> {
    let key = next.spec.field_id.clone();
    if let Some(existing) = axes.get(&key) {
        let combined =
            existing
                .intersect(&next)
                .map_err(|err| PartitionFailure::MalformedDomain {
                    reason: err.to_string(),
                })?;
        axes.insert(key, combined);
    } else {
        axes.insert(key, next);
    }
    Ok(())
}

fn record_role(
    slot: &mut Option<TemporalRole>,
    next: TemporalRole,
) -> Result<(), PartitionFailure> {
    if let Some(existing) = *slot
        && existing != next
    {
        return Err(PartitionFailure::MixedTemporalBasis {
            first_role: existing,
            second_role: next,
        });
    }
    *slot = Some(next);
    Ok(())
}

fn lookup_field<'a>(
    rel_meta: &'a RelationMeta,
    field_id: &str,
) -> Result<&'a FieldMeta, PartitionFailure> {
    rel_meta
        .fields
        .get(field_id)
        .ok_or_else(|| PartitionFailure::MalformedDomain {
            reason: format!(
                "unknown field `{field_id}` in catalog relation `{}`",
                rel_meta.name
            ),
        })
}

/// Lowers an exact cut span `[lower, upper)` to RFC 10 [`PopulationDomain`] constraints.
///
/// Returns `true` when the emitted RFC 10 constraint represents `[lower, upper)` on `discrete`
/// exactly, or `false` when it is a conservative half-open superset (for example, a dense
/// open-lower span `(k, z)` lowered as `[k, z)` because RFC 10 intervals only support
/// `lowerInclusive` and `upperExclusive`). Exact cut bounds remain preserved in [`AtomicCell`].
fn lower_cut_span_to_domain(
    field_id: &str,
    lower: &CutPoint,
    upper: &CutPoint,
    discrete: DiscreteAxis,
    equalities: &mut Vec<FieldEquality>,
    intervals: &mut Vec<FieldInterval>,
    null_constraints: &mut Vec<FieldNullConstraint>,
) -> bool {
    let norm_lower = match lower {
        CutPoint::After(v) => {
            step_next_discrete(v, discrete).map_or_else(|| lower.clone(), CutPoint::At)
        }
        other => other.clone(),
    };
    let norm_upper = match upper {
        CutPoint::After(v) => {
            step_next_discrete(v, discrete).map_or_else(|| upper.clone(), CutPoint::At)
        }
        other => other.clone(),
    };

    match (&norm_lower, &norm_upper) {
        (CutPoint::At(lo), CutPoint::After(hi)) if canonical_values_equal(lo, hi) => {
            equalities.push(FieldEquality {
                field_id: field_id.to_owned(),
                value: lo.clone(),
            });
            true
        }
        (CutPoint::At(CanonicalValue::Bool(false)), CutPoint::At(CanonicalValue::Bool(true)))
            if discrete == DiscreteAxis::Bool =>
        {
            equalities.push(FieldEquality {
                field_id: field_id.to_owned(),
                value: CanonicalValue::Bool(false),
            });
            true
        }
        (CutPoint::NegInf, CutPoint::PosInf)
        | (
            CutPoint::At(CanonicalValue::Bool(false)) | CutPoint::NegInf,
            CutPoint::After(CanonicalValue::Bool(true)),
        ) => {
            null_constraints.push(FieldNullConstraint {
                field_id: field_id.to_owned(),
                constraint: NullConstraintKind::IsNotNull,
            });
            true
        }
        (CutPoint::NegInf, CutPoint::After(CanonicalValue::String(day)))
            if discrete == DiscreteAxis::CalendarDay && day == MAX_CALENDAR_DAY =>
        {
            null_constraints.push(FieldNullConstraint {
                field_id: field_id.to_owned(),
                constraint: NullConstraintKind::IsNotNull,
            });
            true
        }
        _ => {
            let lower_exact = !matches!(norm_lower, CutPoint::After(_));
            let upper_exact = match &norm_upper {
                CutPoint::At(_) | CutPoint::PosInf => true,
                CutPoint::After(CanonicalValue::String(day))
                    if discrete == DiscreteAxis::CalendarDay && day == MAX_CALENDAR_DAY =>
                {
                    true
                }
                CutPoint::After(CanonicalValue::Bool(true)) if discrete == DiscreteAxis::Bool => {
                    true
                }
                CutPoint::After(_) | CutPoint::NegInf => false,
            };
            let lower_inclusive = match &norm_lower {
                CutPoint::At(v) | CutPoint::After(v) => Some(v.clone()),
                CutPoint::NegInf | CutPoint::PosInf => None,
            };
            // Never lower an inclusive/after upper cut point to an exclusive `upper_exclusive`,
            // which would silently drop the boundary value (e.g. CalendarDay("9999-12-31") or a
            // dense closed upper point). Exact cell bounds are preserved in `AtomicCell`.
            let upper_exclusive = match &norm_upper {
                CutPoint::At(v) => Some(v.clone()),
                CutPoint::After(_) | CutPoint::NegInf | CutPoint::PosInf => None,
            };
            if lower_inclusive.is_none() && upper_exclusive.is_none() {
                null_constraints.push(FieldNullConstraint {
                    field_id: field_id.to_owned(),
                    constraint: NullConstraintKind::IsNotNull,
                });
            } else {
                intervals.push(FieldInterval {
                    field_id: field_id.to_owned(),
                    lower_inclusive,
                    upper_exclusive,
                });
            }
            lower_exact && upper_exact
        }
    }
}

fn validate_domain_value(
    spec: &AxisSpec,
    value: &CanonicalValue,
    context: &str,
) -> Result<(), PartitionFailure> {
    if matches!(value, CanonicalValue::Null) {
        return Err(PartitionFailure::MalformedDomain {
            reason: format!(
                "{context} on `{}` must not be NULL; use nullConstraints",
                spec.field_id
            ),
        });
    }
    value
        .validate_against_schema(spec.semantic_type, false, context)
        .map_err(|err| PartitionFailure::MalformedDomain {
            reason: format!(
                "{context} on `{}` violates semantic type {:?}: {err}",
                spec.field_id, spec.semantic_type
            ),
        })?;
    if spec.discrete_axis == DiscreteAxis::CalendarDay {
        let valid_day = matches!(value, CanonicalValue::String(day) if is_valid_iso_day(day));
        if !valid_day {
            return Err(PartitionFailure::MalformedDomain {
                reason: format!(
                    "{context} on CalendarDay field `{}` must be a valid ISO-8601 YYYY-MM-DD date",
                    spec.field_id
                ),
            });
        }
    }
    Ok(())
}

fn resolve_axis_spec(
    rel_meta: &RelationMeta,
    field_id: &str,
    field_types: &BTreeMap<String, SemanticType>,
) -> Result<AxisSpec, PartitionFailure> {
    let meta = lookup_field(rel_meta, field_id)?;
    let ty = field_types
        .get(field_id)
        .copied()
        .unwrap_or_else(|| default_semantic_type(meta));
    Ok(AxisSpec::from_field_meta(meta, ty))
}

fn default_semantic_type(meta: &FieldMeta) -> SemanticType {
    if meta.law == MeasureLaw::Ratio || meta.unit == "ratio" {
        SemanticType::ExactRational
    } else if meta.unit == "timestamp" {
        SemanticType::Timestamp
    } else if meta.law == MeasureLaw::Sum || meta.unit == "count" {
        SemanticType::ExactInt
    } else if meta.unit == "bool" || meta.quantity_kind == "Boolean" {
        SemanticType::Bool
    } else {
        SemanticType::String
    }
}

const fn charge_step(used: &mut usize, delta: usize, max: usize) -> Result<(), PartitionFailure> {
    let next = used.saturating_add(delta);
    if next > max {
        return Err(PartitionFailure::BudgetExceeded {
            budget: "maxProofSteps",
            observed: next,
            max,
        });
    }
    *used = next;
    Ok(())
}

/// Outcome of discharging a normalized [`ScanDemand`] across multiple local
/// [`SegmentDescriptor`]s using exact F06 multi-axis endpoint partitioning (`EF02`, `EF03`, `Z01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultiSegmentDischarge {
    /// Every atomic partition cell of every demand cell is covered by at least one valid
    /// complete local segment (including certified `EmptyCompleteRange` segments verified
    /// empty against embedded resolved rows).
    Discharged {
        /// Canonical UTF-8 sorted unique segment IDs supplying the discharged cells.
        covering_segment_ids: Vec<String>,
    },
    /// One or more atomic partition cells lacked verified complete coverage.
    RequiresEvidence {
        /// Number of uncovered atomic cells observed.
        uncovered_cells: usize,
    },
    /// Contradictory coverage (such as an `EmptyCompleteRange` segment containing rows),
    /// malformed domain, mixed temporal basis, or partition budget exhaustion.
    Rejected {
        /// Safe internal refusal reason (consumer surfaces apply disclosure policy).
        reason: String,
    },
}

fn segment_supplies_required_fields(seg: &SegmentDescriptor, required: &[TypedFieldRef]) -> bool {
    if seg.completeness_kind == CompletenessKind::EmptyCompleteRange {
        return true;
    }
    let seg_map: BTreeMap<&str, &TypedFieldRef> = seg
        .fields
        .iter()
        .map(|f| (f.field_id.as_str(), f))
        .collect();
    required.iter().all(|req| {
        seg_map.get(req.field_id.as_str()).is_some_and(|cand| {
            cand.semantic_type == req.semantic_type
                && cand.unit == req.unit
                && cand.currency == req.currency
                && cand.temporal_role == req.temporal_role
        })
    })
}

fn collect_discharge_candidates<'a>(
    demand: &ScanDemand,
    segments: &'a [SegmentDescriptor],
    unestablished_segment_ids: &BTreeSet<String>,
    resolved_rows: &[BTreeMap<String, CanonicalValue>],
    rel_meta: &RelationMeta,
    demand_field_types: &BTreeMap<String, SemanticType>,
) -> Result<Vec<(&'a SegmentDescriptor, ParsedDomain)>, String> {
    let demand_temporal_role = demand.domain.temporal_role;
    let mut candidates = Vec::new();
    for seg in segments {
        if seg.relation != demand.relation
            || seg.layer != demand.layer
            || unestablished_segment_ids.contains(&seg.segment_id)
            || !matches!(seg.content_ref, ContentRef::Local { .. })
            || !matches!(
                seg.completeness_kind,
                CompletenessKind::CompleteRange
                    | CompletenessKind::CompleteRelation
                    | CompletenessKind::CompleteKeySet
                    | CompletenessKind::EmptyCompleteRange
            )
            || seg.grain != rel_meta.grain
            || !segment_supplies_required_fields(seg, &demand.fields)
        {
            continue;
        }

        let seg_types = merged_field_types(demand_field_types, &seg.fields);
        let parsed = parse_population_domain(
            &seg.domain,
            seg.temporal_axis.as_ref(),
            rel_meta,
            &seg_types,
        )
        .map_err(|err| format!("invalid coverage segment {:?}: {err:?}", seg.segment_id))?;

        if let (Some(req_role), Some(seg_role)) = (
            demand_temporal_role,
            seg.temporal_axis
                .as_ref()
                .map(|a| a.temporal_role)
                .or(parsed.temporal_role),
        ) && req_role != seg_role
        {
            continue;
        }

        if seg.completeness_kind == CompletenessKind::EmptyCompleteRange
            && resolved_rows
                .iter()
                .any(|row| evaluate_population_domain(row, &seg.domain))
        {
            return Err(format!(
                "EmptyCompleteRange segment {:?} contradicts non-empty resolved rows",
                seg.segment_id
            ));
        }

        candidates.push((seg, parsed));
    }
    candidates.sort_by(|(a, _), (b, _)| a.segment_id.cmp(&b.segment_id));
    Ok(candidates)
}

fn discharge_demand_cell(
    cell: &crate::domain::solver::DemandCell,
    candidates: &[(&SegmentDescriptor, ParsedDomain)],
    rel_meta: &RelationMeta,
    demand_field_types: &BTreeMap<String, SemanticType>,
    budget: &PartitionBudget,
    steps_used: &mut usize,
    covering_segment_ids: &mut BTreeSet<String>,
) -> Result<usize, String> {
    let req_parsed = parse_population_domain(&cell.domain, None, rel_meta, demand_field_types)
        .map_err(|err| format!("invalid demand cell {:?}: {err:?}", cell.cell_id))?;

    let mut intersecting: Vec<(&SegmentDescriptor, ParsedDomain)> = Vec::new();
    for (seg, seg_parsed) in candidates {
        let seg_types = merged_field_types(demand_field_types, &seg.fields);
        let hits = segment_intersects_requirement(&req_parsed, seg_parsed, rel_meta, &seg_types)
            .map_err(|err| format!("segment intersection failed: {err:?}"))?;
        if hits {
            intersecting.push((*seg, seg_parsed.clone()));
        }
    }
    if intersecting.is_empty() {
        return Ok(1);
    }

    let intersecting_domains: Vec<ParsedDomain> =
        intersecting.iter().map(|(_, p)| p.clone()).collect();
    let (atomic_cells, _) = partition_requirement_domain(
        &cell.domain,
        &req_parsed,
        &intersecting_domains,
        budget,
        steps_used,
    )
    .map_err(|err| format!("demand partition failed: {err:?}"))?;

    let mut uncovered = 0usize;
    for atomic in &atomic_cells {
        let mut supplier_id: Option<&str> = None;
        for (seg, seg_parsed) in &intersecting {
            let covers = segment_covers_cell(seg_parsed, &req_parsed, atomic)
                .map_err(|err| format!("cell coverage check failed: {err:?}"))?;
            if covers {
                supplier_id = Some(seg.segment_id.as_str());
                break;
            }
        }
        if let Some(id) = supplier_id {
            covering_segment_ids.insert(id.to_owned());
        } else {
            uncovered = uncovered.saturating_add(1);
        }
    }
    Ok(uncovered)
}

/// Discharges `demand` against local `segments` using exact multi-axis endpoint
/// partitioning (`F06` / `EF02` / `EF03` / `Z01`).
///
/// Enforces fail-closed checks:
/// - Only `ContentRef::Local` segments with complete row/empty-range kinds
///   (`CompleteRange`, `CompleteRelation`, `CompleteKeySet`, `EmptyCompleteRange`) and
///   not listed in `unestablished_segment_ids` may supply coverage.
/// - Every `EmptyCompleteRange` segment is checked against `resolved_rows`; any row
///   falling inside a claimed empty range rejects fail-closed as contradictory coverage.
/// - Temporal role conflicts and malformed segment domains reject fail-closed.
/// - Every demand cell is partitioned against all intersecting candidates and every
///   atomic cell must be covered by at least one valid candidate segment.
#[must_use]
pub fn discharge_demand_over_segments(
    demand: &ScanDemand,
    segments: &[SegmentDescriptor],
    unestablished_segment_ids: &BTreeSet<String>,
    resolved_rows: &[BTreeMap<String, CanonicalValue>],
    catalog: &BTreeMap<String, RelationMeta>,
    budget: PartitionBudget,
) -> MultiSegmentDischarge {
    let Some(rel_meta) = catalog.get(&demand.relation) else {
        return MultiSegmentDischarge::Rejected {
            reason: format!("unknown relation {:?} in catalog", demand.relation),
        };
    };

    let demand_field_types = field_types_from_refs(&demand.fields);
    let candidates = match collect_discharge_candidates(
        demand,
        segments,
        unestablished_segment_ids,
        resolved_rows,
        rel_meta,
        &demand_field_types,
    ) {
        Ok(c) => c,
        Err(reason) => return MultiSegmentDischarge::Rejected { reason },
    };

    if matches!(
        demand.satisfiability,
        DomainSatisfiability::Unsatisfiable { .. }
    ) {
        return MultiSegmentDischarge::Discharged {
            covering_segment_ids: Vec::new(),
        };
    }

    if candidates.is_empty() {
        return MultiSegmentDischarge::RequiresEvidence {
            uncovered_cells: demand.cells.len().max(1),
        };
    }

    let mut steps_used = 0usize;
    let mut uncovered_cells = 0usize;
    let mut covering_segment_ids = BTreeSet::new();

    for cell in &demand.cells {
        match discharge_demand_cell(
            cell,
            &candidates,
            rel_meta,
            &demand_field_types,
            &budget,
            &mut steps_used,
            &mut covering_segment_ids,
        ) {
            Ok(uncovered) => uncovered_cells = uncovered_cells.saturating_add(uncovered),
            Err(reason) => return MultiSegmentDischarge::Rejected { reason },
        }
    }

    if uncovered_cells > 0 {
        MultiSegmentDischarge::RequiresEvidence { uncovered_cells }
    } else {
        MultiSegmentDischarge::Discharged {
            covering_segment_ids: covering_segment_ids.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::evidence::FieldKeySet;
    use crate::typecheck::MeasureLaw;

    use super::*;

    fn test_relation() -> RelationMeta {
        let mut fields = BTreeMap::new();
        fields.insert(
            "repo".to_owned(),
            FieldMeta {
                field_id: "repo".to_owned(),
                quantity_kind: "RepoId".to_owned(),
                unit: "id".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        );
        fields.insert(
            "score".to_owned(),
            FieldMeta {
                field_id: "score".to_owned(),
                quantity_kind: "Score".to_owned(),
                unit: "score".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        );
        fields.insert(
            "day".to_owned(),
            FieldMeta {
                field_id: "day".to_owned(),
                quantity_kind: "CalendarDay".to_owned(),
                unit: "day".to_owned(),
                currency: None,
                temporal_role: Some(TemporalRole::EventTime),
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        );
        RelationMeta {
            name: "test_rel".to_owned(),
            grain: vec!["repo".to_owned(), "day".to_owned()],
            fields,
        }
    }

    #[test]
    fn parse_population_domain_rejects_nonfinite_float_nul_string_empty_key_set_and_empty_interval()
    {
        let rel = test_relation();
        let types = BTreeMap::from([
            ("repo".to_owned(), SemanticType::String),
            ("score".to_owned(), SemanticType::Binary64Finite),
            ("day".to_owned(), SemanticType::String),
        ]);

        let nonfinite = PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "score".to_owned(),
                value: CanonicalValue::Binary64Finite(f64::NAN),
            }],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: false,
        };
        assert!(matches!(
            parse_population_domain(&nonfinite, None, &rel, &types),
            Err(PartitionFailure::MalformedDomain { .. })
        ));

        let nul_str = PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "repo".to_owned(),
                value: CanonicalValue::String("bad\0repo".to_owned()),
            }],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: false,
        };
        assert!(matches!(
            parse_population_domain(&nul_str, None, &rel, &types),
            Err(PartitionFailure::MalformedDomain { .. })
        ));

        let empty_ks = PopulationDomain {
            equalities: vec![],
            key_sets: vec![FieldKeySet {
                field_id: "repo".to_owned(),
                values: vec![],
            }],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: false,
        };
        assert!(matches!(
            parse_population_domain(&empty_ks, None, &rel, &types),
            Err(PartitionFailure::MalformedDomain { .. })
        ));

        let empty_iv = PopulationDomain {
            equalities: vec![],
            key_sets: vec![],
            intervals: vec![FieldInterval {
                field_id: "day".to_owned(),
                lower_inclusive: None,
                upper_exclusive: None,
            }],
            null_constraints: vec![],
            temporal_role: Some(TemporalRole::EventTime),
            unrestricted: false,
        };
        assert!(matches!(
            parse_population_domain(&empty_iv, None, &rel, &types),
            Err(PartitionFailure::MalformedDomain { .. })
        ));
    }
}
