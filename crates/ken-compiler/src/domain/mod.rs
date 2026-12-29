//! Typed population constraint normalization without unsafe narrowing (`F03`: `EF02`, `EF03`).
//!
//! Computes a conservative, sound demand domain and mutually disjoint normalized
//! [`DemandCell`]s for each scan in a `data-query-ir/v1` query plan:
//! - Intersects typed equalities, bounded finite key sets (`IN`), and half-open intervals
//!   on one declared axis (including exact discrete successor normalization for `ExactInt`,
//!   `Bool`, and ISO-8601 `CalendarDay` bounds).
//! - Keeps `NULL` separate from non-null value domains under SQL 3-valued logic.
//! - Never pushes post-aggregation (`Group`) or post-`Limit` predicates below their operator.
//! - Refuses mixed temporal bases (`EVENT_TIME` vs `OBSERVATION_TIME`) and layer mismatches.
//! - Widens unrecognized predicates (`LIKE`, `OR`, `NOT`, `!=`, `NOT IN`, computed aliases,
//!   over-budget sets) conservatively while retaining every original filter predicate in
//!   [`ScanDemand::residual_predicates`] so execution never evaluates a widened predicate as
//!   `TRUE` for every row.
//!
//! # Examples
//!
//! ```
//! use std::collections::{BTreeMap, BTreeSet};
//! use ken_compiler::domain::{DomainBudget, solve_query_demand};
//! use ken_compiler::evidence::{EvidenceSubject, ObservationKind};
//! use ken_compiler::footprint::FootprintRequest;
//! use ken_compiler::{
//!     DEFAULT_EXECUTION_PROFILE, FieldMeta, MeasureLaw, RelationMeta, TemporalRole,
//!     parse_sql_to_ir,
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
//!         temporal_role: Some(TemporalRole::EventTime),
//!         law: MeasureLaw::NonAdditive,
//!         additive_across: BTreeSet::new(),
//!     },
//! );
//! fields.insert(
//!     "repo".to_owned(),
//!     FieldMeta {
//!         field_id: "repo".to_owned(),
//!         quantity_kind: "RepositoryId".to_owned(),
//!         unit: "id".to_owned(),
//!         currency: None,
//!         temporal_role: None,
//!         law: MeasureLaw::NonAdditive,
//!         additive_across: BTreeSet::new(),
//!     },
//! );
//! fields.insert(
//!     "views".to_owned(),
//!     FieldMeta {
//!         field_id: "views".to_owned(),
//!         quantity_kind: "PageViewCount".to_owned(),
//!         unit: "count".to_owned(),
//!         currency: None,
//!         temporal_role: None,
//!         law: MeasureLaw::Sum,
//!         additive_across: BTreeSet::from(["day".to_owned(), "repo".to_owned()]),
//!     },
//! );
//! let catalog = BTreeMap::from([(
//!     "gh_profile_repo_daily".to_owned(),
//!     RelationMeta {
//!         name: "gh_profile_repo_daily".to_owned(),
//!         grain: vec!["day".to_owned(), "repo".to_owned()],
//!         fields,
//!     },
//! )]);
//! let subject = EvidenceSubject {
//!     provider_kind: "parley-vous".to_owned(),
//!     namespace: "flyingrobots/ken".to_owned(),
//!     native_cut_digest: "a".repeat(64),
//!     resolver_version: "ken.resolver/v1".to_owned(),
//!     catalog_digest: "b".repeat(64),
//!     evidence_catalog_digest: None,
//!     numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
//!     numeric_profile_digest: "c".repeat(64),
//!     execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
//!     scope_digest: "d".repeat(64),
//! };
//! let ir = parse_sql_to_ir(
//!     "SELECT repo, SUM(views) AS views \
//!      FROM gh_profile_repo_daily \
//!      WHERE repo = 'flyingrobots/ken' \
//!        AND day >= '2026-01-01' AND day < '2026-01-03' \
//!      GROUP BY repo",
//! )?;
//! let req = FootprintRequest::query(&subject, &catalog, vec![ObservationKind::Values]);
//! let norm = solve_query_demand(&ir, &req, &DomainBudget::DEFAULT)?;
//! assert!(!norm.scan_demand.domain.unrestricted);
//! assert_eq!(norm.scan_demand.cells.len(), 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod algebra;
pub mod error;
pub mod order;
pub mod solver;

pub use algebra::{
    AxisDomain, AxisSpec, DEFAULT_MAX_CELLS, DEFAULT_MAX_CONJUNCTS, DEFAULT_MAX_CONSTRAINED_FIELDS,
    DEFAULT_MAX_KEY_SET_MEMBERS, DEFAULT_MAX_WORK_STEPS, DemandSatisfiability, DischargeRefusal,
    DischargeVerdict, DomainBudget, DomainConflict, DomainSatisfiability, IntervalBound,
    NonNullDomain, SliceSpec, TypedInterval, check_slice_discharge, evaluate_population_domain,
};
pub use error::DomainError;
pub use order::{
    DiscreteAxis, canonical_values_equal, compare_canonical_values, discrete_axis_for_field,
    enumerate_iso_days, exact_int_next, is_valid_iso_day, next_iso_day, step_next_discrete,
};
pub use solver::{
    DemandCell, DomainNormalization, ResidualPredicate, ScanDemand, WideningEvent, WideningReason,
    solve_demand_from_json, solve_query_demand,
};
