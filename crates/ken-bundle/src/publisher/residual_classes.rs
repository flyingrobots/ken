//! This module owns publisher residual membership-class partitioning, residual
//! count checks, exact strict-interior class-sum checks, and bounded work
//! counters across exact-sum cells (`RFC 12` §4, `DC04`, `U04`).
//!
//! **Safe intermediate state:** A passing [`ResidualClassReport`] stays inside
//! the trusted publisher, omits `Serialize`, never exposes raw protected unit
//! identities, and cannot authorize a release on its own (release history
//! resolution belongs to `U05` and full release decisions belong to `U08`).
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use ken_bundle::publisher::{
//!     AnalysisLimits, CellResolutionRequest, ContributionRecord, ExactContributionBounds,
//!     ModeledCell, PreaggregationMode, ProtectionUnitSpec, ReleaseVerdict,
//!     ResidualClassOutcome, ResidualClassRequest, SourceFanout, UnitKeyValue, UnitMapping,
//!     UnitResolutionOutcome, evaluate_residual_classes, resolve_cell_contributions,
//! };
//!
//! let spec = ProtectionUnitSpec::new("domain.buyer", vec!["buyer_id".to_owned()])?;
//! let cut = "a".repeat(64);
//! let bounds = ExactContributionBounds::new(0, 50)?;
//! let limits = AnalysisLimits {
//!     max_units: 1_000,
//!     max_cells: 64,
//!     max_bytes: 1_048_576,
//!     max_work_steps: 10_000,
//! };
//! let make_cell = |cell_id: &str, pairs: &[(&str, i128)]| {
//!     let records = pairs
//!         .iter()
//!         .enumerate()
//!         .map(|(i, (u, amt))| ContributionRecord {
//!             grain_id: format!("{cell_id}.g.{i}"),
//!             mapping: UnitMapping::Resolved(BTreeMap::from([(
//!                 "buyer_id".to_owned(),
//!                 Some(UnitKeyValue::String((*u).to_owned())),
//!             )])),
//!             contribution_minor_units: *amt,
//!             source_fanout: SourceFanout::None,
//!         })
//!         .collect();
//!     let req = CellResolutionRequest {
//!         cell_id: cell_id.to_owned(),
//!         cut_digest: cut.clone(),
//!         measure_name: "order_total".to_owned(),
//!         time_basis: "EVENT_TIME".to_owned(),
//!         unit_spec: spec.clone(),
//!         min_distinct_units: 5,
//!         bounds,
//!         preaggregation: PreaggregationMode::OneRecordPerUnit,
//!         limits,
//!         records,
//!     };
//!     let UnitResolutionOutcome::Checked(checked) = resolve_cell_contributions(&req)? else {
//!         return Err("cell resolution unexpectedly blocked".into());
//!     };
//!     Ok::<_, Box<dyn std::error::Error>>(*checked)
//! };
//!
//! let all10 = make_cell(
//!     "cell.all10",
//!     &[
//!         ("u1", 20), ("u2", 20), ("u3", 20), ("u4", 20), ("u5", 20),
//!         ("u6", 0), ("u7", 0), ("u8", 0), ("u9", 0), ("u10", 0),
//!     ],
//! )?;
//! let first5 = make_cell(
//!     "cell.first5",
//!     &[("u1", 20), ("u2", 20), ("u3", 20), ("u4", 20), ("u5", 20)],
//! )?;
//! let outcome = evaluate_residual_classes(&ResidualClassRequest {
//!     cut_digest: cut,
//!     measure_name: "order_total".to_owned(),
//!     time_basis: "EVENT_TIME".to_owned(),
//!     unit_spec: spec,
//!     min_distinct_units: 5,
//!     bounds,
//!     limits,
//!     cells: vec![ModeledCell::prior_release(all10), ModeledCell::candidate(first5)],
//!     known_units: vec![],
//! })?;
//! assert!(matches!(
//!     outcome,
//!     ResidualClassOutcome::Blocked { verdict: ReleaseVerdict::Deny, .. }
//! ));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, ExactInt, domain_digest_hex, encode_exact_int};
use serde_json::json;
use thiserror::Error;

use super::authority::{PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseVerdict};
use super::policy::{AnalysisLimits, ReleasePolicy};
use super::unit_resolution::{
    CheckedCellContributions, ExactContributionBounds, ProtectedUnitKey, ProtectionUnitSpec,
    UnitKeyValue,
};

/// Domain separator for canonical trusted-publisher residual partition digests.
pub const RESIDUAL_PARTITION_DOMAIN: &str = "ken.publisher-residual-partition/v1";

/// Structural configuration errors for residual membership-class evaluation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ResidualClassError {
    /// Required identifier was empty, whitespace-only, or contained NUL.
    #[error("invalid residual-class identifier {field}: {detail}")]
    InvalidIdentifier {
        /// Field name that failed validation.
        field: &'static str,
        /// Explanation of the failure.
        detail: String,
    },
    /// Minimum distinct unit threshold violated `k >= 2`.
    #[error("invalid minimum distinct units {found}: RFC 12 requires k >= 2")]
    InvalidThreshold {
        /// Supplied threshold value.
        found: u64,
    },
    /// Contribution bounds violated `min_minor_units < max_minor_units`.
    #[error(
        "invalid contribution bounds [{min_minor_units}, {max_minor_units}]: require min < max"
    )]
    InvalidBounds {
        /// Supplied inclusive minimum.
        min_minor_units: i128,
        /// Supplied inclusive maximum.
        max_minor_units: i128,
    },
    /// No modeled cells were supplied for residual partitioning.
    #[error("residual class evaluation requires at least one modeled cell")]
    EmptyCellSet,
    /// Two modeled cells reused the same `cell_id`.
    #[error("duplicate modeled cell id {cell_id:?}")]
    DuplicateCellId {
        /// Duplicated cell identifier.
        cell_id: String,
    },
    /// Policy did not configure approved restricted aggregate rules or unit of protection.
    #[error("release policy does not approve restricted exact-sum class checks: {detail}")]
    RestrictedAggregateNotConfigured {
        /// Explanation of what is missing on the policy.
        detail: &'static str,
    },
    /// Canonical commitment hashing failed.
    #[error("canonical residual partition commitment failed: {0}")]
    Canon(#[from] CanonError),
}

/// Role of one checked exact-sum cell in the residual membership analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModeledCellRole {
    /// Previously released cell from the relevant audience history.
    PriorRelease,
    /// Candidate output cell proposed for release (independently checked for `>= k` residual units).
    Candidate,
    /// Modeled auxiliary total known to the audience.
    AuxiliaryTotal,
}

/// One checked exact-sum cell participating in the residual membership partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeledCell {
    /// Role of this cell in the joint evaluation.
    pub role: ModeledCellRole,
    /// Checked per-unit contribution map produced by `U03`.
    pub cell: CheckedCellContributions,
}

impl ModeledCell {
    /// Wraps a previously released cell.
    #[must_use]
    pub const fn prior_release(cell: CheckedCellContributions) -> Self {
        Self {
            role: ModeledCellRole::PriorRelease,
            cell,
        }
    }

    /// Wraps a candidate output cell.
    #[must_use]
    pub const fn candidate(cell: CheckedCellContributions) -> Self {
        Self {
            role: ModeledCellRole::Candidate,
            cell,
        }
    }

    /// Wraps a modeled auxiliary total cell.
    #[must_use]
    pub const fn auxiliary_total(cell: CheckedCellContributions) -> Self {
        Self {
            role: ModeledCellRole::AuxiliaryTotal,
            cell,
        }
    }
}

/// Protected unit whose contribution is already known to the audience and must
/// be removed before residual membership analysis (`RFC 12` §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownUnitDisclosure {
    /// Identity of the unit whose contribution is already known.
    pub unit: ProtectedUnitKey,
    /// Optional known exact value used to verify value-basis consistency across modeled cells.
    pub known_contribution_minor_units: Option<i128>,
}

impl KnownUnitDisclosure {
    /// Declares a known unit together with its known exact minor-unit value.
    #[must_use]
    pub const fn with_value(unit: ProtectedUnitKey, value: i128) -> Self {
        Self {
            unit,
            known_contribution_minor_units: Some(value),
        }
    }

    /// Declares a known unit without repeating its value.
    #[must_use]
    pub const fn opaque(unit: ProtectedUnitKey) -> Self {
        Self {
            unit,
            known_contribution_minor_units: None,
        }
    }
}

/// Inputs for evaluating residual membership classes across modeled exact-sum cells (`U04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidualClassRequest {
    /// Exact committed cut digest pinning the frozen population.
    pub cut_digest: String,
    /// Exact additive integer measure name.
    pub measure_name: String,
    /// Single declared time basis.
    pub time_basis: String,
    /// Ordered protection-unit specification.
    pub unit_spec: ProtectionUnitSpec,
    /// Policy minimum distinct protected units per nonzero residual class (`k >= 2`).
    pub min_distinct_units: u64,
    /// Common inclusive exact contribution interval `[l, u]` with `l < u`.
    pub bounds: ExactContributionBounds,
    /// Bounded resource limits checked before allocation and during refinement.
    pub limits: AnalysisLimits,
    /// All relevant prior, candidate, and auxiliary exact-sum cells.
    pub cells: Vec<ModeledCell>,
    /// Units whose contributions are already known to the audience.
    pub known_units: Vec<KnownUnitDisclosure>,
}

impl ResidualClassRequest {
    /// Builds a [`ResidualClassRequest`] inheriting `min_distinct_units`, `bounds`, and
    /// `limits` from a validated `ken.release-policy/v1` [`ReleasePolicy`] for single-field
    /// `unitOfProtection` declarations.
    ///
    /// # Errors
    ///
    /// Returns [`ResidualClassError::RestrictedAggregateNotConfigured`] if `policy` does not
    /// configure `restrictedAggregate` or `unitOfProtection`, or if `unit_spec` disagrees with
    /// the policy's declared `unitOfProtection` or `identityDomains`.
    pub fn from_policy(
        policy: &ReleasePolicy,
        cut_digest: impl Into<String>,
        measure_name: impl Into<String>,
        time_basis: impl Into<String>,
        unit_spec: ProtectionUnitSpec,
        cells: Vec<ModeledCell>,
        known_units: Vec<KnownUnitDisclosure>,
    ) -> Result<Self, ResidualClassError> {
        let Some(rules) = policy.restricted_aggregate() else {
            return Err(ResidualClassError::RestrictedAggregateNotConfigured {
                detail: "policy does not declare restrictedAggregate rules",
            });
        };
        let Some(unit_name) = policy.unit_of_protection() else {
            return Err(ResidualClassError::RestrictedAggregateNotConfigured {
                detail: "policy does not declare unitOfProtection",
            });
        };
        if !policy.spec().identity_domains.is_empty()
            && !policy.spec().identity_domains.contains(unit_spec.domain())
        {
            return Err(ResidualClassError::RestrictedAggregateNotConfigured {
                detail: "unit_spec domain is not in policy identityDomains",
            });
        }
        let matches_single_field = matches!(unit_spec.key_fields(), [field] if field == unit_name);
        if !matches_single_field {
            return Err(ResidualClassError::RestrictedAggregateNotConfigured {
                detail: "unit_spec key tuple must match policy unitOfProtection exactly",
            });
        }
        Ok(Self {
            cut_digest: cut_digest.into(),
            measure_name: measure_name.into(),
            time_basis: time_basis.into(),
            unit_spec,
            min_distinct_units: rules.min_distinct_units(),
            bounds: ExactContributionBounds::from(rules.contribution_bounds()),
            limits: policy.analysis_limits(),
            cells,
            known_units,
        })
    }
}

/// Internal trusted-publisher audit reason explaining why residual class analysis blocked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResidualClassReason {
    /// A candidate output cell had fewer than `k` residual units after removing known units (`Deny`).
    UndersizedOutputCell {
        /// Candidate cell identifier.
        cell_id: String,
        /// Residual distinct unit count in this candidate cell.
        residual_unit_count: usize,
        /// Policy minimum distinct units required.
        min_required_units: u64,
    },
    /// A nonzero residual membership class had fewer than `k` distinct units (`Deny`).
    ClassBelowMinimumUnits {
        /// Sorted cell IDs defining this nonzero membership vector.
        cell_ids: Vec<String>,
        /// Distinct residual units in this class.
        observed_units: usize,
        /// Policy minimum distinct units required.
        min_required_units: u64,
    },
    /// A nonzero residual membership class hit its exact lower bound `n * l` (`Deny`).
    ClassAtLowerBound {
        /// Sorted cell IDs defining this nonzero membership vector.
        cell_ids: Vec<String>,
        /// Distinct residual units in this class.
        unit_count: usize,
        /// Observed exact minor-unit class total.
        class_total_minor_units: i128,
        /// Exact class lower bound `n * l`.
        lower_bound_minor_units: i128,
    },
    /// A nonzero residual membership class hit its exact upper bound `n * u` (`Deny`).
    ClassAtUpperBound {
        /// Sorted cell IDs defining this nonzero membership vector.
        cell_ids: Vec<String>,
        /// Distinct residual units in this class.
        unit_count: usize,
        /// Observed exact minor-unit class total.
        class_total_minor_units: i128,
        /// Exact class upper bound `n * u`.
        upper_bound_minor_units: i128,
    },
    /// A unit's contribution fell outside the common inclusive interval `[l, u]` (`Deny`).
    ContributionOutOfRange {
        /// Common inclusive minimum.
        min_minor_units: i128,
        /// Common inclusive maximum.
        max_minor_units: i128,
        /// Distinct units violating the common bounds.
        violating_unit_count: usize,
    },
    /// A modeled cell disagreed with the frozen cut, measure, time basis, or protection unit (`Review`).
    IncompatibleCellBasis {
        /// Cell identifier that disagreed with the request basis.
        cell_id: String,
        /// Basis field that mismatched (`"cutDigest"`, `"measureName"`, `"timeBasis"`, or `"unitSpec"`).
        field: &'static str,
    },
    /// A modeled cell was checked under contribution bounds differing from the common bounds (`Review`).
    HeterogeneousBounds {
        /// Cell identifier carrying heterogeneous bounds.
        cell_id: String,
    },
    /// The same protected unit carried conflicting values across cells or known disclosures (`Review`).
    InconsistentUnitContribution {
        /// Cell identifier (or `"<known_disclosures>"`) where the conflict was detected.
        cell_id: String,
        /// Number of conflicting unit contributions detected in this scope.
        conflicting_unit_count: usize,
    },
    /// Analysis exceeded configured `maxCells`, `maxUnits`, `maxBytes`, or `maxWorkSteps` (`Review`).
    WorkBudgetExceeded {
        /// Limit name (`"maxCells"`, `"maxUnits"`, `"maxBytes"`, or `"maxWorkSteps"`).
        limit: &'static str,
        /// Observed count, byte size, or work step count.
        observed: u64,
        /// Configured ceiling.
        max: u64,
    },
    /// Exact `i128` arithmetic overflowed (`Review`).
    ArithmeticOverflow {
        /// Context where overflow occurred (`"class_total"` or `"class_bounds"`).
        context: &'static str,
    },
}

impl ResidualClassReason {
    /// Returns `true` if this reason is a known prohibition (`Deny`), or `false` for `Review`.
    #[must_use]
    pub const fn is_deny(&self) -> bool {
        matches!(
            self,
            Self::UndersizedOutputCell { .. }
                | Self::ClassBelowMinimumUnits { .. }
                | Self::ClassAtLowerBound { .. }
                | Self::ClassAtUpperBound { .. }
                | Self::ContributionOutOfRange { .. }
        )
    }
}

/// Private summary of one verified nonzero residual membership class inside the trusted publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidualClassSummary {
    cell_ids: Vec<String>,
    member_count: usize,
    class_total_minor_units: i128,
    lower_bound_minor_units: i128,
    upper_bound_minor_units: i128,
}

impl ResidualClassSummary {
    /// Sorted identifiers of the modeled cells containing this class.
    #[must_use]
    pub fn cell_ids(&self) -> &[String] {
        &self.cell_ids
    }

    /// Distinct residual protected units in this class (`>= k`).
    #[must_use]
    pub const fn member_count(&self) -> usize {
        self.member_count
    }

    /// Exact minor-unit sum across all units in this class.
    #[must_use]
    pub const fn class_total_minor_units(&self) -> i128 {
        self.class_total_minor_units
    }

    /// Exact lower bound `member_count * min_minor_units`.
    #[must_use]
    pub const fn lower_bound_minor_units(&self) -> i128 {
        self.lower_bound_minor_units
    }

    /// Exact upper bound `member_count * max_minor_units`.
    #[must_use]
    pub const fn upper_bound_minor_units(&self) -> i128 {
        self.upper_bound_minor_units
    }
}

/// Private trusted-publisher report for a passing `U04` residual membership check.
///
/// Deliberately omits `Serialize` and never embeds raw unit identities. Passing
/// `U04` never authorizes publication on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidualClassReport {
    cut_digest: String,
    measure_name: String,
    time_basis: String,
    unit_spec: ProtectionUnitSpec,
    min_distinct_units: u64,
    bounds: ExactContributionBounds,
    modeled_cell_ids: Vec<String>,
    candidate_cell_ids: Vec<String>,
    total_distinct_units: usize,
    removed_known_units: usize,
    residual_unit_count: usize,
    classes: Vec<ResidualClassSummary>,
    work_steps: u64,
    partition_digest: String,
}

impl ResidualClassReport {
    /// Exact committed cut digest pinning the evaluated population.
    #[must_use]
    pub fn cut_digest(&self) -> &str {
        &self.cut_digest
    }

    /// Exact additive measure name.
    #[must_use]
    pub fn measure_name(&self) -> &str {
        &self.measure_name
    }

    /// Declared time basis.
    #[must_use]
    pub fn time_basis(&self) -> &str {
        &self.time_basis
    }

    /// Ordered protection-unit specification.
    #[must_use]
    pub const fn unit_spec(&self) -> &ProtectionUnitSpec {
        &self.unit_spec
    }

    /// Policy minimum distinct units (`k >= 2`).
    #[must_use]
    pub const fn min_distinct_units(&self) -> u64 {
        self.min_distinct_units
    }

    /// Common inclusive exact contribution interval.
    #[must_use]
    pub const fn bounds(&self) -> ExactContributionBounds {
        self.bounds
    }

    /// Canonically sorted modeled cell identifiers.
    #[must_use]
    pub fn modeled_cell_ids(&self) -> &[String] {
        &self.modeled_cell_ids
    }

    /// Canonically sorted candidate output cell identifiers.
    #[must_use]
    pub fn candidate_cell_ids(&self) -> &[String] {
        &self.candidate_cell_ids
    }

    /// Total distinct protected units observed across all modeled cells.
    #[must_use]
    pub const fn total_distinct_units(&self) -> usize {
        self.total_distinct_units
    }

    /// Distinct modeled units removed because their contributions were already known.
    #[must_use]
    pub const fn removed_known_units(&self) -> usize {
        self.removed_known_units
    }

    /// Remaining distinct residual units partitioned across nonzero classes.
    #[must_use]
    pub const fn residual_unit_count(&self) -> usize {
        self.residual_unit_count
    }

    /// Canonically ordered nonzero residual membership classes.
    #[must_use]
    pub fn classes(&self) -> &[ResidualClassSummary] {
        &self.classes
    }

    /// Deterministic bounded work steps consumed during evaluation.
    #[must_use]
    pub const fn work_steps(&self) -> u64 {
        self.work_steps
    }

    /// Canonical SHA-256 hex digest of the residual partition (shuffle-invariant).
    #[must_use]
    pub fn partition_digest(&self) -> &str {
        &self.partition_digest
    }
}

/// Outcome of `U04` residual membership-class evaluation across modeled exact sums.
///
/// Neither variant authorizes publication on its own: [`Self::Passed`] feeds
/// downstream release-decision assembly (`U08`), while [`Self::Blocked`] halts
/// with `Deny` (winning over `Review`) or `Review`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum ResidualClassOutcome {
    /// Every candidate output cell and nonzero residual membership class met `k` and strict interiority.
    Passed(Box<ResidualClassReport>),
    /// Analysis blocked with `Deny` (prevailing over `Review`) or `Review`.
    Blocked {
        /// Trusted publisher verdict.
        verdict: ReleaseVerdict,
        /// Ordered, deduplicated internal audit reasons.
        reasons: Vec<ResidualClassReason>,
        /// Uniform unprivileged status (`RELEASE_BLOCKED`).
        public_status: PublicReleaseStatus,
    },
}

/// Evaluates residual membership classes across modeled exact-sum cells (`RFC 12` §4, `DC04`, `U04`).
///
/// Removes already-known unit contributions, partitions remaining distinct units by
/// identical nonzero membership bit-vector across all modeled cells, enforces `k >= 2`,
/// checks candidate output cells independently for `>= k` residual units, requires
/// strict interior exact class totals (`n * l < S < n * u`), and bounds cells, units,
/// bytes, and work steps before allocation and during refinement without truncation.
///
/// # Errors
///
/// Returns [`ResidualClassError`] when the request configuration itself is structurally malformed
/// (empty identifiers, `k < 2`, `min >= max`, empty cell list, or duplicate `cell_id`).
pub fn evaluate_residual_classes(
    request: &ResidualClassRequest,
) -> Result<ResidualClassOutcome, ResidualClassError> {
    validate_request_config(request)?;

    let mut evaluator = PartitionEvaluator::new(request);
    if !evaluator.prepare_cells_and_metadata() {
        return evaluator.into_outcome(Vec::new());
    }

    evaluator.ingest_known_units();
    if !evaluator.budget_exceeded {
        evaluator.check_cell_bases();
    }
    if !evaluator.budget_exceeded {
        evaluator.scan_cell_memberships();
    }

    let classes = if evaluator.budget_exceeded {
        Vec::new()
    } else {
        evaluator.partition_and_check_classes()
    };

    evaluator.into_outcome(classes)
}

fn validate_request_config(request: &ResidualClassRequest) -> Result<(), ResidualClassError> {
    validate_non_empty("cutDigest", &request.cut_digest)?;
    validate_non_empty("measureName", &request.measure_name)?;
    validate_non_empty("timeBasis", &request.time_basis)?;
    if request.min_distinct_units < 2 {
        return Err(ResidualClassError::InvalidThreshold {
            found: request.min_distinct_units,
        });
    }
    let min = request.bounds.min_minor_units();
    let max = request.bounds.max_minor_units();
    if min >= max {
        return Err(ResidualClassError::InvalidBounds {
            min_minor_units: min,
            max_minor_units: max,
        });
    }
    if request.cells.is_empty() {
        return Err(ResidualClassError::EmptyCellSet);
    }
    let mut seen_ids = BTreeSet::new();
    for modeled in &request.cells {
        let cell_id = modeled.cell.cell_id();
        validate_non_empty("cellId", cell_id)?;
        if !seen_ids.insert(cell_id) {
            return Err(ResidualClassError::DuplicateCellId {
                cell_id: cell_id.to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_non_empty(field: &'static str, value: &str) -> Result<(), ResidualClassError> {
    if value.trim().is_empty() || value.as_bytes().contains(&0) {
        return Err(ResidualClassError::InvalidIdentifier {
            field,
            detail: "must be non-empty without NUL bytes".to_owned(),
        });
    }
    Ok(())
}

struct ClassAccumulator {
    member_count: usize,
    class_total: i128,
    overflowed: bool,
}

struct PartitionEvaluator<'a> {
    request: &'a ResidualClassRequest,
    ordered_cells: Vec<&'a ModeledCell>,
    words_per_vector: usize,
    bytes_per_vector: usize,
    known_map: BTreeMap<&'a ProtectedUnitKey, Option<i128>>,
    seen_values: BTreeMap<&'a ProtectedUnitKey, i128>,
    residual_vectors: BTreeMap<&'a ProtectedUnitKey, Vec<u64>>,
    residual_unit_count: usize,
    out_of_range_units: BTreeSet<&'a ProtectedUnitKey>,
    reasons: BTreeSet<ResidualClassReason>,
    work_steps: u64,
    bytes_used: usize,
    budget_exceeded: bool,
}

impl<'a> PartitionEvaluator<'a> {
    fn new(request: &'a ResidualClassRequest) -> Self {
        Self {
            request,
            ordered_cells: Vec::new(),
            words_per_vector: 0,
            bytes_per_vector: 0,
            known_map: BTreeMap::new(),
            seen_values: BTreeMap::new(),
            residual_vectors: BTreeMap::new(),
            residual_unit_count: 0,
            out_of_range_units: BTreeSet::new(),
            reasons: BTreeSet::new(),
            work_steps: 0,
            bytes_used: 0,
            budget_exceeded: false,
        }
    }

    fn charge_work(&mut self, steps: u64) -> bool {
        let next = self.work_steps.saturating_add(steps);
        if next > self.request.limits.max_work_steps {
            self.budget_exceeded = true;
            self.reasons
                .insert(ResidualClassReason::WorkBudgetExceeded {
                    limit: "maxWorkSteps",
                    observed: next,
                    max: self.request.limits.max_work_steps,
                });
            return false;
        }
        self.work_steps = next;
        true
    }

    fn charge_bytes(&mut self, bytes: usize) -> bool {
        let next = self.bytes_used.saturating_add(bytes);
        if next > self.request.limits.max_bytes {
            self.budget_exceeded = true;
            self.reasons
                .insert(ResidualClassReason::WorkBudgetExceeded {
                    limit: "maxBytes",
                    observed: u64::try_from(next).unwrap_or(u64::MAX),
                    max: u64::try_from(self.request.limits.max_bytes).unwrap_or(u64::MAX),
                });
            return false;
        }
        self.bytes_used = next;
        true
    }

    fn prepare_cells_and_metadata(&mut self) -> bool {
        if self.request.cells.len() > self.request.limits.max_cells {
            self.budget_exceeded = true;
            self.reasons
                .insert(ResidualClassReason::WorkBudgetExceeded {
                    limit: "maxCells",
                    observed: u64::try_from(self.request.cells.len()).unwrap_or(u64::MAX),
                    max: u64::try_from(self.request.limits.max_cells).unwrap_or(u64::MAX),
                });
            return false;
        }
        let initial_bytes = estimate_request_metadata_bytes(self.request).saturating_add(
            self.request
                .cells
                .len()
                .saturating_mul(size_of::<&ModeledCell>()),
        );
        if !self.charge_bytes(initial_bytes) {
            return false;
        }
        let mut ordered_cells: Vec<&'a ModeledCell> = self.request.cells.iter().collect();
        ordered_cells.sort_by(|a, b| a.cell.cell_id().cmp(b.cell.cell_id()));
        self.words_per_vector = ordered_cells.len().div_ceil(64);
        self.bytes_per_vector = self.words_per_vector.saturating_mul(size_of::<u64>());
        self.ordered_cells = ordered_cells;
        true
    }

    fn ingest_known_units(&mut self) {
        let mut conflicts = 0usize;
        for disclosure in &self.request.known_units {
            if !self.charge_work(1) {
                return;
            }
            if !self.charge_bytes(estimate_known_disclosure_bytes(disclosure)) {
                return;
            }
            match self.known_map.get_mut(&disclosure.unit) {
                Some(existing) => match (*existing, disclosure.known_contribution_minor_units) {
                    (Some(prev), Some(next)) if prev != next => {
                        conflicts = conflicts.saturating_add(1);
                    }
                    (None, Some(next)) => {
                        *existing = Some(next);
                    }
                    _ => {}
                },
                None => {
                    self.known_map
                        .insert(&disclosure.unit, disclosure.known_contribution_minor_units);
                }
            }
        }
        if conflicts > 0 {
            self.reasons
                .insert(ResidualClassReason::InconsistentUnitContribution {
                    cell_id: "<known_disclosures>".to_owned(),
                    conflicting_unit_count: conflicts,
                });
        }
    }

    fn check_cell_bases(&mut self) {
        for cell_idx in 0..self.ordered_cells.len() {
            let Some(&modeled) = self.ordered_cells.get(cell_idx) else {
                continue;
            };
            if !self.charge_work(1) {
                return;
            }
            if !self.charge_bytes(estimate_cell_metadata_bytes(modeled)) {
                return;
            }
            let cell = &modeled.cell;
            let cell_id = cell.cell_id();
            if cell.cut_digest() != self.request.cut_digest {
                self.reasons
                    .insert(ResidualClassReason::IncompatibleCellBasis {
                        cell_id: cell_id.to_owned(),
                        field: "cutDigest",
                    });
            }
            if cell.measure_name() != self.request.measure_name {
                self.reasons
                    .insert(ResidualClassReason::IncompatibleCellBasis {
                        cell_id: cell_id.to_owned(),
                        field: "measureName",
                    });
            }
            if cell.time_basis() != self.request.time_basis {
                self.reasons
                    .insert(ResidualClassReason::IncompatibleCellBasis {
                        cell_id: cell_id.to_owned(),
                        field: "timeBasis",
                    });
            }
            if cell.unit_spec() != &self.request.unit_spec {
                self.reasons
                    .insert(ResidualClassReason::IncompatibleCellBasis {
                        cell_id: cell_id.to_owned(),
                        field: "unitSpec",
                    });
            }
            if cell.bounds() != self.request.bounds {
                self.reasons
                    .insert(ResidualClassReason::HeterogeneousBounds {
                        cell_id: cell_id.to_owned(),
                    });
            }
        }
    }

    fn scan_cell_memberships(&mut self) {
        for cell_idx in 0..self.ordered_cells.len() {
            let Some(&modeled) = self.ordered_cells.get(cell_idx) else {
                continue;
            };
            self.scan_single_cell(cell_idx, modeled);
            if self.budget_exceeded {
                break;
            }
        }

        if !self.out_of_range_units.is_empty() {
            self.reasons
                .insert(ResidualClassReason::ContributionOutOfRange {
                    min_minor_units: self.request.bounds.min_minor_units(),
                    max_minor_units: self.request.bounds.max_minor_units(),
                    violating_unit_count: self.out_of_range_units.len(),
                });
        }
    }

    fn scan_single_cell(&mut self, cell_idx: usize, modeled: &'a ModeledCell) {
        let word_idx = cell_idx / 64;
        let bit_mask = 1u64 << (cell_idx % 64);
        let mut cell_residual_count = 0usize;
        let mut cell_conflicts = 0usize;

        for (unit_key, &amount) in modeled.cell.unit_contributions() {
            if !self.charge_work(1) {
                break;
            }
            if !self.charge_bytes(estimate_unit_entry_bytes(unit_key)) {
                break;
            }
            if !self.request.bounds.contains(amount) {
                self.out_of_range_units.insert(unit_key);
            }
            if !self.record_seen_value(unit_key, amount, &mut cell_conflicts) {
                break;
            }
            if let Some(&known_opt) = self.known_map.get(unit_key) {
                if let Some(known_val) = known_opt
                    && known_val != amount
                {
                    cell_conflicts = cell_conflicts.saturating_add(1);
                }
                continue;
            }
            if !self.mark_residual_bit(unit_key, word_idx, bit_mask) {
                break;
            }
            cell_residual_count = cell_residual_count.saturating_add(1);
        }

        if cell_conflicts > 0 {
            self.reasons
                .insert(ResidualClassReason::InconsistentUnitContribution {
                    cell_id: modeled.cell.cell_id().to_owned(),
                    conflicting_unit_count: cell_conflicts,
                });
        }
        if !self.budget_exceeded && modeled.role == ModeledCellRole::Candidate {
            let residual_u64 = u64::try_from(cell_residual_count).unwrap_or(u64::MAX);
            if residual_u64 < self.request.min_distinct_units {
                self.reasons
                    .insert(ResidualClassReason::UndersizedOutputCell {
                        cell_id: modeled.cell.cell_id().to_owned(),
                        residual_unit_count: cell_residual_count,
                        min_required_units: self.request.min_distinct_units,
                    });
            }
        }
    }

    fn record_seen_value(
        &mut self,
        unit_key: &'a ProtectedUnitKey,
        amount: i128,
        cell_conflicts: &mut usize,
    ) -> bool {
        if let Some(&prev) = self.seen_values.get(unit_key) {
            if prev != amount {
                *cell_conflicts = cell_conflicts.saturating_add(1);
            }
            return true;
        }
        if self.seen_values.len() >= self.request.limits.max_units {
            self.budget_exceeded = true;
            self.reasons
                .insert(ResidualClassReason::WorkBudgetExceeded {
                    limit: "maxUnits",
                    observed: u64::try_from(self.seen_values.len().saturating_add(1))
                        .unwrap_or(u64::MAX),
                    max: u64::try_from(self.request.limits.max_units).unwrap_or(u64::MAX),
                });
            return false;
        }
        self.seen_values.insert(unit_key, amount);
        true
    }

    fn mark_residual_bit(
        &mut self,
        unit_key: &'a ProtectedUnitKey,
        word_idx: usize,
        bit_mask: u64,
    ) -> bool {
        if let Some(bitset) = self.residual_vectors.get_mut(unit_key) {
            if let Some(word) = bitset.get_mut(word_idx) {
                *word |= bit_mask;
            }
            return true;
        }
        if !self.charge_bytes(self.bytes_per_vector) {
            return false;
        }
        let mut bitset = vec![0u64; self.words_per_vector];
        if let Some(word) = bitset.get_mut(word_idx) {
            *word |= bit_mask;
        }
        self.residual_vectors.insert(unit_key, bitset);
        true
    }

    fn partition_and_check_classes(&mut self) -> Vec<ResidualClassSummary> {
        let mut grouped: BTreeMap<Vec<u64>, ClassAccumulator> = BTreeMap::new();
        self.residual_unit_count = self.residual_vectors.len();
        let residual_vectors = std::mem::take(&mut self.residual_vectors);

        for (unit_key, bitset) in residual_vectors {
            if !self.charge_work(1) {
                return Vec::new();
            }
            let Some(&amount) = self.seen_values.get(unit_key) else {
                continue;
            };
            if !grouped.contains_key(&bitset) {
                let class_alloc_bytes = self
                    .bytes_per_vector
                    .saturating_add(size_of::<ClassAccumulator>());
                if !self.charge_bytes(class_alloc_bytes) {
                    return Vec::new();
                }
            }
            let entry = grouped.entry(bitset).or_insert(ClassAccumulator {
                member_count: 0,
                class_total: 0,
                overflowed: false,
            });
            entry.member_count = entry.member_count.saturating_add(1);
            if !entry.overflowed {
                if let Some(sum) = entry.class_total.checked_add(amount) {
                    entry.class_total = sum;
                } else {
                    entry.overflowed = true;
                    self.reasons
                        .insert(ResidualClassReason::ArithmeticOverflow {
                            context: "class_total",
                        });
                }
            }
        }

        let mut summaries = Vec::new();
        for (bitset, acc) in grouped {
            if !self.charge_work(1) {
                return Vec::new();
            }
            if let Some(summary) = self.evaluate_single_class(&bitset, &acc) {
                summaries.push(summary);
            } else if self.budget_exceeded {
                return Vec::new();
            }
        }
        summaries.sort_by(|a, b| a.cell_ids.cmp(&b.cell_ids));
        summaries
    }

    fn evaluate_single_class(
        &mut self,
        bitset: &[u64],
        acc: &ClassAccumulator,
    ) -> Option<ResidualClassSummary> {
        let summary_bytes = estimate_decoded_cell_ids_bytes(bitset, &self.ordered_cells)
            .saturating_add(size_of::<ResidualClassSummary>());
        if !self.charge_bytes(summary_bytes) {
            return None;
        }
        let cell_ids = decode_cell_ids(bitset, &self.ordered_cells);
        let count_u64 = u64::try_from(acc.member_count).unwrap_or(u64::MAX);
        if count_u64 < self.request.min_distinct_units {
            self.reasons
                .insert(ResidualClassReason::ClassBelowMinimumUnits {
                    cell_ids: cell_ids.clone(),
                    observed_units: acc.member_count,
                    min_required_units: self.request.min_distinct_units,
                });
        }

        let count_i128 = i128::try_from(acc.member_count).ok();
        let lower_opt =
            count_i128.and_then(|n| n.checked_mul(self.request.bounds.min_minor_units()));
        let upper_opt =
            count_i128.and_then(|n| n.checked_mul(self.request.bounds.max_minor_units()));

        if !acc.overflowed {
            if let Some(lower) = lower_opt
                && acc.class_total <= lower
            {
                self.reasons.insert(ResidualClassReason::ClassAtLowerBound {
                    cell_ids: cell_ids.clone(),
                    unit_count: acc.member_count,
                    class_total_minor_units: acc.class_total,
                    lower_bound_minor_units: lower,
                });
            }
            if let Some(upper) = upper_opt
                && acc.class_total >= upper
            {
                self.reasons.insert(ResidualClassReason::ClassAtUpperBound {
                    cell_ids: cell_ids.clone(),
                    unit_count: acc.member_count,
                    class_total_minor_units: acc.class_total,
                    upper_bound_minor_units: upper,
                });
            }
        }

        let (Some(lower), Some(upper)) = (lower_opt, upper_opt) else {
            self.reasons
                .insert(ResidualClassReason::ArithmeticOverflow {
                    context: "class_bounds",
                });
            return None;
        };

        Some(ResidualClassSummary {
            cell_ids,
            member_count: acc.member_count,
            class_total_minor_units: acc.class_total,
            lower_bound_minor_units: lower,
            upper_bound_minor_units: upper,
        })
    }

    fn into_outcome(
        self,
        classes: Vec<ResidualClassSummary>,
    ) -> Result<ResidualClassOutcome, ResidualClassError> {
        if !self.reasons.is_empty() {
            let has_deny = self.reasons.iter().any(ResidualClassReason::is_deny);
            let verdict = if has_deny {
                ReleaseVerdict::Deny
            } else {
                ReleaseVerdict::Review
            };
            return Ok(ResidualClassOutcome::Blocked {
                verdict,
                reasons: self.reasons.into_iter().collect(),
                public_status: PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE,
                },
            });
        }

        let modeled_cell_ids: Vec<String> = self
            .ordered_cells
            .iter()
            .map(|c| c.cell.cell_id().to_owned())
            .collect();
        let candidate_cell_ids: Vec<String> = self
            .ordered_cells
            .iter()
            .filter(|c| c.role == ModeledCellRole::Candidate)
            .map(|c| c.cell.cell_id().to_owned())
            .collect();
        let total_distinct_units = self.seen_values.len();
        let residual_unit_count = self.residual_unit_count;
        let removed_known_units = total_distinct_units.saturating_sub(residual_unit_count);

        let partition_digest = compute_partition_digest(
            self.request,
            &modeled_cell_ids,
            &candidate_cell_ids,
            total_distinct_units,
            removed_known_units,
            residual_unit_count,
            &classes,
        )?;

        Ok(ResidualClassOutcome::Passed(Box::new(
            ResidualClassReport {
                cut_digest: self.request.cut_digest.clone(),
                measure_name: self.request.measure_name.clone(),
                time_basis: self.request.time_basis.clone(),
                unit_spec: self.request.unit_spec.clone(),
                min_distinct_units: self.request.min_distinct_units,
                bounds: self.request.bounds,
                modeled_cell_ids,
                candidate_cell_ids,
                total_distinct_units,
                removed_known_units,
                residual_unit_count,
                classes,
                work_steps: self.work_steps,
                partition_digest,
            },
        )))
    }
}

fn estimate_unit_spec_bytes(spec: &ProtectionUnitSpec) -> usize {
    let mut bytes = spec.domain().len();
    for field in spec.key_fields() {
        bytes = bytes.saturating_add(field.len());
    }
    bytes
}

fn estimate_unit_key_bytes(key: &ProtectedUnitKey) -> usize {
    let mut bytes = key.domain().len();
    for component in key.components() {
        let component_bytes = match component {
            UnitKeyValue::String(s) => s.len(),
            UnitKeyValue::ExactInt(_) => size_of::<i128>(),
            UnitKeyValue::Bool(_) => 1,
        };
        bytes = bytes.saturating_add(component_bytes);
    }
    bytes
}

fn estimate_request_metadata_bytes(request: &ResidualClassRequest) -> usize {
    request
        .cut_digest
        .len()
        .saturating_add(request.measure_name.len())
        .saturating_add(request.time_basis.len())
        .saturating_add(estimate_unit_spec_bytes(&request.unit_spec))
        .saturating_add(size_of::<ExactContributionBounds>())
        .saturating_add(size_of::<u64>())
}

fn estimate_known_disclosure_bytes(disclosure: &KnownUnitDisclosure) -> usize {
    let value_bytes = if disclosure.known_contribution_minor_units.is_some() {
        size_of::<i128>()
    } else {
        1
    };
    estimate_unit_key_bytes(&disclosure.unit).saturating_add(value_bytes)
}

fn estimate_cell_metadata_bytes(modeled: &ModeledCell) -> usize {
    let cell = &modeled.cell;
    cell.cell_id()
        .len()
        .saturating_add(cell.cut_digest().len())
        .saturating_add(cell.measure_name().len())
        .saturating_add(cell.time_basis().len())
        .saturating_add(estimate_unit_spec_bytes(cell.unit_spec()))
        .saturating_add(size_of::<ExactContributionBounds>())
        .saturating_add(size_of::<ModeledCellRole>())
}

fn estimate_unit_entry_bytes(unit_key: &ProtectedUnitKey) -> usize {
    estimate_unit_key_bytes(unit_key).saturating_add(size_of::<i128>())
}

fn estimate_decoded_cell_ids_bytes(bitset: &[u64], ordered_cells: &[&ModeledCell]) -> usize {
    let mut bytes = 0usize;
    for (cell_idx, modeled) in ordered_cells.iter().enumerate() {
        let word_idx = cell_idx / 64;
        let bit_mask = 1u64 << (cell_idx % 64);
        if let Some(&word) = bitset.get(word_idx)
            && (word & bit_mask) != 0
        {
            bytes = bytes.saturating_add(modeled.cell.cell_id().len());
        }
    }
    bytes
}

fn decode_cell_ids(bitset: &[u64], ordered_cells: &[&ModeledCell]) -> Vec<String> {
    let mut ids = Vec::new();
    for (cell_idx, modeled) in ordered_cells.iter().enumerate() {
        let word_idx = cell_idx / 64;
        let bit_mask = 1u64 << (cell_idx % 64);
        if let Some(&word) = bitset.get(word_idx)
            && (word & bit_mask) != 0
        {
            ids.push(modeled.cell.cell_id().to_owned());
        }
    }
    ids
}

fn compute_partition_digest(
    request: &ResidualClassRequest,
    modeled_cell_ids: &[String],
    candidate_cell_ids: &[String],
    total_distinct_units: usize,
    removed_known_units: usize,
    residual_unit_count: usize,
    classes: &[ResidualClassSummary],
) -> Result<String, ResidualClassError> {
    let min_int = ExactInt::parse(&request.bounds.min_minor_units().to_string())?;
    let max_int = ExactInt::parse(&request.bounds.max_minor_units().to_string())?;

    let mut class_entries = Vec::with_capacity(classes.len());
    for cls in classes {
        let total_int = ExactInt::parse(&cls.class_total_minor_units.to_string())?;
        let lower_int = ExactInt::parse(&cls.lower_bound_minor_units.to_string())?;
        let upper_int = ExactInt::parse(&cls.upper_bound_minor_units.to_string())?;
        class_entries.push(json!({
            "cellIds": cls.cell_ids,
            "memberCount": cls.member_count,
            "classTotal": encode_exact_int(&total_int),
            "lowerBound": encode_exact_int(&lower_int),
            "upperBound": encode_exact_int(&upper_int),
        }));
    }

    let payload = json!({
        "format": RESIDUAL_PARTITION_DOMAIN,
        "cutDigest": request.cut_digest,
        "measureName": request.measure_name,
        "timeBasis": request.time_basis,
        "unitSpec": {
            "domain": request.unit_spec.domain(),
            "keyFields": request.unit_spec.key_fields(),
        },
        "minDistinctUnits": request.min_distinct_units,
        "bounds": {
            "minMinorUnits": encode_exact_int(&min_int),
            "maxMinorUnits": encode_exact_int(&max_int),
        },
        "modeledCellIds": modeled_cell_ids,
        "candidateCellIds": candidate_cell_ids,
        "totalDistinctUnits": total_distinct_units,
        "removedKnownUnits": removed_known_units,
        "residualUnitCount": residual_unit_count,
        "classes": class_entries,
    });
    Ok(domain_digest_hex(RESIDUAL_PARTITION_DOMAIN, &payload)?)
}
