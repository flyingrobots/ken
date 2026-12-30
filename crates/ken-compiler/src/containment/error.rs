//! Typed error, gap, and rejection boundaries for the F06 containment solver (`EF02`, `EF03`).

use thiserror::Error;

use crate::containment::partition::AtomicCell;
use crate::domain::DomainError;
use crate::evidence::{EvidenceError, PlanStrategy, PopulationDomain};
use crate::ir::Layer;
use crate::trust::{WitnessGapReason, WitnessRejectionReason};
use crate::typecheck::TemporalRole;

/// Structural or configuration error returned before a valid `ken.coverage-decision/v1`
/// record can be constructed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ContainmentError {
    /// Underlying RFC 10 evidence record validation failed.
    #[error("invalid evidence record for containment solver: {0}")]
    Evidence(#[from] EvidenceError),
    /// Underlying F03 domain algebra or catalog lookup failed.
    #[error("domain algebra failure during containment solving: {0}")]
    Domain(#[from] DomainError),
    /// Canonical serialization or hashing failed.
    #[error("canonical encoding failure in containment adapter: {0}")]
    Canon(#[from] ken_canon::CanonError),
    /// Solver configuration digest (policy or trust profile) was not lowercase 64-hex.
    #[error("invalid solver config digest for {field}: {value:?}")]
    InvalidConfigDigest {
        /// Configuration field name.
        field: &'static str,
        /// Observed invalid digest string.
        value: String,
    },
    /// Cut-bound store rejected an invalid cut identifier or duplicate segment registration.
    #[error("cut-bound segment store error: {reason}")]
    StoreError {
        /// Actionable explanation.
        reason: String,
    },
    /// Evaluating an established proposal failed against the cut-bound content adapter.
    #[error("cut-bound proposal evaluation failed for segment {segment_id:?}: {reason}")]
    EvaluationFailed {
        /// Offending segment identifier.
        segment_id: String,
        /// Actionable failure reason.
        reason: String,
    },
}

/// Machine-classified reason a requirement cannot yet be established (`RequiresEvidence`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageGapKind {
    /// One or more sub-intervals or key-set cells in the demanded domain lack a verified supplier.
    MissingRangeCoverage,
    /// The `NULL` branch on `field_id` is admitted by the demand but uncovered by offered segments.
    MissingNullBranchCoverage {
        /// Field whose `NULL` branch lacks verified coverage.
        field_id: String,
    },
    /// No verified segment exists at the demanded analytical layer (e.g. only Bronze for Silver).
    MissingLayerCoverage {
        /// Required analytical layer.
        required: Layer,
    },
    /// No verified segment exists for the demanded relation.
    MissingRelationCoverage,
    /// Requirement demands resolution history (`WHY`/rehearsal) which available segments lack.
    MissingResolutionHistory,
    /// A candidate manifest claim was unestablished, unverified, expired, or from an unknown issuer.
    UnestablishedClaim {
        /// Manifest claim identifier.
        claim_id: String,
        /// Underlying F05 gap reasons explaining why the claim could not establish coverage.
        reasons: Vec<WitnessGapReason>,
    },
    /// Two overlapping segments have distinct digests/domains and content bytes were unavailable
    /// offline to verify agreement (fail-closed).
    OverlapContentUnavailable {
        /// Canonical sorted segment identifiers whose overlap could not be verified.
        segment_ids: Vec<String>,
    },
}

impl CoverageGapKind {
    /// Returns the stable machine-readable reason code for `ken.coverage-decision/v1`.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::MissingRangeCoverage => "MISSING_RANGE_COVERAGE",
            Self::MissingNullBranchCoverage { .. } => "MISSING_NULL_BRANCH_COVERAGE",
            Self::MissingLayerCoverage { .. } => "MISSING_LAYER_COVERAGE",
            Self::MissingRelationCoverage => "MISSING_RELATION_COVERAGE",
            Self::MissingResolutionHistory => "MISSING_RESOLUTION_HISTORY",
            Self::UnestablishedClaim { .. } => "UNESTABLISHED_CLAIM",
            Self::OverlapContentUnavailable { .. } => "OVERLAP_CONTENT_UNAVAILABLE",
        }
    }
}

/// Actionable gap diagnostic explaining what verified coverage is missing (`RequiresEvidence`).
#[derive(Debug, Clone, PartialEq)]
pub struct CoverageGap {
    /// Requirement ID (lowercase 64-hex) that remains unsatisfied.
    pub requirement_id: String,
    /// Demanded relation name.
    pub relation: String,
    /// Demanded analytical layer.
    pub layer: Layer,
    /// Typed gap classification.
    pub kind: CoverageGapKind,
    /// RFC 10 [`PopulationDomain`] covering the gap when a range/NULL hole was identified.
    ///
    /// When [`Self::uncovered_cell`] is `Some(cell)` and `!cell.domain_is_exact`, this domain is a
    /// conservative half-open superset of the exact uncovered [`AtomicCell`] (for example, a dense
    /// open-lower gap `(k, z)` is lowered to `[k, z)` while `cell.atoms` preserves
    /// `CutPoint::After(k)`).
    pub uncovered_domain: Option<PopulationDomain>,
    /// Exact uncovered [`AtomicCell`] carrying typed `CutPoint` bounds (`At`, `After`, `NegInf`,
    /// `PosInf`) and `NULL` atoms when this gap originates from a partitioned cell.
    pub uncovered_cell: Option<AtomicCell>,
    /// Human-readable diagnostic detail.
    pub detail: String,
}

impl CoverageGap {
    /// Returns `true` when [`Self::uncovered_domain`] represents the uncovered population
    /// exactly, or `false` when it is a conservative half-open superset of
    /// [`Self::uncovered_cell`].
    #[must_use]
    pub fn is_uncovered_domain_exact(&self) -> bool {
        self.uncovered_cell
            .as_ref()
            .is_none_or(|cell| cell.domain_is_exact)
    }
}

/// Machine-classified reason coverage admission was rejected as invalid or contradictory (`Rejected`).
#[derive(Debug, Clone, PartialEq)]
pub enum CoverageRejectionKind {
    /// Manifest subject disagreed with the footprint subject on a specific semantic field.
    SubjectBindingMismatch {
        /// Exact `EvidenceSubject` field name that disagreed.
        field: &'static str,
    },
    /// Footprint carried zero or multiple subjects (outside single-relation F06 scope).
    UnsupportedMultiSubject {
        /// Number of subjects present on the footprint.
        count: usize,
    },
    /// Plan alternative uses a strategy not dischargeable by F06 containment.
    UnsupportedPlanStrategy {
        /// Strategy that could not be discharged.
        strategy: PlanStrategy,
    },
    /// Caller supplied a verified claim referencing a `claim_id` absent from the manifest.
    UnknownClaimReference {
        /// Unrecognized claim identifier.
        claim_id: String,
    },
    /// F05 witness verification rejected a manifest claim (revoked, tampered, mismatched, failed).
    RejectedWitness {
        /// Manifest claim identifier.
        claim_id: String,
        /// Target segment identifier.
        segment_id: String,
        /// Underlying F05 rejection reasons.
        reasons: Vec<WitnessRejectionReason>,
    },
    /// A `CheckedWitness` disagreed with its manifest segment descriptor or footprint subject.
    WitnessSegmentBindingMismatch {
        /// Manifest claim identifier.
        claim_id: String,
        /// Target segment identifier.
        segment_id: String,
    },
    /// A segment referenced an unresolved external URI, which cannot discharge offline coverage.
    UnresolvedExternalSegment {
        /// Segment identifier carrying `ContentRef::ExternalUnresolved`.
        segment_id: String,
    },
    /// Two overlapping verified complete segments disagreed on the rows in their overlap cell.
    ConflictingOverlap {
        /// Canonical primary supplier segment identifier.
        left_segment_id: String,
        /// Conflicting overlapping segment identifier.
        right_segment_id: String,
        /// Exact overlap cell domain where the conflict occurred.
        overlap_domain: PopulationDomain,
    },
    /// An `EmptyCompleteRange` segment contained non-empty rows inside its claimed empty domain.
    ContradictoryEmptySegment {
        /// Offending segment identifier.
        segment_id: String,
        /// Number of rows observed inside the claimed empty cell.
        observed_rows: usize,
    },
    /// Required fields were split across multiple partial-projection segments; stitching is refused.
    UnsupportedProjectionStitching {
        /// Required fields missing from individual segments.
        missing_fields: Vec<String>,
        /// Partial-projection segment identifiers that together cover the fields.
        candidate_segment_ids: Vec<String>,
    },
    /// A candidate segment declared conflicting unit, currency, type, or temporal role on a field.
    IncompatibleFieldMetadata {
        /// Offending segment identifier.
        segment_id: String,
        /// Field identifier whose metadata disagreed with the requirement.
        field_id: String,
    },
    /// Candidate segment operated on a conflicting temporal basis (`EVENT_TIME` vs `OBSERVATION_TIME`).
    MixedTemporalBasis {
        /// Offending segment identifier.
        segment_id: String,
        /// Temporal role required by the demand.
        demand_role: TemporalRole,
        /// Conflicting temporal role declared by the segment.
        segment_role: TemporalRole,
    },
    /// Content digest verification failed when reading a segment for overlap checking.
    SegmentContentIntegrityFailed {
        /// Offending segment identifier.
        segment_id: String,
    },
    /// Cut-bound content adapter refused a cut binding mismatch.
    CutBindingMismatch {
        /// Offending segment identifier.
        segment_id: String,
    },
    /// An explicit proof complexity budget was exhausted (no silent truncation).
    ProofBudgetExceeded {
        /// Budget dimension name.
        budget: &'static str,
        /// Observed count or steps.
        observed: usize,
        /// Configured cap.
        max: usize,
    },
    /// A candidate segment declared a malformed or invalid domain against the catalog.
    MalformedSegmentDomain {
        /// Offending segment identifier.
        segment_id: String,
    },
    /// A footprint requirement declared a malformed or contradictory domain against the catalog.
    MalformedRequirementDomain,
    /// Two sufficient-statistics cohorts overlapped (including duplicate populations);
    /// overlapping aggregates can never be concatenated (`RFC 10 §4`, `EF05`).
    OverlappingSufficientStatistics {
        /// First overlapping cohort segment identifier.
        left_segment_id: String,
        /// Second overlapping cohort segment identifier.
        right_segment_id: String,
        /// Domain cell where overlap occurred.
        overlap_domain: PopulationDomain,
    },
    /// A sufficient-statistics cohort extended outside the demanded population domain and
    /// cannot be sliced without raw row inputs (`EF05`).
    SufficientStatsScopeMismatch {
        /// Overhanging cohort segment identifier.
        segment_id: String,
    },
    /// A `SufficientStatistics` plan alternative violated exact-profile or values-only
    /// eligibility invariants (`EF05`).
    SufficientStatsIneligible {
        /// Diagnostic reason the shortcut is forbidden.
        reason: String,
    },
}

impl CoverageRejectionKind {
    /// Returns the stable machine-readable reason code for `ken.coverage-decision/v1`.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::SubjectBindingMismatch { .. } => "SUBJECT_BINDING_MISMATCH",
            Self::UnsupportedMultiSubject { .. } => "UNSUPPORTED_MULTI_SUBJECT",
            Self::UnsupportedPlanStrategy { .. } => "UNSUPPORTED_PLAN_STRATEGY",
            Self::UnknownClaimReference { .. } => "UNKNOWN_CLAIM_REFERENCE",
            Self::RejectedWitness { .. } => "REJECTED_WITNESS",
            Self::WitnessSegmentBindingMismatch { .. } => "WITNESS_SEGMENT_BINDING_MISMATCH",
            Self::UnresolvedExternalSegment { .. } => "UNRESOLVED_EXTERNAL_SEGMENT",
            Self::ConflictingOverlap { .. } => "CONFLICTING_OVERLAP",
            Self::ContradictoryEmptySegment { .. } => "CONTRADICTORY_EMPTY_SEGMENT",
            Self::UnsupportedProjectionStitching { .. } => "UNSUPPORTED_PROJECTION_STITCHING",
            Self::IncompatibleFieldMetadata { .. } => "INCOMPATIBLE_FIELD_METADATA",
            Self::MixedTemporalBasis { .. } => "MIXED_TEMPORAL_BASIS",
            Self::SegmentContentIntegrityFailed { .. } => "SEGMENT_CONTENT_INTEGRITY_FAILED",
            Self::CutBindingMismatch { .. } => "CUT_BINDING_MISMATCH",
            Self::ProofBudgetExceeded { .. } => "PROOF_BUDGET_EXCEEDED",
            Self::MalformedSegmentDomain { .. } => "MALFORMED_SEGMENT_DOMAIN",
            Self::MalformedRequirementDomain => "MALFORMED_REQUIREMENT_DOMAIN",
            Self::OverlappingSufficientStatistics { .. } => "OVERLAPPING_SUFFICIENT_STATISTICS",
            Self::SufficientStatsScopeMismatch { .. } => "SUFFICIENT_STATS_SCOPE_MISMATCH",
            Self::SufficientStatsIneligible { .. } => "SUFFICIENT_STATS_INELIGIBLE",
        }
    }
}

/// Actionable rejection diagnostic explaining why coverage admission was refused (`Rejected`).
#[derive(Debug, Clone, PartialEq)]
pub struct CoverageRejection {
    /// Requirement ID associated with this rejection, if scoped to a specific requirement.
    pub requirement_id: Option<String>,
    /// Typed rejection classification.
    pub kind: CoverageRejectionKind,
    /// Human-readable diagnostic detail.
    pub detail: String,
}
