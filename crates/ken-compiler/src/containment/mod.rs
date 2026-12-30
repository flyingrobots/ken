//! Multi-segment population containment solver and cut-bound adapter (`F06`: `EF02`, `EF03`).
//!
//! Discharges `ken.evidence-footprint/v1` plan alternatives against F05-verified
//! `ken.coverage-manifest/v1` coverage claims by:
//! - partitioning compatible verified segments at all endpoints (preserving `NULL` branches);
//! - verifying content agreement across every overlapping atomic cell;
//! - choosing exactly one canonical supplier per cell (lowest UTF-8 `segment_id`) so
//!   compatible overlaps contribute once;
//! - refusing conflicting overlaps, gaps, unsupported projection stitching, unit/type/temporal
//!   mismatches, unverified/unestablished/revoked witnesses, and proof budget exhaustion;
//! - emitting a validated `ken.coverage-decision/v1` record plus a safe intermediate
//!   [`CoveragePlanProposal`] exclusively on `Established`.
//!
//! Execution dispatch belongs to `F07` (`flyingrobots/ken#89`); this module never invokes a
//! provider scan or constructs an execution handle.
//!
//! # Examples
//!
//! ```
//! use ken_compiler::containment::{CutBoundSegmentStore, ProofBudget, SegmentRow};
//! use ken_compiler::evidence::CanonicalValue;
//! use std::collections::BTreeMap;
//!
//! let mut store = CutBoundSegmentStore::new(
//!     "parley-vous",
//!     "flyingrobots/ken",
//!     "1".repeat(64),
//! )?;
//! let row = SegmentRow {
//!     values: BTreeMap::from([(
//!         "day".to_owned(),
//!         CanonicalValue::String("2026-01-01".to_owned()),
//!     )]),
//! };
//! let (digest, byte_len) = store.register_segment_rows("seg-day-01", vec![row])?;
//! assert_eq!(digest.len(), 64);
//! assert!(byte_len > 0);
//! assert!(ProofBudget::DEFAULT.max_partition_cells > 0);
//! # Ok::<(), ken_compiler::containment::ContainmentError>(())
//! ```

pub mod adapter;
pub mod error;
pub mod partition;
pub mod solver;

pub use adapter::{
    CutBoundSegmentStore, SEGMENT_ROWS_DOMAIN, SegmentContentAdapter, SegmentContentQuery,
    SegmentContentResult, SegmentRow, canonical_segment_rows_digest_hex, evaluate_proposal_rows,
};
pub use error::{
    ContainmentError, CoverageGap, CoverageGapKind, CoverageRejection, CoverageRejectionKind,
};
pub use partition::{
    AtomicCell, AxisAtom, CutPoint, MultiSegmentDischarge, PartitionBudget,
    discharge_demand_over_segments,
};
pub use solver::{
    CellAssignment, ClaimVerificationInput, CoveragePlanProposal, CoverageSolveOutcome,
    CoverageSolverConfig, DEFAULT_MAX_ENDPOINTS_PER_AXIS, DEFAULT_MAX_OVERLAP_CHECKS,
    DEFAULT_MAX_PARTITION_CELLS, DEFAULT_MAX_PROOF_STEPS, DEFAULT_MAX_ROWS_PER_OVERLAP_CHECK,
    DEFAULT_MAX_SOLVER_SEGMENTS, ProofBudget, ProofBudgetUsage, RequirementCoveragePlan,
    VerifiedSegmentClaim, VerifyAndSolveRequest, solve_coverage, verify_and_solve_coverage,
};
