//! This module owns join-aware managed disclosure rules for `data-query-ir/v2`
//! bounded Silver equijoins (`RFC 11` §J07, `RFC 12` §2–§6, `DC03`–`DC08`, `V08`).
//!
//! Preserves all existing `data-query-ir/v1` publication rules unchanged while adding:
//! - Join-aware private disclosure inventory mapping (`inventory`) carrying join key
//!   equality, absence/anti-join state, match counts/multiplicities, sort ordering,
//!   local and post-join filters, and verified `ken.join-receipt/v1` (`V06`) private
//!   match lineage even when both join keys are dropped from the final projection.
//! - Protected-unit accounting for joined restricted outputs (`units`) counting distinct
//!   protected units (never row counts) and blocking unresolved/unknown unit mappings
//!   with `Review` and zero delivered bytes.
//! - Relationship/linkage grant enforcement and earlier-audience-file review triggers
//!   (`evaluator`) across overlapping audience history snapshots.
//! - Managed publication gate integration (`gate`) preserving uniform `RELEASE_BLOCKED`
//!   refusals, zero delivered bytes on every blocked path, and privileged audit records.

pub mod evaluator;
pub mod gate;
pub mod inventory;
pub mod units;

pub use evaluator::{
    EarlierAudienceFileReview, JoinDisclosureDecision, JoinDisclosureEvalRequest,
    JoinDisclosureReason, evaluate_join_disclosure,
};
pub use gate::{ManagedJoinGateOutcome, ManagedJoinPublicationGate, ManagedJoinSubmission};
pub use inventory::{
    JOIN_DISCLOSURE_INVENTORY_DOMAIN, JOIN_DISCLOSURE_INVENTORY_VERSION, JoinCandidateSpec,
    JoinDisclosureClassifier, JoinDisclosureInventory, JoinMatchLineageSummary,
};
pub use units::{JoinedCellResolutionSpec, JoinedUnitRow, resolve_joined_cell_units};
