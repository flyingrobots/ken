//! This module owns the independent release-checklist verifier, capability-matrix
//! enablement gate, version-pin catalog, and disabled-rollout operational rehearsal
//! harness (`RFC 12` §5–§6, `DC06`, `DC08`, `EF10`, `ADR 0003`, `Z03`).
//!
//! **Safe intermediate state:** Every new capability profile defaults to disabled
//! (`enabled = false`). An incomplete exam, missing or skipped negative control,
//! version-pin mismatch, missing owner signoff, withdrawn authority, disabled
//! publisher, or lost domain/ledger history keeps the affected capability closed
//! and emits zero delivered bytes without erasing recorded exposures or breaking
//! legacy v1 (`G6`) bundle verification.

pub mod catalog;
pub mod checklist;
pub mod rehearsal;

pub use catalog::{
    CapabilityProfile, EvidenceFamily, EvidenceProbeId, LegacyV1ReceiptAnchor,
    NegativeControlProof, NegativeControlVerdict, ProbeVerdict, RELEASE_CHECKLIST_DOMAIN,
    RELEASE_CHECKLIST_VERSION, ROLLOUT_REHEARSAL_REPORT_DOMAIN, ROLLOUT_REHEARSAL_REPORT_VERSION,
    RatifiedAdrId, RetainedProbeRun, VERSION_SUPPORT_MATRIX_VERSION, VersionPin,
    default_canonical_version_pins,
};
pub use checklist::{
    CapabilityEvaluation, CapabilityGateStatus, CapabilityProfileRequest, ChecklistError,
    GateBlockReason, ReleaseChecklist, ReleaseRolloutProfile, RolloutGateEvaluation,
    RolloutRehearsalVerdict,
};
pub use rehearsal::{
    DisabledPublisherRehearsalReport, LegacyV1VerificationReport, LostHistoryRehearsalReport,
    RehearsalError, WithdrawnAuthorityRehearsalReport,
    rehearse_disabled_publisher_preserves_exposures, rehearse_lost_history_and_operator_recovery,
    rehearse_withdrawn_authority_preserves_exposures, verify_legacy_v1_receipt_readable,
};
