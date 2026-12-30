//! Managed publication gate adapter and aggregate-only rebuild path for
//! counterfactual child investigations across both `.ken` binary and `.html`
//! carriers (`RFC 13` §4–§5, `RFC 12` §3–§6, `PR07`, `T14`).
//!
//! **Safe intermediate state:** [`ManagedChildPublisher`] stays disabled by default
//! until configured with an authorized [`super::gate::ManagedPublicationGate`],
//! refuses offline readers unconditionally, and refuses distribution unless the
//! managed publisher commits an `Allow` `ken.release-decision/v1` binding the
//! exact final carrier bytes.

pub mod adapter;
pub mod inventory;
pub mod rebuild;

pub use adapter::{
    ChildCandidateCarrier, ChildPublishOutcome, ChildPublishRequest, ChildRetryRequest,
    CommittedChildAudit, ManagedChildPublisher, verify_committed_child_release,
};
pub use inventory::{
    CHILD_CARRIER_INVENTORY_DOMAIN, CHILD_CARRIER_INVENTORY_VERSION, ChildCarrierInventory,
    ChildInheritedEvidenceEntry, ChildParentLinkPolicy, ChildReleaseBindingError,
    ChildShellBinding, ChildStableReferences, inspect_child_carrier_inventory,
    replayable_child_allowed_roles, verify_detached_child_decision,
};
pub use rebuild::{
    AggregateOnlyAuditSummary, AggregateOnlyChildRequest, AggregateOnlyRebuildError,
    AggregateOnlyRebuildOutcome, RebuiltAggregateOnlyChild, rebuild_aggregate_only_child,
    verify_aggregate_only_carrier_clean,
};
