//! This module owns the protected transactional publisher store that atomically
//! commits release decisions, multi-domain exposure appends, protected unit-membership
//! witnesses, immutable staged bytes, and pending delivery intents before handoff
//! (`RFC 12` §5, `DC06`, `U09`).
//!
//! **Safe intermediate state:** No external sink can consume an uncommitted intent.
//! Delivery intents are only constructed inside a durably committed generation, and
//! `Deny` or `Review` decisions record only the private refusal without advancing any
//! domain head or creating any delivery intent. Disabling publication (rollback)
//! preserves 100% of committed exposure history.

mod codec;
pub mod engine;
pub mod error;
pub(crate) mod fs_ops;
mod integrity;
pub mod records;

pub use engine::PublisherStore;
pub use error::{IntegrityViolation, SnapshotConflictReason, StoreError};
pub use records::{
    CommitCandidateInput, CommitConflictPolicy, CommitOutcome, CommitStatement,
    CommittedDecisionEntry, CommittedRequestBinding, DELIVERY_INTENT_DOMAIN, DeliveryAttemptKind,
    DeliveryAttemptRecord, DeliveryIntentRecord, DeliveryIntentState, FaultPlan, FaultTiming,
    POLICY_REGISTRY_DOMAIN, PUBLISHER_STORE_FORMAT_VERSION, PUBLISHER_STORE_MAGIC, RecoveryReport,
    STORE_HEAD_DOMAIN, STORE_STATE_DOMAIN, STORE_TX_DOMAIN, SnapshotPreflight, StoreInitConfig,
    StoreLimits, StoreSnapshot, TraceStep, TransactionTrace, UncommittedTrailingCommit,
};
