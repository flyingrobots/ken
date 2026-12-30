//! Error, integrity violation, and snapshot conflict types for the protected
//! transactional publisher store (`RFC 12` §5, `DC06`, `U09`).

use std::path::PathBuf;

use ken_canon::CanonError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::super::authority::{PolicyRegistryError, ReleaseVerdict};
use super::super::decision::ReleaseEvaluationError;
use super::super::history::HistoryError;
use super::super::policy::PolicyError;
use super::super::unit_resolution::UnitResolutionError;
use super::records::{CommitStatement, DeliveryIntentState};

/// Structural or referential integrity violation detected while opening,
/// recovering, or auditing the protected publisher store (`RFC 12` §5, `U09`).
///
/// The store fails closed on any violation and never silently repairs corruption.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IntegrityViolation {
    /// A committed ledger exposure pointed to a `decision_id` absent from the decisions table.
    OrphanExposureWithoutDecision {
        /// Composition domain partition containing the orphan exposure.
        domain_id: String,
        /// Orphan exposure identifier.
        exposure_id: String,
        /// Missing decision digest referenced by the exposure.
        decision_id: String,
    },
    /// A committed ledger exposure pointed to a `Deny` or `Review` decision.
    ExposureReferencesNonAllowDecision {
        /// Composition domain partition containing the exposure.
        domain_id: String,
        /// Exposure identifier.
        exposure_id: String,
        /// Referenced non-`Allow` decision digest.
        decision_id: String,
        /// Verdict stored on the referenced decision.
        verdict: ReleaseVerdict,
    },
    /// A committed `Allow` decision had zero exposures in the ledger.
    AllowDecisionMissingExposure {
        /// Decision digest lacking committed exposures.
        decision_id: String,
    },
    /// A committed `Allow` decision had no corresponding delivery intent record.
    AllowDecisionMissingDeliveryIntent {
        /// Decision digest lacking its delivery intent.
        decision_id: String,
    },
    /// A committed `Allow` decision lacked its required `authorization_snapshot` binding.
    AllowDecisionMissingAuthorizationSnapshot {
        /// Decision digest lacking `authorization_snapshot`.
        decision_id: String,
    },
    /// A committed `Deny` or `Review` decision unexpectedly carried exposures or delivery intents.
    RefusalDecisionHasEffects {
        /// Refusal decision digest.
        decision_id: String,
        /// Refusal verdict (`Deny` or `Review`).
        verdict: ReleaseVerdict,
        /// Unexpected exposure count referencing this refusal.
        exposure_count: usize,
        /// Unexpected delivery intent count referencing this refusal.
        intent_count: usize,
    },
    /// A delivery intent pointed to a missing or non-`Allow` decision.
    DeliveryIntentWithoutAllowDecision {
        /// Delivery intent identifier.
        intent_id: String,
        /// Referenced decision digest.
        decision_id: String,
    },
    /// A delivery intent listed an exposure identifier missing from its ledger domain.
    DeliveryIntentMissingExposure {
        /// Delivery intent identifier.
        intent_id: String,
        /// Missing exposure identifier.
        exposure_id: String,
    },
    /// A delivery intent's committed staged bytes blob was missing or failed SHA-256 verification.
    DeliveryIntentMissingOrCorruptedBlob {
        /// Delivery intent identifier.
        intent_id: String,
        /// Expected SHA-256 hex digest recorded on the delivery intent.
        expected_sha256: String,
        /// Diagnostic failure detail.
        detail: String,
    },
    /// A delivery intent's recomputed canonical digest disagreed with its stored digest.
    DeliveryIntentDigestMismatch {
        /// Delivery intent identifier.
        intent_id: String,
    },
    /// A persisted delivery intent carried an invalid lifecycle state or violated its
    /// attempt-count or byte-count invariants.
    DeliveryIntentInvalidState {
        /// Delivery intent identifier.
        intent_id: String,
        /// Diagnostic failure detail.
        detail: String,
    },
    /// A stored decision record's recomputed canonical digest disagreed with its stored digest.
    DecisionDigestMismatch {
        /// Stored decision digest key.
        decision_id: String,
    },
    /// A committed `Allow` decision's pre-commit domain heads disagreed with the exposure sequence.
    DecisionContainsPostCommitHead {
        /// Affected decision digest.
        decision_id: String,
        /// Affected composition domain identifier.
        domain_id: String,
    },
    /// A ledger partition failed sequence contiguity or hash-chain verification.
    PartitionChainCorrupted {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// A ledger partition fell below its recorded monotonic high-water watermark or diverged.
    PartitionWatermarkViolated {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Expected minimum sequence from watermark.
        expected_min_sequence: u64,
        /// Observed sequence in the partition.
        observed_sequence: u64,
    },
    /// A committed exposure was missing its required protected membership witness or digest disagreed.
    MissingOrMismatchedWitness {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Affected exposure identifier.
        exposure_id: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Stored overlap index generation regressed or digest verification failed.
    OverlapIndexCorrupted {
        /// Diagnostic detail.
        detail: String,
    },
    /// Sealed transaction journal chain failed linkage or digest verification.
    TransactionChainBroken {
        /// Generation at which the chain broke.
        generation: u64,
        /// Diagnostic detail.
        detail: String,
    },
    /// Request-ID binding table disagreed with its referenced decision or delivery intent.
    RequestBindingInconsistent {
        /// Affected request identifier.
        request_id: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Durable delivery attempt audit history referenced an unknown delivery intent.
    OrphanDeliveryAttempt {
        /// Unknown delivery intent identifier referenced in delivery attempts.
        intent_id: String,
    },
    /// A persisted delivery attempt audit record violated identity, attempt-number, or byte-count invariants.
    InvalidDeliveryAttemptRecord {
        /// Affected delivery intent identifier.
        intent_id: String,
        /// Zero-based index of the invalid attempt record in the intent's attempt log.
        attempt_index: usize,
        /// Specific invariant violation detail.
        detail: String,
    },
}

/// Reason a pre-evaluated snapshot was invalidated when entering a serializable commit
/// transaction (`RFC 12` §5, `DC06`, `U09`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapshotConflictReason {
    /// Trusted issuers, policies, or grants changed since the pre-evaluation snapshot.
    PolicyOrGrantsChanged {
        /// Policy generation captured during pre-evaluation.
        snapshot_policy_generation: u64,
        /// Current live policy generation in the store.
        current_policy_generation: u64,
    },
    /// Overlap index generation changed since pre-evaluation (invalidates even if old heads match).
    OverlapIndexGenerationChanged {
        /// Overlap generation bound in the pre-evaluation snapshot.
        snapshot_generation: u64,
        /// Current live overlap generation in the store.
        current_generation: u64,
    },
    /// Overlap index canonical digest changed since pre-evaluation.
    OverlapIndexDigestChanged {
        /// Overlap index digest bound in the pre-evaluation snapshot.
        snapshot_digest: String,
        /// Current live overlap index digest in the store.
        current_digest: String,
    },
    /// A bound composition domain head advanced, regressed, or changed digest.
    DomainHeadChanged {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Head sequence captured during pre-evaluation.
        snapshot_sequence: u64,
        /// Current live head sequence in the store.
        current_sequence: u64,
    },
    /// A bound composition domain partition disappeared from the ledger.
    DomainPartitionMissing {
        /// Missing domain identifier.
        domain_id: String,
    },
    /// A bound composition domain partition became unhealthy.
    DomainPartitionUnhealthy {
        /// Unhealthy domain identifier.
        domain_id: String,
    },
    /// A new applicable composition domain appeared since pre-evaluation.
    ApplicableDomainSetChanged {
        /// Newly applicable composition domain identifier.
        added_domain_id: String,
    },
    /// Pre-evaluation lacked a resolved history snapshot and must be re-evaluated live.
    StaleHistorySnapshotMissing,
}

/// Errors returned by [`super::PublisherStore`] initialization, recovery, and transactional operations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Required identifier was empty, whitespace-only, or contained NUL.
    #[error("invalid store identifier {field}: {detail}")]
    InvalidIdentifier {
        /// Field name that failed validation.
        field: &'static str,
        /// Validation failure detail.
        detail: String,
    },
    /// Attempted to initialize a directory that already contains an initialized store.
    #[error("publisher store already initialized at {}", path.display())]
    StoreAlreadyInitialized {
        /// Store root path.
        path: PathBuf,
    },
    /// Attempted to open a directory that has not been initialized as a publisher store.
    #[error("publisher store not initialized at {}", path.display())]
    StoreNotInitialized {
        /// Store root path.
        path: PathBuf,
    },
    /// Restricted store path had group or world access bits set on Unix.
    #[error("insecure permissions {mode:#o} on restricted store path {}", path.display())]
    InsecurePermissions {
        /// Affected restricted path.
        path: PathBuf,
        /// Observed POSIX permission mode bits.
        mode: u32,
    },
    /// Encountered a symbolic link or unexpected file type inside the restricted store tree.
    #[error("disallowed file type at restricted store path {}: {detail}", path.display())]
    DisallowedFileType {
        /// Affected restricted path.
        path: PathBuf,
        /// Specific file-type violation detail.
        detail: String,
    },
    /// Pre-evaluated snapshot belonged to a different store or did not match the submitted candidate.
    #[error("preflight binding mismatch: {detail}")]
    PreflightBindingMismatch {
        /// Specific store or candidate binding disagreement.
        detail: String,
    },
    /// Publication has not been enabled (or has been disabled during rollback).
    #[error("publication is disabled on this store; enable publication after restricted setup")]
    PublicationDisabled,
    /// Timed out waiting to acquire the exclusive writer lock file.
    #[error("timed out acquiring exclusive store lock at {} after {attempts} attempts", path.display())]
    LockAcquisitionTimeout {
        /// Lock file path.
        path: PathBuf,
        /// Number of acquisition attempts made.
        attempts: u32,
    },
    /// Filesystem I/O failure during a durable store operation.
    #[error("store I/O error during {operation} on {}: {source}", path.display())]
    Io {
        /// Logical filesystem operation name.
        operation: &'static str,
        /// Target file or directory path.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Record or blob exceeded configured byte limit before allocation.
    #[error("store size limit exceeded on {}: observed {observed_bytes} bytes > max {max_bytes}", path.display())]
    SizeLimitExceeded {
        /// Path exceeding the size limit.
        path: PathBuf,
        /// Observed file or payload size in bytes.
        observed_bytes: u64,
        /// Configured ceiling in bytes.
        max_bytes: u64,
    },
    /// On-disk envelope, magic tag, version, JSON structure, trailing bytes, or checksum failed.
    #[error("corrupted store record at {}: {detail}", path.display())]
    CorruptedRecord {
        /// Path of the corrupted record.
        path: PathBuf,
        /// Specific corruption diagnosis.
        detail: String,
    },
    /// Cross-table recovery or integrity audit detected one or more violations.
    #[error("store integrity verification failed with {} violation(s)", violations.len())]
    IntegrityCheckFailed {
        /// Canonically ordered list of all detected integrity violations.
        violations: Vec<IntegrityViolation>,
    },
    /// Reused an already-committed `request_id` with a different subject, destination, or bytes.
    #[error("request id {request_id:?} already bound to a different subject: {detail}")]
    RequestIdSubjectConflict {
        /// Conflicting publisher request identifier.
        request_id: String,
        /// Specific subject field disagreement.
        detail: String,
    },
    /// Attempted to update the overlap index without advancing its generation monotonically.
    #[error(
        "overlap index generation must strictly increase: current {current_generation}, attempted {attempted_generation}"
    )]
    OverlapGenerationNotMonotonic {
        /// Current live overlap index generation.
        current_generation: u64,
        /// Attempted non-increasing overlap index generation.
        attempted_generation: u64,
    },
    /// Referenced delivery intent identifier was not found in the store.
    #[error("unknown delivery intent {intent_id:?}")]
    UnknownDeliveryIntent {
        /// Missing delivery intent identifier.
        intent_id: String,
    },
    /// Attempted an invalid state transition on a committed delivery intent.
    #[error("invalid delivery intent transition for {intent_id:?}: {from:?} -> {to:?}")]
    InvalidIntentTransition {
        /// Affected delivery intent identifier.
        intent_id: String,
        /// Current committed state.
        from: DeliveryIntentState,
        /// Attempted next state.
        to: DeliveryIntentState,
    },
    /// Supplied delivery attempt or audit record violated identity, attempt-number, or byte-count invariants.
    #[error("invalid delivery attempt record for {intent_id:?}: {detail}")]
    InvalidDeliveryAttempt {
        /// Affected delivery intent identifier.
        intent_id: String,
        /// Specific invariant violation detail.
        detail: String,
    },
    /// Deterministic fault injected at a specific commit statement during crash testing.
    #[error("injected fault at {crash_point_id} ({statement:?}): {detail}")]
    InjectedFault {
        /// Statement boundary where the fault was injected.
        statement: CommitStatement,
        /// Stable crash-point identifier (`KEN-U09-CRASH-NNN`).
        crash_point_id: &'static str,
        /// Fault description.
        detail: String,
    },
    /// Underlying `U01` release policy validation error.
    #[error("release policy error: {0}")]
    Policy(#[from] PolicyError),
    /// Underlying `U01` trusted policy registry error.
    #[error("policy registry error: {0}")]
    PolicyRegistry(#[from] PolicyRegistryError),
    /// Underlying `U05` history or overlap index error.
    #[error("history error: {0}")]
    History(#[from] HistoryError),
    /// Underlying `U08` release evaluation error.
    #[error("release evaluation error: {0}")]
    Evaluation(#[from] ReleaseEvaluationError),
    /// Underlying `U03` unit resolution verification error.
    #[error("unit resolution error: {0}")]
    UnitResolution(#[from] UnitResolutionError),
    /// Underlying canonical JCS framing error.
    #[error("canonical encoding error: {0}")]
    Canon(#[from] CanonError),
}
