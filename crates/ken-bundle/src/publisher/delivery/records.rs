//! Request identity, handoff requests, delivery state traces, and restart
//! reconciliation report types (`RFC 12` §5–§6, `DC07`, `U10`, `U12`).

use std::collections::BTreeSet;

use ken_canon::domain_digest_hex;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::super::authority::{PublicReleaseStatus, ReleaseAuthRequest, ReleaseVerdict};
use super::super::policy::ReleaseMode;
use super::super::store::{
    CommitOutcome, CommittedRequestBinding, DeliveryIntentRecord, DeliveryIntentState,
    RecoveryReport, UncommittedTrailingCommit,
};
use super::error::{DeliveryError, ReauthorizationBlockReason};

/// Canonical domain separator for [`DeliveryRequestIdentity`] digests (`U10`).
pub const DELIVERY_REQUEST_IDENTITY_DOMAIN: &str = "ken.publisher-delivery-request/v1";

/// Immutable identity binding a publisher-issued `request_id` to its exact destination,
/// audience, principal, purpose, policy binding, and committed staged bytes (`RFC 12` §5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeliveryRequestIdentity {
    /// Canonical SHA-256 hex digest over all immutable identity coordinates.
    pub identity_digest: String,
    /// Bound publisher-issued request identifier.
    pub request_id: String,
    /// Bound requesting principal.
    pub principal: String,
    /// Bound designated destination identifier.
    pub destination: String,
    /// Bound target audience identifier.
    pub audience: String,
    /// Bound publication purpose.
    pub purpose: String,
    /// Bound policy identifier.
    pub policy_id: String,
    /// Bound policy revision.
    pub policy_revision: u64,
    /// Bound release mode.
    pub release_mode: ReleaseMode,
    /// Bound canonical `U07` staged candidate digest.
    pub staged_candidate_digest: String,
    /// Bound lowercase SHA-256 hex digest of the immutable committed bytes.
    pub final_byte_digest: String,
    /// Bound byte length of the immutable committed bytes.
    pub final_byte_len: usize,
}

impl DeliveryRequestIdentity {
    /// Derives the canonical [`DeliveryRequestIdentity`] from a committed [`DeliveryIntentRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError::Canon`] if canonical JCS hashing fails.
    pub fn from_intent(intent: &DeliveryIntentRecord) -> Result<Self, DeliveryError> {
        Self::build(
            intent.request_id().to_owned(),
            intent.principal().to_owned(),
            intent.destination().to_owned(),
            intent.audience().to_owned(),
            intent.purpose().to_owned(),
            intent.policy_id().to_owned(),
            intent.policy_revision(),
            intent.release_mode(),
            intent.staged_candidate_digest().to_owned(),
            intent.final_byte_digest().to_owned(),
            intent.final_byte_len(),
        )
    }

    /// Derives the canonical [`DeliveryRequestIdentity`] from a [`CommittedRequestBinding`].
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError::Canon`] if canonical JCS hashing fails.
    pub fn from_request_binding(
        binding: &CommittedRequestBinding,
        release_mode: ReleaseMode,
    ) -> Result<Self, DeliveryError> {
        Self::build(
            binding.request_id.clone(),
            binding.principal.clone(),
            binding.destination.clone(),
            binding.audience.clone(),
            binding.purpose.clone(),
            binding.policy_id.clone(),
            binding.policy_revision,
            release_mode,
            binding.staged_candidate_digest.clone(),
            binding.final_byte_digest.clone(),
            binding.final_byte_len,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "constructs the complete immutable request identity binding all RFC 12 coordinates"
    )]
    fn build(
        request_id: String,
        principal: String,
        destination: String,
        audience: String,
        purpose: String,
        policy_id: String,
        policy_revision: u64,
        release_mode: ReleaseMode,
        staged_candidate_digest: String,
        final_byte_digest: String,
        final_byte_len: usize,
    ) -> Result<Self, DeliveryError> {
        let payload = json!({
            "audience": audience,
            "destination": destination,
            "finalByteDigest": final_byte_digest,
            "finalByteLen": final_byte_len,
            "policyId": policy_id,
            "policyRevision": policy_revision,
            "principal": principal,
            "purpose": purpose,
            "releaseMode": release_mode,
            "requestId": request_id,
            "stagedCandidateDigest": staged_candidate_digest,
        });
        let identity_digest = domain_digest_hex(DELIVERY_REQUEST_IDENTITY_DOMAIN, &payload)?;
        Ok(Self {
            identity_digest,
            request_id,
            principal,
            destination,
            audience,
            purpose,
            policy_id,
            policy_revision,
            release_mode,
            staged_candidate_digest,
            final_byte_digest,
            final_byte_len,
        })
    }
}

/// Optional caller-supplied byte and candidate assertions checked against the committed
/// delivery intent immediately before handoff (`RFC 12` §5.4–§5.5, `U10`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExpectedDeliverySubject<'a> {
    /// If provided, must match the committed immutable bytes byte-for-byte (length + SHA-256).
    pub staged_bytes: Option<&'a [u8]>,
    /// If provided, must match the committed `staged_candidate_digest`.
    pub staged_candidate_digest: Option<&'a str>,
    /// If provided, must match the committed `final_byte_digest`.
    pub expected_final_byte_digest: Option<&'a str>,
    /// If provided, must match the committed `final_byte_len`.
    pub expected_final_byte_len: Option<usize>,
}

/// Complete handoff request submitted to [`super::PublisherDeliveryWorker::deliver_request`].
#[derive(Debug, Clone)]
pub struct HandoffRequest<'a> {
    /// Publisher-issued request identifier bound to the committed delivery intent.
    pub request_id: String,
    /// Current authorization coordinates rechecked live against the store's policy registry.
    pub auth_request: &'a ReleaseAuthRequest,
    /// Optional byte/candidate identity assertions verified immediately before handoff.
    pub expected_subject: ExpectedDeliverySubject<'a>,
    /// Explicitly injected operational timestamp (UTC epoch seconds) for protected audit logs.
    pub recorded_at_epoch_secs: i64,
}

/// One structured step inside a [`DeliveryStateTrace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryTraceStep {
    /// 1-based step index within this handoff execution.
    pub step_index: usize,
    /// Deterministic worker phase label.
    pub phase: String,
    /// Committed delivery intent state before this step.
    pub state_before: DeliveryIntentState,
    /// Committed delivery intent state after this step.
    pub state_after: DeliveryIntentState,
    /// Bytes written to the sink during this step (`0` for non-write steps).
    pub bytes_written_delta: u64,
    /// Concise deterministic step diagnostic.
    pub detail: String,
}

/// Deterministic state transition and byte-count trace recorded for every handoff attempt (`U10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryStateTrace {
    /// Bound publisher-issued request identifier.
    pub request_id: String,
    /// Bound delivery intent identifier.
    pub intent_id: String,
    /// Bound committed `Allow` decision digest.
    pub decision_id: String,
    /// Bound designated destination identifier.
    pub destination: String,
    /// Exact byte length of the committed immutable payload.
    pub committed_byte_len: usize,
    /// Exact SHA-256 hex digest of the committed immutable payload.
    pub committed_byte_digest: String,
    /// Committed exposure identifiers retained throughout handoff and recovery.
    pub exposure_ids: BTreeSet<String>,
    /// Ordered trace steps recording every pre-check, state transition, and byte count.
    pub steps: Vec<DeliveryTraceStep>,
    /// Canonical outcome label (`delivered`, `already_delivered`, `interrupted_transfer`, `blocked_reauthorization`, `blocked_ambiguous_commit`).
    pub outcome_label: String,
}

/// Observable outcome of [`super::PublisherDeliveryWorker::deliver_request`] (`RFC 12` §5, `U10`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum DeliveryHandoffOutcome {
    /// Reauthorized committed bytes were accepted completely by the designated sink.
    Delivered {
        /// Updated delivery intent record in [`DeliveryIntentState::Delivered`].
        intent: DeliveryIntentRecord,
        /// Monotonic transfer attempt number that succeeded (`>= 1`).
        attempt_number: u64,
        /// Bytes written to the sink during this attempt (equals `total_committed_bytes`).
        bytes_written_this_attempt: u64,
        /// Total committed immutable byte length.
        total_committed_bytes: u64,
        /// Committed exposure identifiers retained across all applicable domains.
        exposure_ids: BTreeSet<String>,
        /// Deterministic state and byte-count trace.
        trace: DeliveryStateTrace,
    },
    /// Intent was already in terminal [`DeliveryIntentState::Delivered`]; zero extra bytes written.
    AlreadyDelivered {
        /// Existing terminal delivery intent record.
        intent: DeliveryIntentRecord,
        /// Live reauthorization verdict observed during this idempotent check.
        current_authorization_verdict: ReleaseVerdict,
        /// Committed exposure identifiers retained across all applicable domains.
        exposure_ids: BTreeSet<String>,
        /// Deterministic state and byte-count trace.
        trace: DeliveryStateTrace,
    },
    /// Sink transfer failed or was interrupted; committed exposure remains seen and retryable.
    InterruptedTransfer {
        /// Updated delivery intent record in [`DeliveryIntentState::InProgress`].
        intent: DeliveryIntentRecord,
        /// Monotonic transfer attempt number that was interrupted (`>= 1`).
        attempt_number: u64,
        /// Bytes reported written on this interrupted attempt (`0..=committed_byte_len`).
        bytes_written_this_attempt: u64,
        /// Total committed immutable byte length.
        committed_byte_len: u64,
        /// `true` when external receipt is uncertain (recipient may have seen all written bytes).
        receipt_unknown: bool,
        /// Transport interruption diagnostic.
        detail: String,
        /// Committed exposure identifiers retained across all applicable domains.
        exposure_ids: BTreeSet<String>,
        /// Deterministic state and byte-count trace.
        trace: DeliveryStateTrace,
    },
    /// Live reauthorization failed immediately before handoff; zero bytes written while retaining exposure.
    BlockedReauthorization {
        /// Updated delivery intent record in [`DeliveryIntentState::BlockedOnReauthorization`].
        intent: DeliveryIntentRecord,
        /// Privileged reauthorization block reason.
        block_reason: ReauthorizationBlockReason,
        /// Uniform unprivileged public refusal status (`RELEASE_BLOCKED`).
        public_status: PublicReleaseStatus,
        /// Committed exposure identifiers retained across all applicable domains.
        exposure_ids: BTreeSet<String>,
        /// Deterministic state and byte-count trace.
        trace: DeliveryStateTrace,
    },
    /// Delivery is blocked because the intent is in [`DeliveryIntentState::AmbiguousCommit`]; zero bytes written.
    BlockedAmbiguousCommit {
        /// Unchanged delivery intent record in [`DeliveryIntentState::AmbiguousCommit`].
        intent: DeliveryIntentRecord,
        /// Privileged diagnostic describing the commit ambiguity.
        detail: String,
        /// Uniform unprivileged public refusal status (`RELEASE_BLOCKED`).
        public_status: PublicReleaseStatus,
        /// Committed exposure identifiers retained across all applicable domains.
        exposure_ids: BTreeSet<String>,
        /// Deterministic state and byte-count trace.
        trace: DeliveryStateTrace,
    },
}

impl DeliveryHandoffOutcome {
    /// Bytes written to the sink during this handoff call (`0` for any blocked or already-delivered outcome).
    #[must_use]
    pub const fn bytes_written_this_attempt(&self) -> u64 {
        match self {
            Self::Delivered {
                bytes_written_this_attempt,
                ..
            }
            | Self::InterruptedTransfer {
                bytes_written_this_attempt,
                ..
            } => *bytes_written_this_attempt,
            Self::AlreadyDelivered { .. }
            | Self::BlockedReauthorization { .. }
            | Self::BlockedAmbiguousCommit { .. } => 0,
        }
    }

    /// Resulting [`DeliveryIntentRecord`] after this handoff attempt.
    #[must_use]
    pub const fn intent(&self) -> &DeliveryIntentRecord {
        match self {
            Self::Delivered { intent, .. }
            | Self::AlreadyDelivered { intent, .. }
            | Self::InterruptedTransfer { intent, .. }
            | Self::BlockedReauthorization { intent, .. }
            | Self::BlockedAmbiguousCommit { intent, .. } => intent,
        }
    }

    /// Committed exposure identifiers retained across all applicable domains.
    #[must_use]
    pub const fn exposure_ids(&self) -> &BTreeSet<String> {
        match self {
            Self::Delivered { exposure_ids, .. }
            | Self::AlreadyDelivered { exposure_ids, .. }
            | Self::InterruptedTransfer { exposure_ids, .. }
            | Self::BlockedReauthorization { exposure_ids, .. }
            | Self::BlockedAmbiguousCommit { exposure_ids, .. } => exposure_ids,
        }
    }

    /// Deterministic state and byte-count trace for this handoff attempt.
    #[must_use]
    pub const fn trace(&self) -> &DeliveryStateTrace {
        match self {
            Self::Delivered { trace, .. }
            | Self::AlreadyDelivered { trace, .. }
            | Self::InterruptedTransfer { trace, .. }
            | Self::BlockedReauthorization { trace, .. }
            | Self::BlockedAmbiguousCommit { trace, .. } => trace,
        }
    }
}

/// Combined outcome of committing (or reusing) a candidate and running the reauthorized
/// delivery handoff (`U10`).
#[derive(Debug, Clone)]
#[must_use]
pub enum CommitAndDeliverOutcome {
    /// Release evaluation produced `Deny` or `Review`; zero exposures, zero delivery intents, zero sink bytes.
    CommitRefused {
        /// Underlying transactional refusal outcome.
        commit: Box<CommitOutcome>,
    },
    /// Commit succeeded (or reused an identical existing committed `Allow`) and handoff executed.
    CommittedAndHandled {
        /// Underlying transactional commit or reuse outcome (`CommittedAllow` or `ReusedExistingAllow`).
        commit: Box<CommitOutcome>,
        /// Delivery handoff outcome after rechecking authority and byte identity.
        handoff: Box<DeliveryHandoffOutcome>,
    },
}

impl CommitAndDeliverOutcome {
    /// Borrows the underlying transactional [`CommitOutcome`].
    #[must_use]
    pub const fn commit(&self) -> &CommitOutcome {
        match self {
            Self::CommitRefused { commit } | Self::CommittedAndHandled { commit, .. } => commit,
        }
    }

    /// Borrows the [`DeliveryHandoffOutcome`] when the commit admitted delivery (`None` on refusal).
    #[must_use]
    pub const fn handoff(&self) -> Option<&DeliveryHandoffOutcome> {
        match self {
            Self::CommitRefused { .. } => None,
            Self::CommittedAndHandled { handoff, .. } => Some(handoff),
        }
    }
}

/// Classification assigned to each persisted delivery intent during restart reconciliation (`U10`, `U12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "classification", rename_all = "snake_case")]
pub enum ReconciledIntentClassification {
    /// Durably committed in `Pending`; ready for reauthorized handoff.
    PendingReady,
    /// Interrupted mid-transfer (`InProgress`); exposure treated as seen and retryable after reauthorization.
    InterruptedTransferRecoverable {
        /// Highest transfer attempt count recorded before restart.
        attempt_count: u64,
        /// Highest bytes reported written on the interrupted attempt.
        bytes_written: u64,
    },
    /// Previously blocked on live reauthorization; exposure retained, retryable if authority is restored.
    BlockedOnReauthorization {
        /// Privileged reason recorded when reauthorization refused handoff.
        reason: String,
    },
    /// Commit entered an ambiguous state; delivery and retry stay blocked until explicit reconciliation.
    BlockedAmbiguousCommit {
        /// Privileged detail describing the commit ambiguity.
        detail: String,
    },
    /// Terminal delivered state; retained for idempotency and audit.
    AlreadyDelivered {
        /// Total transfer attempts performed.
        attempt_count: u64,
        /// Total immutable bytes delivered.
        bytes_delivered: u64,
    },
}

/// One reconciled delivery intent entry inside [`ReconciliationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconciledIntentEntry {
    /// Bound delivery intent identifier.
    pub intent_id: String,
    /// Bound publisher-issued request identifier.
    pub request_id: String,
    /// Bound committed `Allow` decision digest.
    pub decision_id: String,
    /// Bound designated destination identifier.
    pub destination: String,
    /// Bound target audience identifier.
    pub audience: String,
    /// Exact SHA-256 hex digest of committed immutable bytes.
    pub final_byte_digest: String,
    /// Exact byte length of committed immutable bytes.
    pub final_byte_len: usize,
    /// Committed exposure identifiers retained for this intent (never discarded).
    pub exposure_ids: BTreeSet<String>,
    /// Reconciled lifecycle classification.
    pub classification: ReconciledIntentClassification,
    /// Number of durable delivery attempt/audit records persisted for this intent.
    pub recorded_attempt_count: usize,
}

/// Complete audit report emitted when reopening and reconciling a protected publisher store
/// after restart (`RFC 12` §5.5, `DC07`, `U10`, `U12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconciliationReport {
    /// Underlying `U09` store integrity and temp-file recovery report.
    pub store_recovery: RecoveryReport,
    /// Verified committed store generation (`HEAD.generation`).
    pub committed_generation: u64,
    /// Whether managed publication is currently enabled on the reopened store.
    pub publication_enabled: bool,
    /// Total committed exposures retained across all ledger partitions.
    pub total_exposure_count: usize,
    /// Every persisted delivery intent in canonical `intent_id` order.
    pub intents: Vec<ReconciledIntentEntry>,
    /// Uncommitted trailing `tx/gen-M.tx` files (`M > HEAD.generation`) detected after pre-`PublishHead` aborts.
    pub uncommitted_trailing_commits: Vec<UncommittedTrailingCommit>,
}

impl ReconciliationReport {
    /// Returns all intents currently actionable for reauthorized delivery (`PendingReady` or `InterruptedTransferRecoverable`).
    #[must_use]
    pub fn recoverable_intents(&self) -> Vec<&ReconciledIntentEntry> {
        self.intents
            .iter()
            .filter(|e| {
                matches!(
                    e.classification,
                    ReconciledIntentClassification::PendingReady
                        | ReconciledIntentClassification::InterruptedTransferRecoverable { .. }
                )
            })
            .collect()
    }

    /// Returns all intents blocked awaiting explicit ambiguous-commit reconciliation.
    #[must_use]
    pub fn ambiguous_commit_intents(&self) -> Vec<&ReconciledIntentEntry> {
        self.intents
            .iter()
            .filter(|e| {
                matches!(
                    e.classification,
                    ReconciledIntentClassification::BlockedAmbiguousCommit { .. }
                )
            })
            .collect()
    }

    /// Returns all intents currently blocked on reauthorization.
    #[must_use]
    pub fn blocked_reauthorization_intents(&self) -> Vec<&ReconciledIntentEntry> {
        self.intents
            .iter()
            .filter(|e| {
                matches!(
                    e.classification,
                    ReconciledIntentClassification::BlockedOnReauthorization { .. }
                )
            })
            .collect()
    }

    /// Returns all intents in terminal `Delivered` state.
    #[must_use]
    pub fn delivered_intents(&self) -> Vec<&ReconciledIntentEntry> {
        self.intents
            .iter()
            .filter(|e| {
                matches!(
                    e.classification,
                    ReconciledIntentClassification::AlreadyDelivered { .. }
                )
            })
            .collect()
    }

    /// Looks up one reconciled intent entry by `request_id`.
    #[must_use]
    pub fn intent_for_request(&self, request_id: &str) -> Option<&ReconciledIntentEntry> {
        self.intents.iter().find(|e| e.request_id == request_id)
    }
}

/// Explicit resolution applied to an intent in [`DeliveryIntentState::AmbiguousCommit`]
/// after verifying protected store integrity (`RFC 12` §5.5, `DC07`, `U10`, `U12`).
///
/// No resolution ever discards committed exposure records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resolution", rename_all = "snake_case")]
pub enum AmbiguousCommitResolution {
    /// Integrity verified; unlock intent to [`DeliveryIntentState::Pending`] for reauthorized retry while keeping all exposures.
    AllowRetryAfterVerification {
        /// Non-empty privileged audit note explaining how the commit ambiguity was verified.
        audit_note: String,
    },
    /// Keep handoff blocked under an operator hold in [`DeliveryIntentState::AmbiguousCommit`]
    /// with the updated hold reason until an explicit release (`AllowRetryAfterVerification`
    /// or `ConfirmDelivered`), while keeping all exposures.
    KeepBlocked {
        /// Non-empty privileged audit reason.
        reason: String,
    },
    /// Confirm external delivery completed for exact committed bytes; transitions to terminal [`DeliveryIntentState::Delivered`].
    ConfirmDelivered {
        /// Total transfer attempts performed (`>= 1`).
        attempt_count: u64,
        /// Exact committed byte count confirmed delivered (must equal `intent.final_byte_len()`).
        bytes_delivered: u64,
        /// Non-empty privileged audit note.
        audit_note: String,
    },
}
