//! Typed error, subject-conflict, and reauthorization refusal types for the
//! publisher delivery worker (`RFC 12` §5–§6, `DC07`, `U10`).

use ken_canon::CanonError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::super::authority::AuthReason;
use super::super::store::{DeliveryIntentState, StoreError};

/// Specific subject or identity binding mismatch detected when validating a delivery
/// request or retry against a committed `DeliveryIntentRecord` (`RFC 12` §5.5, `U10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectMismatchKind {
    /// Request identifier disagreed with the bound delivery intent.
    RequestIdMismatch,
    /// Delivery destination disagreed with the committed destination.
    DestinationMismatch,
    /// Target audience disagreed with the committed audience (requires a new evaluation).
    AudienceMismatch,
    /// Requesting principal disagreed with the committed principal.
    PrincipalMismatch,
    /// Publication purpose disagreed with the committed purpose.
    PurposeMismatch,
    /// Policy identifier or revision disagreed with the committed policy binding.
    PolicyBindingMismatch,
    /// Release mode disagreed with the committed release mode.
    ReleaseModeMismatch,
    /// Authorization request subject digest disagreed with the committed decision's subject.
    AuthSubjectDigestMismatch,
    /// Caller-supplied staged bytes or byte digest/length disagreed with committed bytes.
    StagedBytesMismatch,
    /// Caller-supplied staged candidate digest disagreed with committed staged candidate digest.
    StagedCandidateDigestMismatch,
}

/// Structured privileged reason why live reauthorization immediately before handoff
/// blocked delivery while retaining all committed exposure records (`RFC 12` §5.4, `U10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReauthorizationBlockReason {
    /// Managed publication is disabled (or rolled back) on the protected store.
    PublicationDisabled,
    /// Live `U01` authority evaluation returned `Deny` (e.g. revoked grant, revoked issuer, expired policy).
    AuthorizationDenied {
        /// Sorted privileged denial reasons from live authority evaluation.
        reasons: Vec<AuthReason>,
    },
    /// Live `U01` authority evaluation returned `Review` (e.g. review trigger or missing history).
    AuthorizationReviewRequired {
        /// Sorted privileged review reasons from live authority evaluation.
        reasons: Vec<AuthReason>,
    },
    /// Live policy document for `(policy_id, policy_revision)` changed since commit,
    /// superseding the committed canonical policy digest.
    PolicySuperseded {
        /// Canonical policy digest bound into the committed delivery intent.
        committed_policy_digest: String,
        /// Current live policy digest observed during pre-handoff reauthorization, if any.
        current_policy_digest: Option<String>,
    },
}

/// Typed errors returned by [`super::PublisherDeliveryWorker`] and delivery identity operations.
#[derive(Debug, Error)]
pub enum DeliveryError {
    /// No committed `Allow` request binding exists for `request_id`.
    #[error("unknown committed delivery request id {request_id:?}")]
    UnknownRequestId {
        /// Unrecognized publisher request identifier.
        request_id: String,
    },
    /// No committed delivery intent exists for `intent_id`.
    #[error("unknown delivery intent id {intent_id:?}")]
    UnknownIntentId {
        /// Unrecognized delivery intent identifier.
        intent_id: String,
    },
    /// A retry or handoff under an existing `request_id` changed destination, bytes, audience, or subject.
    #[error("delivery subject conflict for request {request_id:?} ({kind:?}): {detail}")]
    SubjectConflict {
        /// Conflicting publisher request identifier.
        request_id: String,
        /// Exact mismatch classification.
        kind: SubjectMismatchKind,
        /// `true` when the change requires a brand-new evaluation under a fresh request ID (e.g. new audience).
        requires_new_evaluation: bool,
        /// Diagnostic mismatch detail.
        detail: String,
    },
    /// Committed immutable bytes in protected blob storage failed length or SHA-256 verification.
    #[error(
        "committed bytes integrity check failed for intent {intent_id:?} (expected len={expected_len}, sha256={expected_sha256}): {detail}"
    )]
    CommittedBytesIntegrityFailed {
        /// Affected delivery intent identifier.
        intent_id: String,
        /// Expected canonical SHA-256 hex digest.
        expected_sha256: String,
        /// Expected byte length.
        expected_len: usize,
        /// Diagnostic detail.
        detail: String,
    },
    /// Target sink's bound destination did not match the committed intent's destination.
    #[error(
        "sink destination mismatch: committed destination is {expected_destination:?}, sink is bound to {sink_destination:?}"
    )]
    SinkDestinationMismatch {
        /// Destination bound into the committed delivery intent.
        expected_destination: String,
        /// Destination advertised by the provided [`super::DeliverySink`].
        sink_destination: String,
    },
    /// Attempted to reconcile an ambiguous commit on an intent that is not in `AmbiguousCommit`.
    #[error("intent {intent_id:?} is not in ambiguous_commit state (observed {current_state:?})")]
    IntentNotAmbiguous {
        /// Affected delivery intent identifier.
        intent_id: String,
        /// Current committed intent state.
        current_state: DeliveryIntentState,
    },
    /// Reconciliation resolution violated an invariant (e.g. wrong byte count or empty audit note).
    #[error("invalid reconciliation resolution for intent {intent_id:?}: {detail}")]
    InvalidReconciliationResolution {
        /// Affected delivery intent identifier.
        intent_id: String,
        /// Validation detail.
        detail: String,
    },
    /// Underlying protected transactional store error.
    #[error("publisher store error: {0}")]
    Store(#[from] StoreError),
    /// Underlying canonical JCS framing error.
    #[error("canonical encoding error: {0}")]
    Canon(#[from] CanonError),
}
