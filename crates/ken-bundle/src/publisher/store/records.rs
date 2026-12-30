//! Domain types, transaction traces, delivery intents, snapshot views, and
//! fault-injection plans for the protected transactional publisher store
//! (`RFC 12` §5, `DC06`, `U09`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use ken_catalog::CheckedCatalogPair;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

use super::super::authority::{
    PublicReleaseStatus, ReleaseAuthRequest, ReleaseAuthorizer, ReleaseVerdict,
    TrustedPolicyRegistry,
};
use super::super::classifier::{AuxiliaryAssociation, CandidateQuerySpec};
use super::super::decision::{
    CrossPolicyComparisonContext, PriorExposureModeling, ProtectedWitnessStore,
    ReleaseCoverageBinding, ReleaseDecision, ReleaseEvaluationOutcome, RestrictedCompositionInput,
    StagedCandidateInput,
};
use super::super::history::{
    DomainHeadBinding, HistoryQueryRequest, OverlapIndex, PriorExposureRecord,
    ProtectedHistoryLedger,
};
use super::super::policy::{ReleaseMode, ReleasePolicy};
use super::super::projection::StagedProjection;
use super::super::staging::StagedCarrierKind;
use super::error::{SnapshotConflictReason, StoreError};

/// Format magic tag embedded in every on-disk publisher store envelope.
pub const PUBLISHER_STORE_MAGIC: &str = "KEN-PUB-STORE-V1";

/// Format version tag for the protected transactional publisher store.
pub const PUBLISHER_STORE_FORMAT_VERSION: &str = "ken.publisher-store/v1";

/// Domain separator for canonical committed delivery intent digests.
pub const DELIVERY_INTENT_DOMAIN: &str = "ken.publisher-delivery-intent/v1";

/// Domain separator for canonical `HEAD` pointer digests.
pub const STORE_HEAD_DOMAIN: &str = "ken.publisher-store-head/v1";

/// Domain separator for canonical sealed transaction record digests.
pub const STORE_TX_DOMAIN: &str = "ken.publisher-store-tx/v1";

/// Domain separator for canonical sealed store state snapshot digests.
pub const STORE_STATE_DOMAIN: &str = "ken.publisher-store-state/v1";

/// Domain separator for canonical policy registry state digests.
pub const POLICY_REGISTRY_DOMAIN: &str = "ken.publisher-policy-registry/v1";

/// Domain separator for canonical preflight candidate binding digests.
pub(crate) const PREFLIGHT_CANDIDATE_DOMAIN: &str = "ken.publisher-preflight-candidate/v1";

/// Bounded size and lock-wait limits enforced by [`super::PublisherStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    /// Maximum size in bytes of any single metadata/tx/state envelope read from disk.
    pub max_record_bytes: u64,
    /// Maximum size in bytes of any single staged publication blob stored or read.
    pub max_blob_bytes: u64,
    /// Maximum attempts waiting for the exclusive `store.lock` file before timing out.
    pub max_lock_wait_attempts: u32,
    /// Delay in milliseconds between exclusive lock acquisition attempts.
    pub lock_retry_delay_ms: u64,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_record_bytes: 64 * 1024 * 1024,
            max_blob_bytes: 64 * 1024 * 1024,
            max_lock_wait_attempts: 400,
            lock_retry_delay_ms: 5,
        }
    }
}

/// Initialization configuration for a brand-new restricted [`super::PublisherStore`].
///
/// Defaults `publication_enabled` to `false` so operators explicitly initialize
/// restricted storage before enabling publication (`RFC 12` §5, `U09`).
#[derive(Debug, Clone)]
pub struct StoreInitConfig {
    /// Unique identifier for this publisher store instance.
    pub store_id: String,
    /// Initial set of trusted policy owner issuer identifiers.
    pub trusted_issuers: BTreeSet<String>,
    /// Initial validated `ken.release-policy/v1` documents to register.
    pub initial_policies: Vec<ReleasePolicy>,
    /// Initial versioned `U05` overlap index.
    pub initial_overlap_index: OverlapIndex,
    /// Additional composition domains to initialize alongside those in `initial_overlap_index`.
    pub initial_domains: BTreeSet<String>,
    /// Whether publication is enabled immediately (defaults to `false`).
    pub publication_enabled: bool,
    /// Explicit store size and lock limits.
    pub limits: StoreLimits,
}

impl StoreInitConfig {
    /// Builds a default restricted initialization configuration with `publication_enabled = false`.
    #[must_use]
    pub fn new(
        store_id: impl Into<String>,
        trusted_issuers: BTreeSet<String>,
        initial_policies: Vec<ReleasePolicy>,
        initial_overlap_index: OverlapIndex,
    ) -> Self {
        Self {
            store_id: store_id.into(),
            trusted_issuers,
            initial_policies,
            initial_overlap_index,
            initial_domains: BTreeSet::new(),
            publication_enabled: false,
            limits: StoreLimits::default(),
        }
    }
}

/// Lifecycle state of one durably committed [`DeliveryIntentRecord`] (`U09`, `U10`, `U12`).
///
/// No external sink may consume an intent that has not been durably committed
/// in the protected store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeliveryIntentState {
    /// Durably committed alongside its exposures; ready for reauthorized handoff (`U10`).
    Pending,
    /// Delivery worker began handing off committed bytes to the designated sink (`U10`).
    InProgress {
        /// Monotonic delivery attempt count (`>= 1`).
        attempt_count: u64,
        /// Highest byte count reported written on the active attempt.
        bytes_written: u64,
    },
    /// Designated sink accepted the committed immutable bytes (`U10`).
    Delivered {
        /// Total attempts performed.
        attempt_count: u64,
        /// Total immutable bytes delivered.
        bytes_delivered: u64,
    },
    /// Reauthorization failed before handoff; zero bytes sent while retaining exposure (`U10`).
    BlockedOnReauthorization {
        /// Privileged audit explanation of the failed reauthorization.
        reason: String,
    },
    /// Commit or handoff entered an ambiguous state requiring reconciliation before retry (`U12`).
    AmbiguousCommit {
        /// Privileged audit explanation of the ambiguity.
        detail: String,
    },
}

/// Kind of durable delivery attempt or reconciliation event recorded in protected storage
/// (`RFC 12` §5, `DC07`, `U10`, `U12`).
///
/// Ambiguous commits are tracked separately from failed transmission attempts so a
/// transport failure is never conflated with an uncertain commit boundary or treated
/// as proof of nondelivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryAttemptKind {
    /// Worker persisted `InProgress` immediately before writing committed bytes to the sink.
    Started,
    /// Sink transfer interrupted partway through (or at zero bytes); exposure remains seen.
    PartialTransfer,
    /// Sink transfer failed with unknown receipt; exposure remains seen and retryable.
    AmbiguousSinkOutcome,
    /// Designated sink accepted the exact committed immutable bytes.
    Delivered,
    /// Live reauthorization refused handoff before any byte reached the sink.
    BlockedOnReauthorization,
    /// Handoff or retry was blocked because the intent is in `AmbiguousCommit`.
    BlockedAmbiguousCommit,
    /// Intent was flagged `AmbiguousCommit` awaiting explicit reconciliation.
    FlaggedAmbiguousCommit,
    /// Explicit reconciliation resolved an `AmbiguousCommit` without discarding exposures.
    ReconciledAmbiguousCommit,
}

/// One durable, protected delivery attempt or reconciliation audit record (`RFC 12` §5, `U10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeliveryAttemptRecord {
    /// Bound delivery intent identifier.
    pub intent_id: String,
    /// Bound publisher-issued request identifier.
    pub request_id: String,
    /// Monotonic transfer attempt number (`>= 1` for sink transfer attempts; `0` for pre-transfer blocks/reconciliations).
    pub attempt_number: u64,
    /// Explicitly injected operational timestamp (UTC epoch seconds).
    pub recorded_at_epoch_secs: i64,
    /// Designated destination identifier bound to this intent.
    pub destination: String,
    /// Kind of delivery attempt or reconciliation event.
    pub kind: DeliveryAttemptKind,
    /// Committed intent state immediately prior to this event.
    pub state_before: DeliveryIntentState,
    /// Committed intent state immediately after this event.
    pub state_after: DeliveryIntentState,
    /// Bytes written to the sink during this attempt (`0` for blocked/reconciled events).
    pub bytes_written_this_attempt: u64,
    /// Privileged audit diagnostic detail.
    pub detail: String,
}

/// Summary of an uncommitted trailing transaction record (`tx/gen-M.tx` where `M > HEAD.generation`)
/// left on disk after a crash before atomic `PublishHead` (`DC07`, `U10`, `U12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UncommittedTrailingCommit {
    /// Trailing generation number strictly greater than committed `HEAD.generation`.
    pub generation: u64,
    /// Relative path inside the store (`tx/gen-....tx`).
    pub filename: String,
    /// Whether the trailing transaction envelope decoded and passed digest verification.
    pub valid_envelope: bool,
    /// Logical store operation recorded in the trailing transaction, if decodable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// Publisher request identifier recorded in the trailing transaction, if decodable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Decision digest recorded in the trailing transaction, if decodable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
    /// Delivery intent identifier recorded in the trailing transaction, if decodable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_intent_id: Option<String>,
}

/// Immutable, durably committed delivery intent created atomically with every `Allow`
/// decision and its domain exposures (`RFC 12` §5, `DC06`, `U09`, `U10`).
///
/// Deliberately omits public `serde::Serialize` and exposes no public unchecked
/// constructor so no sink can forge or consume an uncommitted intent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct DeliveryIntentRecord {
    pub(crate) intent_id: String,
    pub(crate) intent_digest: String,
    pub(crate) committed_generation: u64,
    pub(crate) request_id: String,
    pub(crate) decision_id: String,
    pub(crate) principal: String,
    pub(crate) destination: String,
    pub(crate) audience: String,
    pub(crate) purpose: String,
    pub(crate) policy_id: String,
    pub(crate) policy_revision: u64,
    pub(crate) policy_digest: String,
    pub(crate) release_mode: ReleaseMode,
    pub(crate) staged_candidate_digest: String,
    pub(crate) final_byte_digest: String,
    pub(crate) final_byte_len: usize,
    pub(crate) artifact_digest: String,
    pub(crate) distribution_digest: String,
    pub(crate) carrier_kind: StagedCarrierKind,
    pub(crate) applicable_domains: BTreeSet<String>,
    pub(crate) exposure_ids: BTreeSet<String>,
    pub(crate) state: DeliveryIntentState,
}

impl DeliveryIntentRecord {
    /// Deterministic delivery intent identifier.
    #[must_use]
    pub fn intent_id(&self) -> &str {
        &self.intent_id
    }

    /// Canonical `ken.publisher-delivery-intent/v1` SHA-256 hex digest over immutable intent fields.
    #[must_use]
    pub fn intent_digest(&self) -> &str {
        &self.intent_digest
    }

    /// Store generation at which this delivery intent was durably committed (`>= 1`).
    #[must_use]
    pub const fn committed_generation(&self) -> u64 {
        self.committed_generation
    }

    /// Bound publisher-issued request identifier.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Bound `ken.release-decision/v1` decision digest.
    #[must_use]
    pub fn decision_id(&self) -> &str {
        &self.decision_id
    }

    /// Bound requesting principal identifier.
    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// Bound delivery destination identifier.
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Bound target audience identifier.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Bound publication purpose.
    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    /// Bound policy identifier.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Bound policy revision.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Bound canonical policy digest.
    #[must_use]
    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    /// Bound release mode.
    #[must_use]
    pub const fn release_mode(&self) -> ReleaseMode {
        self.release_mode
    }

    /// Bound canonical `U07` staged candidate digest.
    #[must_use]
    pub fn staged_candidate_digest(&self) -> &str {
        &self.staged_candidate_digest
    }

    /// Exact SHA-256 hex digest of the committed immutable final bytes.
    #[must_use]
    pub fn final_byte_digest(&self) -> &str {
        &self.final_byte_digest
    }

    /// Exact byte length of the committed immutable final bytes.
    #[must_use]
    pub const fn final_byte_len(&self) -> usize {
        self.final_byte_len
    }

    /// Bound canonical v2 investigation `artifactDigest`.
    #[must_use]
    pub fn artifact_digest(&self) -> &str {
        &self.artifact_digest
    }

    /// Bound canonical distribution digest.
    #[must_use]
    pub fn distribution_digest(&self) -> &str {
        &self.distribution_digest
    }

    /// Bound carrier format family.
    #[must_use]
    pub const fn carrier_kind(&self) -> StagedCarrierKind {
        self.carrier_kind
    }

    /// Canonically ordered set of composition domains advanced by this commit.
    #[must_use]
    pub const fn applicable_domains(&self) -> &BTreeSet<String> {
        &self.applicable_domains
    }

    /// Canonically ordered set of committed exposure identifiers pointing to this decision.
    #[must_use]
    pub const fn exposure_ids(&self) -> &BTreeSet<String> {
        &self.exposure_ids
    }

    /// Current delivery lifecycle state (`Pending` immediately on `U09` commit).
    #[must_use]
    pub const fn state(&self) -> &DeliveryIntentState {
        &self.state
    }

    /// Produces the canonical immutable payload JSON hashed under [`DELIVERY_INTENT_DOMAIN`].
    #[must_use]
    pub(crate) fn canonical_immutable_json(&self) -> JsonValue {
        json!({
            "applicableDomains": self.applicable_domains,
            "artifactDigest": self.artifact_digest,
            "audience": self.audience,
            "carrierKind": self.carrier_kind,
            "committedGeneration": self.committed_generation,
            "decisionId": self.decision_id,
            "destination": self.destination,
            "distributionDigest": self.distribution_digest,
            "exposureIds": self.exposure_ids,
            "finalByteDigest": self.final_byte_digest,
            "finalByteLen": self.final_byte_len,
            "intentId": self.intent_id,
            "policyDigest": self.policy_digest,
            "policyId": self.policy_id,
            "policyRevision": self.policy_revision,
            "principal": self.principal,
            "purpose": self.purpose,
            "releaseMode": self.release_mode,
            "requestId": self.request_id,
            "stagedCandidateDigest": self.staged_candidate_digest,
        })
    }

    /// Recomputes this intent's canonical SHA-256 hex digest under [`DELIVERY_INTENT_DOMAIN`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Canon`] if JCS canonicalization fails.
    pub(crate) fn compute_digest(&self) -> Result<String, StoreError> {
        Ok(domain_digest_hex(
            DELIVERY_INTENT_DOMAIN,
            &self.canonical_immutable_json(),
        )?)
    }

    /// Returns a privileged audit JSON representation for restricted audit logs (`RFC 12` §6).
    #[must_use]
    pub fn to_audit_json(&self) -> JsonValue {
        let mut obj = self.canonical_immutable_json();
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "intentDigest".to_owned(),
                JsonValue::String(self.intent_digest.clone()),
            );
            map.insert("state".to_owned(), json!(self.state));
        }
        obj
    }
}

/// Durable decision entry recorded in the protected store (`Allow`, `Review`, or `Deny`).
///
/// The inner [`ReleaseDecision`] retains its exact pre-commit `ordered_domain_heads_read`
/// and never embeds resulting post-commit heads (`RFC 12` §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedDecisionEntry {
    pub(crate) decision: ReleaseDecision,
    pub(crate) committed_generation: u64,
    pub(crate) recorded_at_epoch_secs: i64,
    pub(crate) exposure_ids: BTreeSet<String>,
    pub(crate) delivery_intent_id: Option<String>,
}

impl CommittedDecisionEntry {
    /// Immutable private `ken.release-decision/v1` record.
    #[must_use]
    pub const fn decision(&self) -> &ReleaseDecision {
        &self.decision
    }

    /// Store generation at which this decision was committed.
    #[must_use]
    pub const fn committed_generation(&self) -> u64 {
        self.committed_generation
    }

    /// Explicit injected operational timestamp recorded in protected storage.
    #[must_use]
    pub const fn recorded_at_epoch_secs(&self) -> i64 {
        self.recorded_at_epoch_secs
    }

    /// Exposure identifiers committed for this decision (empty for `Deny`/`Review`).
    #[must_use]
    pub const fn exposure_ids(&self) -> &BTreeSet<String> {
        &self.exposure_ids
    }

    /// Delivery intent identifier committed for this decision (`None` for `Deny`/`Review`).
    #[must_use]
    pub fn delivery_intent_id(&self) -> Option<&str> {
        self.delivery_intent_id.as_deref()
    }
}

/// Immutable request-ID binding recorded for every committed `Allow` release (`RFC 12` §5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommittedRequestBinding {
    /// Publisher-issued request identifier.
    pub request_id: String,
    /// Bound committed `Allow` decision digest.
    pub decision_id: String,
    /// Bound committed delivery intent identifier.
    pub delivery_intent_id: String,
    /// Bound requesting principal.
    pub principal: String,
    /// Bound destination identifier.
    pub destination: String,
    /// Bound target audience identifier.
    pub audience: String,
    /// Bound publication purpose.
    pub purpose: String,
    /// Bound policy identifier.
    pub policy_id: String,
    /// Bound policy revision.
    pub policy_revision: u64,
    /// Bound canonical policy digest.
    pub policy_digest: String,
    /// Bound canonical `U07` staged candidate digest.
    pub staged_candidate_digest: String,
    /// Bound final staged byte SHA-256 hex digest.
    pub final_byte_digest: String,
    /// Bound final staged byte length.
    pub final_byte_len: usize,
    /// Bound committed exposure identifiers across all applicable domains.
    pub exposure_ids: BTreeSet<String>,
}

/// Exact durable statement boundaries inside one serializable commit transaction (`U09`).
///
/// Every variant maps to a stable crash-point identifier (`KEN-U09-CRASH-001`..`011`)
/// for deterministic fault injection and recovery testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "statement", rename_all = "snake_case")]
pub enum CommitStatement {
    /// Acquire exclusive writer lock (`store.lock`).
    AcquireLock,
    /// Read `HEAD` and verify current committed state snapshot on disk.
    LoadAndVerifyCurrentState,
    /// Verify publication enabled, grants/policy, overlap generation, and bound domain heads.
    VerifySnapshotAndRecheck,
    /// Stage and durably sync immutable publication bytes to content-addressed blob storage.
    StageProtectedBlob,
    /// Stage and sync the private decision payload in ephemeral transaction staging.
    StageDecisionRecord,
    /// Stage and sync exposure + witness + next chained head for one applicable domain (`0..M`).
    StageDomainExposure {
        /// Zero-based index into canonically sorted applicable write domains.
        domain_index: usize,
    },
    /// Stage and sync the single pending delivery intent in ephemeral transaction staging.
    StageDeliveryIntent,
    /// Write and sync the sealed immutable `tx/gen-(G+1).tx` transaction journal entry.
    WriteTransactionRecord,
    /// Write and sync the sealed immutable `state/gen-(G+1).state` full state snapshot.
    WriteStateSnapshot,
    /// Atomically rename `HEAD` to generation `G+1` and sync the store directory (commit point).
    PublishHead,
    /// Clean up ephemeral `tmp/` staging files and release the exclusive writer lock.
    CleanupTempAndReleaseLock,
}

impl CommitStatement {
    /// Stable crash-point identifier for audit traces and fault-injection matrices.
    #[must_use]
    pub const fn crash_point_id(self) -> &'static str {
        match self {
            Self::AcquireLock => "KEN-U09-CRASH-001",
            Self::LoadAndVerifyCurrentState => "KEN-U09-CRASH-002",
            Self::VerifySnapshotAndRecheck => "KEN-U09-CRASH-003",
            Self::StageProtectedBlob => "KEN-U09-CRASH-004",
            Self::StageDecisionRecord => "KEN-U09-CRASH-005",
            Self::StageDomainExposure { .. } => "KEN-U09-CRASH-006",
            Self::StageDeliveryIntent => "KEN-U09-CRASH-007",
            Self::WriteTransactionRecord => "KEN-U09-CRASH-008",
            Self::WriteStateSnapshot => "KEN-U09-CRASH-009",
            Self::PublishHead => "KEN-U09-CRASH-010",
            Self::CleanupTempAndReleaseLock => "KEN-U09-CRASH-011",
        }
    }

    /// Returns the ordered list of all durable statements for a commit touching `domain_count` domains.
    #[must_use]
    pub fn all_for_domain_count(domain_count: usize) -> Vec<Self> {
        let mut stmts = vec![
            Self::AcquireLock,
            Self::LoadAndVerifyCurrentState,
            Self::VerifySnapshotAndRecheck,
            Self::StageProtectedBlob,
            Self::StageDecisionRecord,
        ];
        for domain_index in 0..domain_count {
            stmts.push(Self::StageDomainExposure { domain_index });
        }
        stmts.push(Self::StageDeliveryIntent);
        stmts.push(Self::WriteTransactionRecord);
        stmts.push(Self::WriteStateSnapshot);
        stmts.push(Self::PublishHead);
        stmts.push(Self::CleanupTempAndReleaseLock);
        stmts
    }
}

/// Timing of an injected deterministic fault relative to a [`CommitStatement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultTiming {
    /// Abort immediately before executing the targeted statement.
    Before,
    /// Abort immediately after executing the targeted statement.
    After,
}

/// Deterministic fault-injection plan for crash-consistency and mid-update abort tests (`U09`, `U12`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultPlan {
    pub(crate) target: Option<(CommitStatement, FaultTiming)>,
}

impl FaultPlan {
    /// Disables fault injection (normal production execution).
    #[must_use]
    pub const fn none() -> Self {
        Self { target: None }
    }

    /// Injects an abort immediately before executing `statement`.
    #[must_use]
    pub const fn abort_before(statement: CommitStatement) -> Self {
        Self {
            target: Some((statement, FaultTiming::Before)),
        }
    }

    /// Injects an abort immediately after executing `statement`.
    #[must_use]
    pub const fn abort_after(statement: CommitStatement) -> Self {
        Self {
            target: Some((statement, FaultTiming::After)),
        }
    }

    /// Checks whether this plan triggers an injected abort at `(statement, timing)`.
    #[must_use]
    pub(crate) fn matches(&self, statement: CommitStatement, timing: FaultTiming) -> bool {
        self.target == Some((statement, timing))
    }
}

/// One structured step inside a [`TransactionTrace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceStep {
    /// 1-based attempt number within the commit call.
    pub attempt: u32,
    /// Statement executed at this trace step.
    pub statement: CommitStatement,
    /// Stable crash-point identifier (`KEN-U09-CRASH-NNN`).
    pub crash_point_id: String,
    /// Concise deterministic summary of this step.
    pub detail: String,
}

/// Deterministic transaction execution trace recorded by every commit call (`U09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionTrace {
    /// Request identifier processed by this transaction.
    pub request_id: String,
    /// Store generation observed at transaction start.
    pub initial_generation: u64,
    /// Store generation observed at transaction end.
    pub final_generation: u64,
    /// Total evaluation/commit attempts executed.
    pub attempts: u32,
    /// Any snapshot conflicts detected and handled during this transaction.
    pub conflicts: Vec<SnapshotConflictReason>,
    /// Ordered trace steps across all durable statement boundaries.
    pub steps: Vec<TraceStep>,
    /// Canonical outcome label (`committed_allow`, `committed_refusal`, `reused_existing`, `conflict`, `aborted`).
    pub outcome_label: String,
}

/// Structured audit report returned by [`super::PublisherStore::open_and_recover`] and
/// [`super::PublisherStore::verify_integrity`] (`U09`, `U12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryReport {
    /// Verified committed store generation pointed to by `HEAD`.
    pub committed_generation: u64,
    /// Verified canonical SHA-256 hex digest of `state/gen-N.state`.
    pub state_digest: String,
    /// Verified canonical SHA-256 hex digest of `tx/gen-N.tx`.
    pub tx_digest: String,
    /// Count of verified ledger domain partitions.
    pub verified_domain_count: usize,
    /// Total count of verified exposures across all ledger partitions.
    pub verified_exposure_count: usize,
    /// Total count of verified decision records.
    pub verified_decision_count: usize,
    /// Total count of verified delivery intents.
    pub verified_delivery_intent_count: usize,
    /// Ephemeral `tmp/` staging files from aborted transactions cleaned during recovery.
    pub aborted_temp_files_cleaned: Vec<String>,
    /// Uncommitted trailing `tx/` or `state/` files beyond `HEAD.generation` observed during recovery.
    pub uncommitted_trailing_files_detected: Vec<String>,
    /// Content-addressed blobs in `blobs/` not referenced by any committed delivery intent.
    pub unreferenced_blobs_detected: Vec<String>,
}

/// Policy controlling behavior when a pre-evaluated snapshot conflicts with newer committed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitConflictPolicy {
    /// Abort without writing and return [`CommitOutcome::Conflict`].
    FailOnConflict,
    /// Re-evaluate the candidate fresh against the live transactional snapshot up to `max_attempts`.
    Reevaluate {
        /// Maximum total evaluation attempts (`>= 1`).
        max_attempts: u32,
    },
}

/// Complete candidate inputs submitted to [`super::PublisherStore`] for transactional evaluation
/// and atomic commitment (`RFC 12` §5, `DC06`, `U09`).
///
/// Omits `authorizer`, `history_index`, `history_ledger`, and `witness_store` because
/// those are loaded fresh from the store's serializable snapshot.
#[derive(Debug, Clone)]
pub struct CommitCandidateInput<'a> {
    /// Publisher-issued request identifier bound to destination and staged bytes.
    pub request_id: String,
    /// Package identifier used when `candidate_queries.len() > 1`.
    pub package_id: Option<String>,
    /// Logical artifact filename recorded on exposures (renaming never resets history).
    pub artifact_name: String,
    /// Subject authorization coordinates rechecked against the live policy registry.
    pub auth_request: &'a ReleaseAuthRequest,
    /// Verified base + evidence catalog pair for fresh `U02` classification and linkage recheck.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// One or more logical candidate queries.
    pub candidate_queries: &'a [CandidateQuerySpec],
    /// Declared auxiliary associations checked alongside prior releases.
    pub auxiliary_associations: &'a [AuxiliaryAssociation],
    /// Trusted publisher association-label overrides from the policy owner.
    pub trusted_association_labels: &'a BTreeMap<String, String>,
    /// Verified query admission and coverage outcome.
    pub coverage: ReleaseCoverageBinding,
    /// Ordered source cut digests participating in this candidate.
    pub source_cut_digests: BTreeSet<String>,
    /// Optional parent investigation `artifactDigest` for a counterfactual branch.
    pub parent_artifact_digest: Option<String>,
    /// Optional canonical `ken.scenario/v1` digest.
    pub scenario_digest: Option<String>,
    /// Optional canonical `ken.assertion-overlay/v1` digest.
    pub overlay_digest: Option<String>,
    /// Optional canonical `ken.branch-receipt/v1` digest.
    pub branch_receipt_digest: Option<String>,
    /// Optional bound `U06` staged projection.
    pub staged_projection: Option<&'a StagedProjection>,
    /// `U05` history query coordinates.
    pub history_request: &'a HistoryQueryRequest,
    /// Immutable `U07` staged candidate or early refusal status.
    pub staged_candidate: StagedCandidateInput<'a>,
    /// Exact-sum candidate cells and value-basis declarations (required for `RestrictedAggregate`).
    pub restricted_composition: Option<&'a RestrictedCompositionInput>,
    /// Optional cross-policy comparison context.
    pub cross_policy_comparison: Option<&'a CrossPolicyComparisonContext>,
    /// Optional protected witness modeling for `PublicMaterial` or `FullDisclosure` releases.
    pub non_restricted_witness: Option<PriorExposureModeling>,
    /// Explicit injected operational timestamp (UTC epoch seconds) for audit records.
    pub recorded_at_epoch_secs: i64,
}

/// Immutable, verified point-in-time read snapshot loaded directly from disk (`U09`).
///
/// Deliberately omits `serde::Serialize` so private exposure history and witnesses
/// stay inside the trusted publisher boundary.
#[derive(Debug, Clone)]
pub struct StoreSnapshot {
    pub(crate) store_id: String,
    pub(crate) generation: u64,
    pub(crate) state_digest: String,
    pub(crate) tx_digest: String,
    pub(crate) publication_enabled: bool,
    pub(crate) policy_generation: u64,
    pub(crate) policy_registry_digest: String,
    pub(crate) policy_registry: TrustedPolicyRegistry,
    pub(crate) overlap_index: OverlapIndex,
    pub(crate) ledger: ProtectedHistoryLedger,
    pub(crate) witness_store: ProtectedWitnessStore,
    pub(crate) decisions: BTreeMap<String, CommittedDecisionEntry>,
    pub(crate) delivery_intents: BTreeMap<String, DeliveryIntentRecord>,
    pub(crate) delivery_attempts: BTreeMap<String, Vec<DeliveryAttemptRecord>>,
    pub(crate) request_bindings: BTreeMap<String, CommittedRequestBinding>,
}

impl StoreSnapshot {
    /// Store instance identifier.
    #[must_use]
    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    /// Committed store generation of this snapshot.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Verified canonical SHA-256 hex digest of this snapshot's sealed state file.
    #[must_use]
    pub fn state_digest(&self) -> &str {
        &self.state_digest
    }

    /// Verified canonical SHA-256 hex digest of this snapshot's sealed transaction file.
    #[must_use]
    pub fn tx_digest(&self) -> &str {
        &self.tx_digest
    }

    /// Whether managed publication is currently enabled on this store.
    #[must_use]
    pub const fn publication_enabled(&self) -> bool {
        self.publication_enabled
    }

    /// Monotonic policy/grant generation counter.
    #[must_use]
    pub const fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    /// Canonical SHA-256 hex digest over all trusted issuers and registered policies.
    #[must_use]
    pub fn policy_registry_digest(&self) -> &str {
        &self.policy_registry_digest
    }

    /// Trusted policy registry captured in this snapshot.
    #[must_use]
    pub const fn policy_registry(&self) -> &TrustedPolicyRegistry {
        &self.policy_registry
    }

    /// Constructs a `U01` [`ReleaseAuthorizer`] backed by this snapshot's policy registry.
    #[must_use]
    pub fn authorizer(&self) -> ReleaseAuthorizer {
        ReleaseAuthorizer::new(self.policy_registry.clone())
    }

    /// Versioned `U05` overlap index captured in this snapshot.
    #[must_use]
    pub const fn overlap_index(&self) -> &OverlapIndex {
        &self.overlap_index
    }

    /// Protected `U05` prior-exposure ledger captured in this snapshot.
    #[must_use]
    pub const fn ledger(&self) -> &ProtectedHistoryLedger {
        &self.ledger
    }

    /// Protected `U08` witness store captured in this snapshot.
    #[must_use]
    pub const fn witness_store(&self) -> &ProtectedWitnessStore {
        &self.witness_store
    }

    /// Returns the committed [`DomainHeadBinding`] for every mounted domain partition.
    #[must_use]
    pub fn domain_heads(&self) -> BTreeMap<String, DomainHeadBinding> {
        self.ledger
            .partitions()
            .iter()
            .map(|(dom, part)| {
                (
                    dom.clone(),
                    DomainHeadBinding {
                        domain_id: dom.clone(),
                        head_sequence: part.claimed_head_sequence(),
                        head_digest: part.claimed_head_digest().to_owned(),
                        exposure_count: u64::try_from(part.exposures().len()).unwrap_or(u64::MAX),
                    },
                )
            })
            .collect()
    }

    /// All committed decisions keyed by canonical `decision_digest`.
    #[must_use]
    pub const fn decisions(&self) -> &BTreeMap<String, CommittedDecisionEntry> {
        &self.decisions
    }

    /// Looks up one committed decision by its canonical `decision_digest`.
    #[must_use]
    pub fn decision(&self, decision_id: &str) -> Option<&CommittedDecisionEntry> {
        self.decisions.get(decision_id)
    }

    /// Returns all committed decisions matching `request_id` in canonical digest order.
    #[must_use]
    pub fn decisions_for_request(&self, request_id: &str) -> Vec<&CommittedDecisionEntry> {
        self.decisions
            .values()
            .filter(|entry| entry.decision.request_id() == request_id)
            .collect()
    }

    /// All committed delivery intents keyed by `intent_id`.
    #[must_use]
    pub const fn delivery_intents(&self) -> &BTreeMap<String, DeliveryIntentRecord> {
        &self.delivery_intents
    }

    /// Looks up one committed delivery intent by `intent_id`.
    #[must_use]
    pub fn delivery_intent(&self, intent_id: &str) -> Option<&DeliveryIntentRecord> {
        self.delivery_intents.get(intent_id)
    }

    /// Looks up the committed delivery intent bound to `request_id`, if any.
    #[must_use]
    pub fn delivery_intent_for_request(&self, request_id: &str) -> Option<&DeliveryIntentRecord> {
        let binding = self.request_bindings.get(request_id)?;
        self.delivery_intents.get(&binding.delivery_intent_id)
    }

    /// Durable delivery attempt and reconciliation audit history keyed by `intent_id`.
    #[must_use]
    pub const fn delivery_attempts(&self) -> &BTreeMap<String, Vec<DeliveryAttemptRecord>> {
        &self.delivery_attempts
    }

    /// Returns all durable delivery attempt records for `intent_id` in chronological order.
    #[must_use]
    pub fn delivery_attempts_for(&self, intent_id: &str) -> &[DeliveryAttemptRecord] {
        self.delivery_attempts
            .get(intent_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Returns all delivery intents currently in [`DeliveryIntentState::Pending`].
    #[must_use]
    pub fn pending_delivery_intents(&self) -> Vec<&DeliveryIntentRecord> {
        self.delivery_intents
            .values()
            .filter(|intent| intent.state == DeliveryIntentState::Pending)
            .collect()
    }

    /// Looks up the immutable `Allow` request binding for `request_id`, if committed.
    #[must_use]
    pub fn request_binding(&self, request_id: &str) -> Option<&CommittedRequestBinding> {
        self.request_bindings.get(request_id)
    }

    /// Total committed exposure records across all ledger partitions.
    #[must_use]
    pub fn total_exposure_count(&self) -> usize {
        self.ledger
            .partitions()
            .values()
            .map(|p| p.exposures().len())
            .sum()
    }
}

/// Pre-evaluated release outcome bound to the exact store snapshot versions and
/// candidate inputs it evaluated (`U09`, `U11`).
///
/// Evaluated outside the writer lock and validated inside a serializable commit transaction.
#[derive(Debug, Clone)]
#[must_use]
pub struct SnapshotPreflight {
    pub(crate) store_id: String,
    pub(crate) candidate_binding_digest: String,
    pub(crate) base_generation: u64,
    pub(crate) policy_generation: u64,
    pub(crate) policy_registry_digest: String,
    pub(crate) overlap_index_generation: u64,
    pub(crate) overlap_index_digest: String,
    pub(crate) outcome: ReleaseEvaluationOutcome,
}

impl SnapshotPreflight {
    /// Store instance identifier bound by this preflight.
    #[must_use]
    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    /// Canonical SHA-256 hex digest binding every field of the pre-evaluated candidate input.
    #[must_use]
    pub fn candidate_binding_digest(&self) -> &str {
        &self.candidate_binding_digest
    }

    /// Store generation against which this preflight was evaluated.
    #[must_use]
    pub const fn base_generation(&self) -> u64 {
        self.base_generation
    }

    /// Policy generation bound by this preflight.
    #[must_use]
    pub const fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    /// Overlap index generation bound by this preflight.
    #[must_use]
    pub const fn overlap_index_generation(&self) -> u64 {
        self.overlap_index_generation
    }

    /// Overlap index canonical digest bound by this preflight.
    #[must_use]
    pub fn overlap_index_digest(&self) -> &str {
        &self.overlap_index_digest
    }

    /// Underlying uncommitted `U08` evaluation outcome.
    #[must_use]
    pub const fn outcome(&self) -> &ReleaseEvaluationOutcome {
        &self.outcome
    }
}

/// Outcome of a serializable transactional release commit (`RFC 12` §5, `DC06`, `U09`).
#[derive(Debug, Clone)]
#[must_use]
pub enum CommitOutcome {
    /// Candidate evaluated to `Allow`; atomically recorded decision, advanced every
    /// applicable domain exactly once, persisted witnesses + immutable bytes, and
    /// emitted exactly one [`DeliveryIntentRecord`].
    CommittedAllow {
        /// New committed store generation.
        generation: u64,
        /// Committed private `ken.release-decision/v1` record (retains pre-commit heads only).
        decision: ReleaseDecision,
        /// Exposure records atomically appended across all applicable domains.
        committed_exposures: Vec<PriorExposureRecord>,
        /// Single durably committed pending delivery intent.
        delivery_intent: DeliveryIntentRecord,
        /// Post-commit domain heads for every domain advanced by this transaction.
        updated_domain_heads: BTreeMap<String, DomainHeadBinding>,
        /// Deterministic transaction execution trace.
        trace: TransactionTrace,
    },
    /// Candidate evaluated to `Deny` or `Review`; recorded ONLY the private refusal
    /// decision with zero domain advances, zero exposures, and zero delivery intents.
    CommittedRefusal {
        /// New committed store generation.
        generation: u64,
        /// Committed private refusal decision (`Deny` or `Review`).
        decision: ReleaseDecision,
        /// Uniform unprivileged external refusal status (`RELEASE_BLOCKED`).
        public_status: PublicReleaseStatus,
        /// Deterministic transaction execution trace.
        trace: TransactionTrace,
    },
    /// Identical retry of an already-committed `Allow` `request_id`; reused the existing
    /// exposure and delivery intent without advancing any domain a second time.
    ReusedExistingAllow {
        /// Current store generation (unchanged).
        generation: u64,
        /// Originally committed `Allow` decision.
        decision: ReleaseDecision,
        /// Originally committed delivery intent.
        delivery_intent: DeliveryIntentRecord,
        /// Fresh live authorization recheck verdict under current policies and grants.
        current_authorization_verdict: ReleaseVerdict,
        /// Deterministic transaction execution trace.
        trace: TransactionTrace,
    },
    /// Snapshot freshness check failed under [`CommitConflictPolicy::FailOnConflict`];
    /// zero writes occurred and no partial state exists.
    Conflict {
        /// Canonically ordered staleness/conflict reasons.
        reasons: BTreeSet<SnapshotConflictReason>,
        /// Deterministic transaction execution trace.
        trace: TransactionTrace,
    },
}

impl CommitOutcome {
    /// Returns the transaction execution trace regardless of outcome variant.
    #[must_use]
    pub const fn trace(&self) -> &TransactionTrace {
        match self {
            Self::CommittedAllow { trace, .. }
            | Self::CommittedRefusal { trace, .. }
            | Self::ReusedExistingAllow { trace, .. }
            | Self::Conflict { trace, .. } => trace,
        }
    }
}
