//! Protected transactional publisher store engine (`RFC 12` §5, `DC06`, `U09`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use ken_canon::canonicalize_value_jcs;
use serde_json::json;

use crate::v2::sha256_hex;

use super::super::authority::{
    PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseAuthorizer, ReleaseVerdict,
    TrustedPolicyRegistry,
};
use super::super::decision::{
    CandidateCellPayload, PriorExposureModeling, PriorExposureWitness, ProtectedWitnessStore,
    ReleaseDecision, ReleaseEvaluationOutcome, ReleaseEvaluationRequest, StagedCandidateInput,
    evaluate_release,
};
use super::super::history::{
    DomainHeadBinding, DomainWatermark, ExposureKind, LedgerPartition, OverlapIndex,
    PriorExposureRecord, ProtectedHistoryLedger, ProtectedHistorySnapshot, SnapshotFreshness,
    StalenessReason, WitnessAvailability,
};
use super::super::policy::{ReleaseMode, ReleasePolicy};
use super::super::staging::StagedPublicationCandidate;
use super::codec::{
    DecodedStoreState, HeadPayload, StatePayload, TxPayload, compute_candidate_binding_digest,
    compute_policy_registry_digest, decode_envelope, decode_state_payload, encode_envelope,
    encode_state_payload,
};
use super::error::{SnapshotConflictReason, StoreError};
use super::fs_ops::{
    IntentHandoffLockGuard, StoreLockGuard, create_restricted_dir, list_sorted_filenames,
    read_bounded_file, remove_stale_lock_file, sync_directory, verify_restricted_permissions,
    write_atomic_file_synced, write_file_synced,
};
use super::integrity::{
    highest_attempt_in_log, highest_transfer_attempt_for_intent, state_filename, tx_filename,
    validate_delivery_attempt_record, validate_delivery_intent_state, verify_store_integrity,
};
use super::records::{
    CommitCandidateInput, CommitConflictPolicy, CommitOutcome, CommitStatement,
    CommittedDecisionEntry, CommittedRequestBinding, DeliveryAttemptKind, DeliveryAttemptRecord,
    DeliveryIntentRecord, DeliveryIntentState, FaultPlan, FaultTiming, RecoveryReport,
    STORE_HEAD_DOMAIN, STORE_STATE_DOMAIN, STORE_TX_DOMAIN, SnapshotPreflight, StoreInitConfig,
    StoreLimits, StoreSnapshot, TraceStep, TransactionTrace, UncommittedTrailingCommit,
};

/// Consistent `(RecoveryReport, StoreSnapshot, Vec<UncommittedTrailingCommit>)` triple
/// captured from one locked `HEAD`/state load.
pub(crate) type ReconciliationSnapshotTriple = (
    RecoveryReport,
    StoreSnapshot,
    Vec<UncommittedTrailingCommit>,
);

/// Outcome returned by a closure executed inside [`PublisherStore::with_locked_verified_state`].
pub(crate) enum LockedMutationPlan<T> {
    /// Return `T` immediately without publishing a new store generation.
    ReadOnly(T),
    /// Durably publish the mutated live state under `operation` before releasing `store.lock`.
    Publish {
        /// Logical store operation recorded in the sealed transaction record.
        operation: &'static str,
        /// Value returned to the caller after atomic `HEAD` publication succeeds.
        value: T,
    },
}

/// Live verified store state borrowed exclusively while `<root>/store.lock` is held.
pub(crate) struct LockedVerifiedStore<'a> {
    root: &'a Path,
    limits: StoreLimits,
    state: &'a mut DecodedStoreState,
}

impl LockedVerifiedStore<'_> {
    pub(crate) const fn publication_enabled(&self) -> bool {
        self.state.publication_enabled
    }

    pub(crate) fn authorizer(&self) -> ReleaseAuthorizer {
        ReleaseAuthorizer::new(self.state.policy_registry.clone())
    }

    pub(crate) fn request_binding(&self, request_id: &str) -> Option<&CommittedRequestBinding> {
        self.state.request_bindings.get(request_id)
    }

    pub(crate) fn delivery_intent(&self, intent_id: &str) -> Option<&DeliveryIntentRecord> {
        self.state.delivery_intents.get(intent_id)
    }

    pub(crate) fn decision(&self, decision_id: &str) -> Option<&CommittedDecisionEntry> {
        self.state.decisions.get(decision_id)
    }

    pub(crate) fn highest_transfer_attempt(&self, intent_id: &str) -> u64 {
        let Some(intent) = self.state.delivery_intents.get(intent_id) else {
            return 0;
        };
        let attempts = self
            .state
            .delivery_attempts
            .get(intent_id)
            .map_or(&[][..], Vec::as_slice);
        highest_transfer_attempt_for_intent(intent, attempts)
    }

    pub(crate) fn read_committed_blob(&self, intent_id: &str) -> Result<Vec<u8>, StoreError> {
        read_committed_blob_from_state(self.root, self.limits, self.state, intent_id)
    }

    pub(crate) fn record_delivery_transition(
        &mut self,
        intent_id: &str,
        next_state: DeliveryIntentState,
        attempt: DeliveryAttemptRecord,
    ) -> Result<DeliveryIntentRecord, StoreError> {
        apply_delivery_transition_in_state(self.state, intent_id, next_state, attempt)
    }

    pub(crate) fn record_delivery_audit_event(
        &mut self,
        intent_id: &str,
        attempt: DeliveryAttemptRecord,
    ) -> Result<DeliveryIntentRecord, StoreError> {
        apply_delivery_audit_event_in_state(self.state, intent_id, attempt)
    }
}

/// Protected, durable, serializable transactional store for publisher release decisions,
/// composition domain heads, protected membership witnesses, immutable staged bytes,
/// and pending delivery intents (`RFC 12` §5, `DC06`, `U09`).
///
/// Multiple independent [`PublisherStore`] handles (within one process or across OS
/// processes) targeting the same directory serialize commits via an exclusive lock file
/// (`store.lock`) and atomic generation-head publication (`HEAD`).
#[derive(Debug, Clone)]
pub struct PublisherStore {
    root: PathBuf,
    limits: StoreLimits,
}

impl PublisherStore {
    /// Initializes a brand-new restricted transactional store at `root`.
    ///
    /// Creates `0o700` directories and `0o600` files on Unix, registers initial trusted
    /// issuers, policies, overlap index, and genesis domain partitions, and durably
    /// publishes generation `0`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `root` is already initialized, `config` is invalid,
    /// or durable filesystem initialization fails.
    pub fn initialize(root: impl AsRef<Path>, config: StoreInitConfig) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        validate_store_id("storeId", &config.store_id)?;
        ensure_uninitialized_head(&root)?;

        create_restricted_dir(&root)?;
        for sub in ["blobs", "tx", "state", "tmp"] {
            create_restricted_dir(&root.join(sub))?;
        }

        let limits = config.limits;
        let _lock = StoreLockGuard::acquire(&root, limits)?;
        ensure_uninitialized_head(&root)?;

        let state = build_initial_state(config)?;
        let tx = TxPayload {
            store_id: state.store_id.clone(),
            generation: 0,
            prev_generation: None,
            prev_state_digest: None,
            prev_tx_digest: None,
            operation: "initialize".to_owned(),
            request_id: None,
            decision_id: None,
            delivery_intent_id: None,
            advanced_domains: BTreeSet::new(),
        };
        let tx_path = root.join("tx").join(tx_filename(0));
        let state_path = root.join("state").join(state_filename(0));
        let head_path = root.join("HEAD");
        let (tx_bytes, tx_digest) = encode_envelope(STORE_TX_DOMAIN, &tx)?;
        let state_payload = encode_state_payload(&state);
        let (state_bytes, state_digest) = encode_envelope(STORE_STATE_DOMAIN, &state_payload)?;
        let head = HeadPayload {
            store_id: state.store_id.clone(),
            generation: 0,
            state_digest,
            tx_digest,
        };
        let (head_bytes, _head_digest) = encode_envelope(STORE_HEAD_DOMAIN, &head)?;

        enforce_record_size_limit(&tx_path, &tx_bytes, limits.max_record_bytes)?;
        enforce_record_size_limit(&state_path, &state_bytes, limits.max_record_bytes)?;
        enforce_record_size_limit(&head_path, &head_bytes, limits.max_record_bytes)?;

        let tmp_dir = root.join("tmp");
        write_atomic_file_synced(&tmp_dir.join("init.tx.tmp"), &tx_path, &tx_bytes)?;
        write_atomic_file_synced(&tmp_dir.join("init.state.tmp"), &state_path, &state_bytes)?;
        write_atomic_file_synced(&tmp_dir.join("init.HEAD.tmp"), &head_path, &head_bytes)?;

        verify_store_integrity(&root, &head, &state, limits, Vec::new())?;
        Ok(Self { root, limits })
    }

    /// Opens an existing restricted transactional store at `root` and verifies full
    /// cross-table integrity, failing closed on any corruption or orphan exposure.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if uninitialized, permissions are insecure, or integrity fails.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_limits(root, StoreLimits::default())
    }

    /// Opens an existing restricted transactional store at `root` with explicit [`StoreLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if uninitialized, permissions are insecure, or integrity fails.
    pub fn open_with_limits(
        root: impl AsRef<Path>,
        limits: StoreLimits,
    ) -> Result<Self, StoreError> {
        let root = root.as_ref().to_path_buf();
        check_initialized_and_permissions(&root)?;
        let (head, state) = load_head_and_state(&root, limits)?;
        verify_store_integrity(&root, &head, &state, limits, Vec::new())?;
        Ok(Self { root, limits })
    }

    /// Opens an existing restricted transactional store, runs recovery cleanup for any
    /// aborted ephemeral staging files, verifies complete cross-table integrity, and
    /// returns both the store handle and its [`RecoveryReport`].
    ///
    /// **Stale-lock boundary (`SIGKILL` / power loss):** `open_and_recover` intentionally
    /// acquires `<root>/store.lock` without automatically breaking an existing lock file so
    /// mutual exclusion with a live writer is never weakened. If a prior writer was
    /// terminated via `SIGKILL` or abrupt power loss and an operator has confirmed no writer
    /// process remains alive, call [`Self::break_stale_lock`] explicitly before reopening.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if uninitialized, permissions are insecure, or integrity fails.
    pub fn open_and_recover(root: impl AsRef<Path>) -> Result<(Self, RecoveryReport), StoreError> {
        let root = root.as_ref().to_path_buf();
        let limits = StoreLimits::default();
        check_initialized_and_permissions(&root)?;
        let _lock = StoreLockGuard::acquire(&root, limits)?;
        let cleaned = cleanup_all_temp_files(&root)?;
        let (head, state) = load_head_and_state(&root, limits)?;
        let report = verify_store_integrity(&root, &head, &state, limits, cleaned)?;
        Ok((Self { root, limits }, report))
    }

    /// Explicitly removes a stale regular `<root>/store.lock` file and any stale regular
    /// per-intent handoff lock files under `<root>/locks/` left behind by an uncatchable
    /// process termination (`SIGKILL`) or host power loss.
    ///
    /// Operators must only call this after confirming no live writer or delivery worker
    /// process holds a lock. Returns `Ok(true)` if at least one regular lock file was
    /// removed, `Ok(false)` if none existed, and fails closed with
    /// [`StoreError::DisallowedFileType`] if any lock path is a symbolic link or
    /// non-regular file.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store is uninitialized, permissions are insecure,
    /// any lock path is a symlink/non-regular file, or removal fails.
    pub fn break_stale_lock(root: impl AsRef<Path>) -> Result<bool, StoreError> {
        let root = root.as_ref();
        check_initialized_and_permissions(root)?;
        remove_stale_lock_file(root)
    }

    /// Resolves the committed `intent_id` bound to `request_id` after verifying full
    /// store permissions and integrity, without acquiring `store.lock`.
    pub(crate) fn lookup_intent_id_for_request(
        &self,
        request_id: &str,
    ) -> Result<Option<String>, StoreError> {
        check_initialized_and_permissions(&self.root)?;
        let (head, state) = load_head_and_state(&self.root, self.limits)?;
        verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())?;
        Ok(state
            .request_bindings
            .get(request_id)
            .map(|binding| binding.delivery_intent_id.clone()))
    }

    /// Acquires the per-intent handoff lock serializing live delivery execution across
    /// threads and OS processes without holding `<root>/store.lock` across sink I/O.
    pub(crate) fn acquire_intent_handoff_lock(
        &self,
        intent_id: &str,
    ) -> Result<IntentHandoffLockGuard, StoreError> {
        check_initialized_and_permissions(&self.root)?;
        IntentHandoffLockGuard::acquire(&self.root, intent_id, self.limits)
    }

    /// Root directory path of this protected store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Configured size and lock limits for this store handle.
    #[must_use]
    pub const fn limits(&self) -> StoreLimits {
        self.limits
    }

    /// Loads and verifies a fresh point-in-time [`StoreSnapshot`] directly from disk.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on I/O, corruption, or integrity failure.
    pub fn read_snapshot(&self) -> Result<StoreSnapshot, StoreError> {
        check_initialized_and_permissions(&self.root)?;
        let (head, state) = load_head_and_state(&self.root, self.limits)?;
        verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())?;
        Ok(build_store_snapshot(head, state))
    }

    /// Captures a consistent `(RecoveryReport, StoreSnapshot, Vec<UncommittedTrailingCommit>)`
    /// triple from one locked, integrity-verified `HEAD`/state load so reconciliation reports
    /// never tear across concurrent generations (`DC07`, `U10`, `U12`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on permission, lock, corruption, integrity, or I/O failure.
    pub fn read_reconciliation_snapshot(
        &self,
    ) -> Result<
        (
            RecoveryReport,
            StoreSnapshot,
            Vec<UncommittedTrailingCommit>,
        ),
        StoreError,
    > {
        check_initialized_and_permissions(&self.root)?;
        let _lock = StoreLockGuard::acquire(&self.root, self.limits)?;
        let (head, state) = load_head_and_state(&self.root, self.limits)?;
        let report = verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())?;
        let trailing = scan_uncommitted_trailing_commits(&self.root, &head, self.limits)?;
        let snapshot = build_store_snapshot(head, state);
        Ok((report, snapshot, trailing))
    }

    /// Opens an existing store, cleans aborted ephemeral temp files, verifies integrity,
    /// scans uncommitted trailing commits, and builds a [`StoreSnapshot`] from one locked
    /// `HEAD`/state load (`DC07`, `U10`, `U12`).
    pub(crate) fn open_and_recover_reconciliation_snapshot(
        root: impl AsRef<Path>,
    ) -> Result<(Self, ReconciliationSnapshotTriple), StoreError> {
        let root = root.as_ref().to_path_buf();
        let limits = StoreLimits::default();
        check_initialized_and_permissions(&root)?;
        let _lock = StoreLockGuard::acquire(&root, limits)?;
        let cleaned = cleanup_all_temp_files(&root)?;
        let (head, state) = load_head_and_state(&root, limits)?;
        let report = verify_store_integrity(&root, &head, &state, limits, cleaned)?;
        let trailing = scan_uncommitted_trailing_commits(&root, &head, limits)?;
        let snapshot = build_store_snapshot(head, state);
        Ok((Self { root, limits }, (report, snapshot, trailing)))
    }

    /// Executes `f` against live integrity-verified store state while holding `store.lock`,
    /// atomically publishing the next generation before releasing the lock when `f` returns
    /// [`LockedMutationPlan::Publish`].
    pub(crate) fn with_locked_verified_state<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StoreError>,
        F: FnOnce(&mut LockedVerifiedStore<'_>) -> Result<LockedMutationPlan<T>, E>,
    {
        check_initialized_and_permissions(&self.root)?;
        let _lock = StoreLockGuard::acquire(&self.root, self.limits)?;
        let (head, mut state) = load_head_and_state(&self.root, self.limits)?;
        verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())?;

        let plan = {
            let mut locked = LockedVerifiedStore {
                root: &self.root,
                limits: self.limits,
                state: &mut state,
            };
            f(&mut locked)?
        };

        match plan {
            LockedMutationPlan::ReadOnly(value) => Ok(value),
            LockedMutationPlan::Publish { operation, value } => {
                let next_gen =
                    state
                        .generation
                        .checked_add(1)
                        .ok_or_else(|| StoreError::CorruptedRecord {
                            path: self.root.join("HEAD"),
                            detail: "store generation overflowed u64".to_owned(),
                        })?;
                state.generation = next_gen;
                let tx = TxPayload {
                    store_id: state.store_id.clone(),
                    generation: next_gen,
                    prev_generation: Some(head.generation),
                    prev_state_digest: Some(head.state_digest),
                    prev_tx_digest: Some(head.tx_digest),
                    operation: operation.to_owned(),
                    request_id: None,
                    decision_id: None,
                    delivery_intent_id: None,
                    advanced_domains: BTreeSet::new(),
                };
                publish_generation(
                    &self.root,
                    &tx,
                    &state,
                    &format!("admin-{next_gen}"),
                    self.limits,
                )?;
                Ok(value)
            }
        }
    }

    /// Performs a complete integrity audit across `HEAD`, state snapshot, transaction chain,
    /// decisions, exposures, witnesses, delivery intents, and blobs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::IntegrityCheckFailed`] or [`StoreError::CorruptedRecord`] on failure.
    pub fn verify_integrity(&self) -> Result<RecoveryReport, StoreError> {
        check_initialized_and_permissions(&self.root)?;
        let (head, state) = load_head_and_state(&self.root, self.limits)?;
        verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())
    }

    /// Enables managed publication atomically on this initialized restricted store.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on lock, I/O, or integrity failure.
    pub fn enable_publication(&self) -> Result<u64, StoreError> {
        self.run_admin_transaction("enable_publication", |state| {
            state.publication_enabled = true;
            Ok(())
        })
    }

    /// Disables managed publication atomically (rollback) while preserving 100% of
    /// committed exposure history, domain heads, witnesses, decisions, and intents.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on lock, I/O, or integrity failure.
    pub fn disable_publication(&self) -> Result<u64, StoreError> {
        self.run_admin_transaction("disable_publication", |state| {
            state.publication_enabled = false;
            Ok(())
        })
    }

    /// Atomically adds a trusted policy issuer and bumps `policy_generation`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on invalid issuer, lock, or I/O failure.
    pub fn add_trusted_issuer(&self, issuer: impl Into<String>) -> Result<u64, StoreError> {
        let issuer = issuer.into();
        validate_store_id("issuer", &issuer)?;
        self.run_admin_transaction("add_trusted_issuer", move |state| {
            state.policy_registry.add_trusted_issuer(issuer);
            bump_policy_generation(state)
        })
    }

    /// Atomically revokes a trusted policy issuer and bumps `policy_generation`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on lock or I/O failure.
    pub fn revoke_trusted_issuer(&self, issuer: &str) -> Result<u64, StoreError> {
        let issuer = issuer.to_owned();
        validate_store_id("issuer", &issuer)?;
        self.run_admin_transaction("revoke_trusted_issuer", move |state| {
            state.policy_registry.revoke_issuer(&issuer);
            bump_policy_generation(state)
        })
    }

    /// Atomically registers a new validated [`ReleasePolicy`] and bumps `policy_generation`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the issuer is untrusted, revision conflicts, or I/O fails.
    pub fn register_policy(&self, policy: ReleasePolicy) -> Result<u64, StoreError> {
        self.run_admin_transaction("register_policy", move |state| {
            let comp_domain = policy.composition_domain().to_owned();
            state.policy_registry.register_policy(policy)?;
            ensure_partition_present(&mut state.ledger, &comp_domain)?;
            bump_policy_generation(state)
        })
    }

    /// Atomically replaces a policy revision from a trusted issuer (e.g. grant revocation)
    /// and bumps `policy_generation`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the issuer is untrusted or I/O fails.
    pub fn update_policy(&self, policy: ReleasePolicy) -> Result<u64, StoreError> {
        self.run_admin_transaction("update_policy", move |state| {
            let comp_domain = policy.composition_domain().to_owned();
            state.policy_registry.upsert_policy(policy)?;
            ensure_partition_present(&mut state.ledger, &comp_domain)?;
            bump_policy_generation(state)
        })
    }

    /// Atomically replaces the versioned [`OverlapIndex`] with a strictly newer generation
    /// and ensures partitions exist for any newly introduced composition domains.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OverlapGenerationNotMonotonic`] if `new_index.generation()`
    /// does not strictly exceed the current generation.
    pub fn update_overlap_index(&self, new_index: OverlapIndex) -> Result<u64, StoreError> {
        self.run_admin_transaction("update_overlap_index", move |state| {
            let current_gen = state.overlap_index.generation();
            if new_index.generation() <= current_gen {
                return Err(StoreError::OverlapGenerationNotMonotonic {
                    current_generation: current_gen,
                    attempted_generation: new_index.generation(),
                });
            }
            for dom in new_index.public_domains() {
                ensure_partition_present(&mut state.ledger, dom)?;
            }
            for rec in new_index.audiences().values() {
                for dom in &rec.composition_domains {
                    ensure_partition_present(&mut state.ledger, dom)?;
                }
            }
            state
                .ledger
                .set_min_expected_overlap_generation(new_index.generation())?;
            state.overlap_index = new_index;
            Ok(())
        })
    }

    /// Atomically ensures an empty genesis [`LedgerPartition`] exists for `domain_id`
    /// if not already present.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on invalid domain identifier or I/O failure.
    pub fn ensure_domain_partition(&self, domain_id: impl Into<String>) -> Result<u64, StoreError> {
        let domain_id = domain_id.into();
        validate_store_id("domainId", &domain_id)?;
        self.run_admin_transaction("ensure_domain_partition", move |state| {
            ensure_partition_present(&mut state.ledger, &domain_id)
        })
    }

    /// Evaluates `candidate` outside the write lock against `snapshot`, returning a
    /// version-bound [`SnapshotPreflight`] suitable for [`Self::commit_preflight`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Evaluation`] if candidate inputs are malformed.
    pub fn preflight_evaluate(
        &self,
        snapshot: &StoreSnapshot,
        candidate: &CommitCandidateInput<'_>,
    ) -> Result<SnapshotPreflight, StoreError> {
        let candidate_binding_digest = compute_candidate_binding_digest(candidate)?;
        let authorizer = snapshot.authorizer();
        let outcome = evaluate_against_state(
            candidate,
            &authorizer,
            &snapshot.overlap_index,
            &snapshot.ledger,
            &snapshot.witness_store,
        )?;
        Ok(SnapshotPreflight {
            store_id: snapshot.store_id.clone(),
            candidate_binding_digest,
            base_generation: snapshot.generation,
            policy_generation: snapshot.policy_generation,
            policy_registry_digest: snapshot.policy_registry_digest.clone(),
            overlap_index_generation: snapshot.overlap_index.generation(),
            overlap_index_digest: snapshot.overlap_index.index_digest().to_owned(),
            outcome,
        })
    }

    /// Evaluates and atomically commits `candidate` inside one serializable transaction.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if publication is disabled, `request_id` conflicts with a
    /// different committed subject, inputs are malformed, or durable storage fails.
    pub fn evaluate_and_commit(
        &self,
        candidate: &CommitCandidateInput<'_>,
    ) -> Result<CommitOutcome, StoreError> {
        self.evaluate_and_commit_with_faults(candidate, &FaultPlan::none())
    }

    /// Evaluates and atomically commits `candidate` with an explicit [`FaultPlan`] for
    /// deterministic crash-consistency and mid-update abort testing.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InjectedFault`] when `fault_plan` triggers, or another
    /// [`StoreError`] on validation, policy, conflict, or storage failure.
    pub fn evaluate_and_commit_with_faults(
        &self,
        candidate: &CommitCandidateInput<'_>,
        fault_plan: &FaultPlan,
    ) -> Result<CommitOutcome, StoreError> {
        self.execute_commit_transaction(
            None,
            candidate,
            CommitConflictPolicy::Reevaluate { max_attempts: 1 },
            fault_plan,
        )
    }

    /// Validates `preflight` inside one serializable transaction against live grants,
    /// policy, overlap index generation/digest, and all bound domain heads; commits
    /// atomically when fresh or follows `conflict_policy` when stale.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if publication is disabled, `request_id` conflicts,
    /// or durable storage fails.
    pub fn commit_preflight(
        &self,
        preflight: &SnapshotPreflight,
        candidate: &CommitCandidateInput<'_>,
        conflict_policy: CommitConflictPolicy,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_preflight_with_faults(preflight, candidate, conflict_policy, &FaultPlan::none())
    }

    /// Like [`Self::commit_preflight`], with an explicit [`FaultPlan`] for deterministic
    /// statement-boundary fault injection.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on injected fault, disabled publication, subject conflict,
    /// or storage failure.
    pub fn commit_preflight_with_faults(
        &self,
        preflight: &SnapshotPreflight,
        candidate: &CommitCandidateInput<'_>,
        conflict_policy: CommitConflictPolicy,
        fault_plan: &FaultPlan,
    ) -> Result<CommitOutcome, StoreError> {
        self.execute_commit_transaction(Some(preflight), candidate, conflict_policy, fault_plan)
    }

    /// Transitions a committed delivery intent's lifecycle state atomically without ever
    /// modifying or deleting committed exposure history (`U10`, `U12`).
    ///
    /// Exiting [`DeliveryIntentState::AmbiguousCommit`] is disallowed here and requires
    /// explicit audited reconciliation via [`Self::record_delivery_transition`]
    /// ([`DeliveryAttemptKind::ReconciledAmbiguousCommit`]) or
    /// `PublisherDeliveryWorker::reconcile_ambiguous_commit`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnknownDeliveryIntent`] or [`StoreError::InvalidIntentTransition`]
    /// if the transition, [`DeliveryIntentState::AmbiguousCommit`] exit guard, or target
    /// state's numeric invariants are disallowed.
    pub fn transition_delivery_intent(
        &self,
        intent_id: &str,
        next_state: DeliveryIntentState,
    ) -> Result<DeliveryIntentRecord, StoreError> {
        let intent_id_owned = intent_id.to_owned();
        let mut updated_record: Option<DeliveryIntentRecord> = None;
        self.run_admin_transaction("transition_delivery_intent", |state| {
            let max_logged_attempt = state
                .delivery_attempts
                .get(&intent_id_owned)
                .map_or(0, |recs| highest_attempt_in_log(recs));
            let Some(intent) = state.delivery_intents.get_mut(&intent_id_owned) else {
                return Err(StoreError::UnknownDeliveryIntent {
                    intent_id: intent_id_owned,
                });
            };
            let state_attempt_floor_ok = match &next_state {
                DeliveryIntentState::InProgress { attempt_count, .. }
                | DeliveryIntentState::Delivered { attempt_count, .. } => {
                    *attempt_count >= max_logged_attempt
                }
                DeliveryIntentState::Pending
                | DeliveryIntentState::BlockedOnReauthorization { .. }
                | DeliveryIntentState::AmbiguousCommit { .. } => true,
            };
            if matches!(intent.state, DeliveryIntentState::AmbiguousCommit { .. })
                || !is_valid_intent_transition(intent, &next_state)
                || !state_attempt_floor_ok
            {
                return Err(StoreError::InvalidIntentTransition {
                    intent_id: intent_id_owned,
                    from: intent.state.clone(),
                    to: next_state,
                });
            }
            intent.state = next_state;
            updated_record = Some(intent.clone());
            Ok(())
        })?;
        updated_record.ok_or_else(|| StoreError::UnknownDeliveryIntent {
            intent_id: intent_id.to_owned(),
        })
    }

    /// Transitions a committed delivery intent's lifecycle state atomically AND appends
    /// a durable [`DeliveryAttemptRecord`] in protected storage without ever modifying
    /// or deleting committed exposure history (`RFC 12` §5, `DC07`, `U10`, `U12`).
    ///
    /// Enforces compare-and-swap (`attempt.state_before == live_intent.state`),
    /// `AmbiguousCommit` exit exclusively through [`DeliveryAttemptKind::ReconciledAmbiguousCommit`],
    /// strict monotonic `attempt_number` progression on [`DeliveryAttemptKind::Started`],
    /// and all state/attempt numeric and identity invariants.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnknownDeliveryIntent`], [`StoreError::InvalidIntentTransition`],
    /// or [`StoreError::InvalidDeliveryAttempt`] if the intent is missing, CAS fails, or
    /// any transition/record invariant is violated.
    pub fn record_delivery_transition(
        &self,
        intent_id: &str,
        next_state: DeliveryIntentState,
        attempt: DeliveryAttemptRecord,
    ) -> Result<DeliveryIntentRecord, StoreError> {
        let intent_id_owned = intent_id.to_owned();
        let mut updated_record: Option<DeliveryIntentRecord> = None;
        self.run_admin_transaction("record_delivery_transition", |state| {
            let record =
                apply_delivery_transition_in_state(state, &intent_id_owned, next_state, attempt)?;
            updated_record = Some(record);
            Ok(())
        })?;
        updated_record.ok_or_else(|| StoreError::UnknownDeliveryIntent {
            intent_id: intent_id.to_owned(),
        })
    }

    /// Appends a durable [`DeliveryAttemptRecord`] audit event for `intent_id` without
    /// changing the intent's lifecycle state or committed exposures (`U10`, `U12`).
    ///
    /// Enforces `attempt.state_before == live_intent.state && attempt.state_after == live_intent.state`,
    /// all identity/numeric invariants on `attempt`, `attempt.kind == DeliveryAttemptKind::BlockedAmbiguousCommit`,
    /// and that `live_intent.state` is [`DeliveryIntentState::AmbiguousCommit`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnknownDeliveryIntent`], [`StoreError::InvalidIntentTransition`],
    /// or [`StoreError::InvalidDeliveryAttempt`] if `intent_id` does not exist or invariants fail.
    pub fn record_delivery_audit_event(
        &self,
        intent_id: &str,
        attempt: DeliveryAttemptRecord,
    ) -> Result<DeliveryIntentRecord, StoreError> {
        let intent_id_owned = intent_id.to_owned();
        let mut current_record: Option<DeliveryIntentRecord> = None;
        self.run_admin_transaction("record_delivery_audit_event", |state| {
            let record = apply_delivery_audit_event_in_state(state, &intent_id_owned, attempt)?;
            current_record = Some(record);
            Ok(())
        })?;
        current_record.ok_or_else(|| StoreError::UnknownDeliveryIntent {
            intent_id: intent_id.to_owned(),
        })
    }

    /// Inspects any uncommitted trailing transaction files (`tx/gen-M.tx` where
    /// `M > HEAD.generation`) after verifying complete store integrity, without modifying
    /// `HEAD` or discarding committed state (`DC07`, `U10`, `U12`).
    ///
    /// Only marks `valid_envelope: true` when the trailing envelope decodes cleanly AND its
    /// inner `store_id` matches `HEAD.store_id` and its inner `generation` matches filename `M`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on permission, lock, corruption, integrity, or I/O failures.
    pub fn inspect_uncommitted_trailing_commits(
        &self,
    ) -> Result<Vec<UncommittedTrailingCommit>, StoreError> {
        check_initialized_and_permissions(&self.root)?;
        let _lock = StoreLockGuard::acquire(&self.root, self.limits)?;
        let (head, state) = load_head_and_state(&self.root, self.limits)?;
        verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())?;
        scan_uncommitted_trailing_commits(&self.root, &head, self.limits)
    }

    /// Reads and SHA-256-verifies the committed immutable publication bytes for `intent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the intent is unknown or the blob is missing/corrupted.
    pub fn read_committed_blob(&self, intent_id: &str) -> Result<Vec<u8>, StoreError> {
        check_initialized_and_permissions(&self.root)?;
        let (head, state) = load_head_and_state(&self.root, self.limits)?;
        verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())?;
        read_committed_blob_from_state(&self.root, self.limits, &state, intent_id)
    }

    fn run_admin_transaction<F>(
        &self,
        operation: &'static str,
        mutate: F,
    ) -> Result<u64, StoreError>
    where
        F: FnOnce(&mut DecodedStoreState) -> Result<(), StoreError>,
    {
        check_initialized_and_permissions(&self.root)?;
        let _lock = StoreLockGuard::acquire(&self.root, self.limits)?;
        let (head, mut state) = load_head_and_state(&self.root, self.limits)?;
        verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())?;
        let next_gen =
            state
                .generation
                .checked_add(1)
                .ok_or_else(|| StoreError::CorruptedRecord {
                    path: self.root.join("HEAD"),
                    detail: "store generation overflowed u64".to_owned(),
                })?;
        mutate(&mut state)?;
        state.generation = next_gen;

        let tx = TxPayload {
            store_id: state.store_id.clone(),
            generation: next_gen,
            prev_generation: Some(head.generation),
            prev_state_digest: Some(head.state_digest),
            prev_tx_digest: Some(head.tx_digest),
            operation: operation.to_owned(),
            request_id: None,
            decision_id: None,
            delivery_intent_id: None,
            advanced_domains: BTreeSet::new(),
        };
        publish_generation(
            &self.root,
            &tx,
            &state,
            &format!("admin-{next_gen}"),
            self.limits,
        )?;
        Ok(next_gen)
    }

    fn execute_commit_transaction(
        &self,
        preflight: Option<&SnapshotPreflight>,
        candidate: &CommitCandidateInput<'_>,
        conflict_policy: CommitConflictPolicy,
        fault_plan: &FaultPlan,
    ) -> Result<CommitOutcome, StoreError> {
        validate_store_id("requestId", &candidate.request_id)?;
        validate_store_id("artifactName", &candidate.artifact_name)?;
        verify_preflight_candidate_binding(preflight, candidate)?;
        check_initialized_and_permissions(&self.root)?;

        let mut trace = TransactionTrace {
            request_id: candidate.request_id.clone(),
            initial_generation: 0,
            final_generation: 0,
            attempts: 1,
            conflicts: Vec::new(),
            steps: Vec::new(),
            outcome_label: "aborted".to_owned(),
        };

        // Statement 1: AcquireLock
        check_fault(
            fault_plan,
            CommitStatement::AcquireLock,
            FaultTiming::Before,
        )?;
        let _lock = StoreLockGuard::acquire(&self.root, self.limits)?;
        push_trace(
            &mut trace,
            1,
            CommitStatement::AcquireLock,
            "acquired exclusive store.lock",
        );
        check_fault(fault_plan, CommitStatement::AcquireLock, FaultTiming::After)?;

        // Statement 2: LoadAndVerifyCurrentState
        check_fault(
            fault_plan,
            CommitStatement::LoadAndVerifyCurrentState,
            FaultTiming::Before,
        )?;
        let (head, mut state) = load_head_and_state(&self.root, self.limits)?;
        verify_store_integrity(&self.root, &head, &state, self.limits, Vec::new())?;
        verify_preflight_store_binding(preflight, &state.store_id)?;
        trace.initial_generation = head.generation;
        trace.final_generation = head.generation;
        push_trace(
            &mut trace,
            1,
            CommitStatement::LoadAndVerifyCurrentState,
            &format!("loaded verified generation {}", head.generation),
        );
        check_fault(
            fault_plan,
            CommitStatement::LoadAndVerifyCurrentState,
            FaultTiming::After,
        )?;

        // Statement 3: VerifySnapshotAndRecheck
        check_fault(
            fault_plan,
            CommitStatement::VerifySnapshotAndRecheck,
            FaultTiming::Before,
        )?;
        if !state.publication_enabled {
            return Err(StoreError::PublicationDisabled);
        }

        if let Some(existing_outcome) =
            check_existing_request_binding(&state, candidate, &mut trace)?
        {
            sync_directory(&self.root)?;
            return Ok(existing_outcome);
        }

        let evaluated = match evaluate_or_recheck_preflight(
            preflight,
            candidate,
            conflict_policy,
            &state,
            &mut trace,
        )? {
            RecheckResult::Evaluated(out) => out,
            RecheckResult::Conflict(reasons) => {
                return Ok(CommitOutcome::Conflict { reasons, trace });
            }
        };
        check_fault(
            fault_plan,
            CommitStatement::VerifySnapshotAndRecheck,
            FaultTiming::After,
        )?;

        let next_gen =
            head.generation
                .checked_add(1)
                .ok_or_else(|| StoreError::CorruptedRecord {
                    path: self.root.join("HEAD"),
                    detail: "store generation overflowed u64".to_owned(),
                })?;
        let tx_tag = format!(
            "tx-g{next_gen}-{}",
            short_hex(evaluated.decision().decision_digest(), 16)
        );

        match evaluated.verdict() {
            ReleaseVerdict::Allow => self.commit_allow_branch(
                &head, &mut state, next_gen, &tx_tag, candidate, &evaluated, fault_plan, trace,
            ),
            ReleaseVerdict::Deny | ReleaseVerdict::Review => self.commit_refusal_branch(
                &head, &mut state, next_gen, &tx_tag, candidate, &evaluated, fault_plan, trace,
            ),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "orchestrates the atomic multi-domain Allow commit sequence with explicit fault boundaries"
    )]
    fn commit_allow_branch(
        &self,
        head: &HeadPayload,
        state: &mut DecodedStoreState,
        next_gen: u64,
        tx_tag: &str,
        candidate: &CommitCandidateInput<'_>,
        evaluated: &ReleaseEvaluationOutcome,
        fault_plan: &FaultPlan,
        mut trace: TransactionTrace,
    ) -> Result<CommitOutcome, StoreError> {
        let (staged_cand, decision, staged_subject, policy_digest, history_snapshot) =
            extract_allow_commit_parts(&self.root, candidate, evaluated)?;

        let tmp_dir = self.root.join("tmp");
        let mut staged_tmp_files: Vec<PathBuf> = Vec::new();
        let attempt = trace.attempts;

        // Statement 4: StageProtectedBlob
        stage_blob_step(
            &self.root,
            &tmp_dir,
            tx_tag,
            staged_cand.staged_bytes(),
            &staged_subject.final_byte_digest,
            self.limits,
            attempt,
            fault_plan,
            &mut staged_tmp_files,
            &mut trace,
        )?;

        // Statement 5: StageDecisionRecord
        stage_decision_record(
            &tmp_dir,
            tx_tag,
            &decision,
            attempt,
            fault_plan,
            &mut staged_tmp_files,
            &mut trace,
        )?;

        let write_domains = compute_applicable_write_domains(
            decision.release_mode(),
            &candidate.history_request.candidate_composition_domain,
            history_snapshot,
            &state.overlap_index,
            &state.ledger,
        );

        // Statement 6: StageDomainExposure { domain_index } for each applicable domain
        let staged_domains = self.stage_allow_domain_exposures(
            state,
            &write_domains,
            &decision,
            &staged_subject,
            candidate,
            evaluated.candidate_release_summary(),
            tx_tag,
            fault_plan,
            &mut staged_tmp_files,
            &mut trace,
        )?;

        // Statement 7: StageDeliveryIntent
        let delivery_intent = stage_delivery_intent_step(
            &tmp_dir,
            tx_tag,
            next_gen,
            &decision,
            &policy_digest,
            &staged_subject,
            write_domains.clone(),
            staged_domains.exposure_ids.clone(),
            attempt,
            fault_plan,
            &mut staged_tmp_files,
            &mut trace,
        )?;

        let tx = apply_allow_state_updates(
            head,
            state,
            next_gen,
            candidate,
            &decision,
            policy_digest,
            staged_subject,
            &delivery_intent,
            write_domains,
            staged_domains.exposure_ids,
        );

        self.finalize_commit_envelopes(
            &tx,
            state,
            tx_tag,
            &staged_tmp_files,
            fault_plan,
            &mut trace,
        )?;
        trace.final_generation = next_gen;
        "committed_allow".clone_into(&mut trace.outcome_label);

        Ok(CommitOutcome::CommittedAllow {
            generation: next_gen,
            decision,
            committed_exposures: staged_domains.committed_exposures,
            delivery_intent,
            updated_domain_heads: staged_domains.updated_domain_heads,
            trace,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "stages and appends one domain exposure + witness per applicable domain under fault control"
    )]
    fn stage_allow_domain_exposures(
        &self,
        state: &mut DecodedStoreState,
        write_domains: &BTreeSet<String>,
        decision: &ReleaseDecision,
        staged_subject: &super::super::decision::StagedSubjectBinding,
        candidate: &CommitCandidateInput<'_>,
        release_summary: Option<&super::super::classifier::PriorReleaseSummary>,
        tx_tag: &str,
        fault_plan: &FaultPlan,
        staged_tmp_files: &mut Vec<PathBuf>,
        trace: &mut TransactionTrace,
    ) -> Result<StagedDomainExposures, StoreError> {
        let tmp_dir = self.root.join("tmp");
        let attempt = trace.attempts;
        let mut committed_exposures = Vec::with_capacity(write_domains.len());
        let mut updated_domain_heads = BTreeMap::new();
        let mut exposure_ids = BTreeSet::new();

        for (domain_index, domain_id) in write_domains.iter().enumerate() {
            let stmt = CommitStatement::StageDomainExposure { domain_index };
            check_fault(fault_plan, stmt, FaultTiming::Before)?;

            let (exposure, maybe_witness) = build_domain_exposure_and_witness(
                domain_id,
                state,
                decision,
                staged_subject,
                candidate,
                release_summary,
            )?;
            let dom_tmp = tmp_dir.join(format!("{tx_tag}.domain-{domain_index}.tmp"));
            let dom_stage_payload = canonicalize_value_jcs(&json!({
                "domainId": domain_id,
                "exposureId": exposure.exposure_id,
                "sequence": exposure.sequence,
                "decisionId": exposure.decision_id,
            }))?;
            write_file_synced(&dom_tmp, &dom_stage_payload)?;
            staged_tmp_files.push(dom_tmp);

            if let Some(wit) = maybe_witness {
                state.witness_store.insert(wit)?;
            }
            let part = state.ledger.partition_mut(domain_id).ok_or_else(|| {
                StoreError::CorruptedRecord {
                    path: self.root.join("state"),
                    detail: format!(
                        "applicable domain partition {domain_id:?} missing in live ledger"
                    ),
                }
            })?;
            part.append(exposure.clone())?;
            let new_head = DomainHeadBinding {
                domain_id: domain_id.clone(),
                head_sequence: part.claimed_head_sequence(),
                head_digest: part.claimed_head_digest().to_owned(),
                exposure_count: u64::try_from(part.exposures().len()).unwrap_or(u64::MAX),
            };
            state.ledger.set_watermark(DomainWatermark {
                domain_id: domain_id.clone(),
                min_expected_sequence: new_head.head_sequence,
                expected_head_digest: Some(new_head.head_digest.clone()),
            })?;

            exposure_ids.insert(exposure.exposure_id.clone());
            committed_exposures.push(exposure);
            updated_domain_heads.insert(domain_id.clone(), new_head);

            push_trace(
                trace,
                attempt,
                stmt,
                &format!("staged exposure in domain {domain_id}"),
            );
            check_fault(fault_plan, stmt, FaultTiming::After)?;
        }

        Ok(StagedDomainExposures {
            committed_exposures,
            updated_domain_heads,
            exposure_ids,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "commits a private Deny or Review refusal decision with zero domain advances or intents"
    )]
    fn commit_refusal_branch(
        &self,
        head: &HeadPayload,
        state: &mut DecodedStoreState,
        next_gen: u64,
        tx_tag: &str,
        candidate: &CommitCandidateInput<'_>,
        evaluated: &ReleaseEvaluationOutcome,
        fault_plan: &FaultPlan,
        mut trace: TransactionTrace,
    ) -> Result<CommitOutcome, StoreError> {
        let decision = evaluated.decision().clone();
        let attempt = trace.attempts;
        let tmp_dir = self.root.join("tmp");
        let mut staged_tmp_files = Vec::new();

        // Statement 5: StageDecisionRecord (zero blobs, zero domain exposures, zero delivery intents)
        stage_decision_record(
            &tmp_dir,
            tx_tag,
            &decision,
            attempt,
            fault_plan,
            &mut staged_tmp_files,
            &mut trace,
        )?;

        state.generation = next_gen;
        state.decisions.insert(
            decision.decision_digest().to_owned(),
            CommittedDecisionEntry {
                decision: decision.clone(),
                committed_generation: next_gen,
                recorded_at_epoch_secs: candidate.recorded_at_epoch_secs,
                exposure_ids: BTreeSet::new(),
                delivery_intent_id: None,
            },
        );

        let tx = TxPayload {
            store_id: state.store_id.clone(),
            generation: next_gen,
            prev_generation: Some(head.generation),
            prev_state_digest: Some(head.state_digest.clone()),
            prev_tx_digest: Some(head.tx_digest.clone()),
            operation: match decision.verdict() {
                ReleaseVerdict::Deny => "commit_deny".to_owned(),
                ReleaseVerdict::Review | ReleaseVerdict::Allow => "commit_review".to_owned(),
            },
            request_id: Some(candidate.request_id.clone()),
            decision_id: Some(decision.decision_digest().to_owned()),
            delivery_intent_id: None,
            advanced_domains: BTreeSet::new(),
        };

        self.finalize_commit_envelopes(
            &tx,
            state,
            tx_tag,
            &staged_tmp_files,
            fault_plan,
            &mut trace,
        )?;
        trace.final_generation = next_gen;
        "committed_refusal".clone_into(&mut trace.outcome_label);

        Ok(CommitOutcome::CommittedRefusal {
            generation: next_gen,
            decision,
            public_status: PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE,
            },
            trace,
        })
    }

    fn finalize_commit_envelopes(
        &self,
        tx: &TxPayload,
        state: &DecodedStoreState,
        tx_tag: &str,
        staged_tmp_files: &[PathBuf],
        fault_plan: &FaultPlan,
        trace: &mut TransactionTrace,
    ) -> Result<(), StoreError> {
        let attempt = trace.attempts;
        let tmp_dir = self.root.join("tmp");
        let tx_path = self.root.join("tx").join(tx_filename(tx.generation));
        let state_path = self.root.join("state").join(state_filename(tx.generation));
        let head_path = self.root.join("HEAD");

        // Pre-encode and enforce max_record_bytes on all three envelopes before writing any
        // of them so an oversized state/tx/HEAD never leaves partial files or alters HEAD.
        let (tx_bytes, tx_digest) = encode_envelope(STORE_TX_DOMAIN, tx)?;
        let state_payload = encode_state_payload(state);
        let (state_bytes, state_digest) = encode_envelope(STORE_STATE_DOMAIN, &state_payload)?;
        let new_head = HeadPayload {
            store_id: state.store_id.clone(),
            generation: tx.generation,
            state_digest,
            tx_digest,
        };
        let (head_bytes, _head_digest) = encode_envelope(STORE_HEAD_DOMAIN, &new_head)?;
        enforce_record_size_limit(&tx_path, &tx_bytes, self.limits.max_record_bytes)?;
        enforce_record_size_limit(&state_path, &state_bytes, self.limits.max_record_bytes)?;
        enforce_record_size_limit(&head_path, &head_bytes, self.limits.max_record_bytes)?;

        // Statement 8: WriteTransactionRecord
        check_fault(
            fault_plan,
            CommitStatement::WriteTransactionRecord,
            FaultTiming::Before,
        )?;
        write_atomic_file_synced(
            &tmp_dir.join(format!("{tx_tag}.tx.tmp")),
            &tx_path,
            &tx_bytes,
        )?;
        push_trace(
            trace,
            attempt,
            CommitStatement::WriteTransactionRecord,
            &format!("wrote sealed tx gen-{}", tx.generation),
        );
        check_fault(
            fault_plan,
            CommitStatement::WriteTransactionRecord,
            FaultTiming::After,
        )?;

        // Statement 9: WriteStateSnapshot
        check_fault(
            fault_plan,
            CommitStatement::WriteStateSnapshot,
            FaultTiming::Before,
        )?;
        write_atomic_file_synced(
            &tmp_dir.join(format!("{tx_tag}.state.tmp")),
            &state_path,
            &state_bytes,
        )?;
        push_trace(
            trace,
            attempt,
            CommitStatement::WriteStateSnapshot,
            &format!("wrote sealed state gen-{}", tx.generation),
        );
        check_fault(
            fault_plan,
            CommitStatement::WriteStateSnapshot,
            FaultTiming::After,
        )?;

        // Statement 10: PublishHead (SINGLE ATOMIC COMMIT POINT)
        check_fault(
            fault_plan,
            CommitStatement::PublishHead,
            FaultTiming::Before,
        )?;
        write_atomic_file_synced(
            &tmp_dir.join(format!("{tx_tag}.HEAD.tmp")),
            &head_path,
            &head_bytes,
        )?;
        push_trace(
            trace,
            attempt,
            CommitStatement::PublishHead,
            &format!("atomically published HEAD at generation {}", tx.generation),
        );
        check_fault(fault_plan, CommitStatement::PublishHead, FaultTiming::After)?;

        // Statement 11: CleanupTempAndReleaseLock
        check_fault(
            fault_plan,
            CommitStatement::CleanupTempAndReleaseLock,
            FaultTiming::Before,
        )?;
        for path in staged_tmp_files {
            if path.exists() {
                let _ = fs::remove_file(path);
            }
        }
        push_trace(
            trace,
            attempt,
            CommitStatement::CleanupTempAndReleaseLock,
            "cleaned ephemeral staging files",
        );
        check_fault(
            fault_plan,
            CommitStatement::CleanupTempAndReleaseLock,
            FaultTiming::After,
        )?;
        Ok(())
    }
}

struct StagedDomainExposures {
    committed_exposures: Vec<PriorExposureRecord>,
    updated_domain_heads: BTreeMap<String, DomainHeadBinding>,
    exposure_ids: BTreeSet<String>,
}

enum RecheckResult {
    Evaluated(Box<ReleaseEvaluationOutcome>),
    Conflict(BTreeSet<SnapshotConflictReason>),
}

#[expect(
    clippy::too_many_arguments,
    reason = "stages and syncs the immutable blob with explicit fault boundaries and trace recording"
)]
fn stage_blob_step(
    root: &Path,
    tmp_dir: &Path,
    tx_tag: &str,
    bytes: &[u8],
    final_byte_digest: &str,
    limits: StoreLimits,
    attempt: u32,
    fault_plan: &FaultPlan,
    staged_tmp_files: &mut Vec<PathBuf>,
    trace: &mut TransactionTrace,
) -> Result<(), StoreError> {
    check_fault(
        fault_plan,
        CommitStatement::StageProtectedBlob,
        FaultTiming::Before,
    )?;
    let blob_dest = root.join("blobs").join(format!("{final_byte_digest}.blob"));
    let blob_tmp = tmp_dir.join(format!("{tx_tag}.blob.tmp"));
    stage_immutable_blob(&blob_tmp, &blob_dest, bytes, final_byte_digest, limits)?;
    if blob_tmp.exists() {
        staged_tmp_files.push(blob_tmp);
    }
    push_trace(
        trace,
        attempt,
        CommitStatement::StageProtectedBlob,
        &format!("synced immutable blob {final_byte_digest}"),
    );
    check_fault(
        fault_plan,
        CommitStatement::StageProtectedBlob,
        FaultTiming::After,
    )?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "stages and syncs the pending delivery intent with explicit fault boundaries and trace recording"
)]
fn stage_delivery_intent_step(
    tmp_dir: &Path,
    tx_tag: &str,
    next_gen: u64,
    decision: &ReleaseDecision,
    policy_digest: &str,
    staged_subject: &super::super::decision::StagedSubjectBinding,
    write_domains: BTreeSet<String>,
    exposure_ids: BTreeSet<String>,
    attempt: u32,
    fault_plan: &FaultPlan,
    staged_tmp_files: &mut Vec<PathBuf>,
    trace: &mut TransactionTrace,
) -> Result<DeliveryIntentRecord, StoreError> {
    check_fault(
        fault_plan,
        CommitStatement::StageDeliveryIntent,
        FaultTiming::Before,
    )?;
    let delivery_intent = build_delivery_intent(
        next_gen,
        decision,
        policy_digest,
        staged_subject,
        write_domains,
        exposure_ids,
    )?;
    let intent_tmp = tmp_dir.join(format!("{tx_tag}.intent.tmp"));
    let intent_bytes = canonicalize_value_jcs(&delivery_intent.to_audit_json())?;
    write_file_synced(&intent_tmp, &intent_bytes)?;
    staged_tmp_files.push(intent_tmp);
    push_trace(
        trace,
        attempt,
        CommitStatement::StageDeliveryIntent,
        &format!(
            "staged pending delivery intent {}",
            delivery_intent.intent_id()
        ),
    );
    check_fault(
        fault_plan,
        CommitStatement::StageDeliveryIntent,
        FaultTiming::After,
    )?;
    Ok(delivery_intent)
}

fn verify_preflight_candidate_binding(
    preflight: Option<&SnapshotPreflight>,
    candidate: &CommitCandidateInput<'_>,
) -> Result<(), StoreError> {
    let Some(pre) = preflight else {
        return Ok(());
    };
    let actual_binding_digest = compute_candidate_binding_digest(candidate)?;
    if pre.candidate_binding_digest != actual_binding_digest {
        return Err(StoreError::PreflightBindingMismatch {
            detail: format!(
                "preflight candidate binding digest {} did not match submitted candidate digest {actual_binding_digest}",
                pre.candidate_binding_digest
            ),
        });
    }
    Ok(())
}

fn verify_preflight_store_binding(
    preflight: Option<&SnapshotPreflight>,
    live_store_id: &str,
) -> Result<(), StoreError> {
    let Some(pre) = preflight else {
        return Ok(());
    };
    if pre.store_id != live_store_id {
        return Err(StoreError::PreflightBindingMismatch {
            detail: format!(
                "preflight store_id {:?} did not match live store_id {:?}",
                pre.store_id, live_store_id
            ),
        });
    }
    Ok(())
}

fn evaluate_or_recheck_preflight(
    preflight: Option<&SnapshotPreflight>,
    candidate: &CommitCandidateInput<'_>,
    conflict_policy: CommitConflictPolicy,
    state: &DecodedStoreState,
    trace: &mut TransactionTrace,
) -> Result<RecheckResult, StoreError> {
    let live_authorizer = ReleaseAuthorizer::new(state.policy_registry.clone());
    if let Some(pre) = preflight {
        let conflicts = detect_snapshot_conflicts(pre, state)?;
        if conflicts.is_empty() {
            push_trace(
                trace,
                1,
                CommitStatement::VerifySnapshotAndRecheck,
                "preflight snapshot verified fresh (policy, overlap, heads)",
            );
            return Ok(RecheckResult::Evaluated(Box::new(pre.outcome.clone())));
        }
        trace.conflicts.extend(conflicts.iter().cloned());
        match conflict_policy {
            CommitConflictPolicy::FailOnConflict => {
                push_trace(
                    trace,
                    1,
                    CommitStatement::VerifySnapshotAndRecheck,
                    "preflight conflict detected; aborting without write",
                );
                "conflict".clone_into(&mut trace.outcome_label);
                Ok(RecheckResult::Conflict(conflicts))
            }
            CommitConflictPolicy::Reevaluate { max_attempts } => {
                if max_attempts <= 1 {
                    push_trace(
                        trace,
                        1,
                        CommitStatement::VerifySnapshotAndRecheck,
                        "preflight conflict detected with max_attempts <= 1; aborting without retry",
                    );
                    "conflict".clone_into(&mut trace.outcome_label);
                    return Ok(RecheckResult::Conflict(conflicts));
                }
                trace.attempts = 2;
                push_trace(
                    trace,
                    2,
                    CommitStatement::VerifySnapshotAndRecheck,
                    "preflight stale; re-evaluated live against current snapshot",
                );
                Ok(RecheckResult::Evaluated(Box::new(evaluate_against_state(
                    candidate,
                    &live_authorizer,
                    &state.overlap_index,
                    &state.ledger,
                    &state.witness_store,
                )?)))
            }
        }
    } else {
        push_trace(
            trace,
            1,
            CommitStatement::VerifySnapshotAndRecheck,
            "evaluated candidate live inside serializable transaction",
        );
        Ok(RecheckResult::Evaluated(Box::new(evaluate_against_state(
            candidate,
            &live_authorizer,
            &state.overlap_index,
            &state.ledger,
            &state.witness_store,
        )?)))
    }
}

fn extract_allow_commit_parts<'a>(
    root: &Path,
    candidate: &'a CommitCandidateInput<'a>,
    evaluated: &'a ReleaseEvaluationOutcome,
) -> Result<
    (
        &'a StagedPublicationCandidate,
        ReleaseDecision,
        super::super::decision::StagedSubjectBinding,
        String,
        &'a ProtectedHistorySnapshot,
    ),
    StoreError,
> {
    let StagedCandidateInput::Staged(staged_cand) = candidate.staged_candidate else {
        return Err(StoreError::CorruptedRecord {
            path: root.join("HEAD"),
            detail: "Allow verdict missing immutable StagedPublicationCandidate".to_owned(),
        });
    };
    let decision = evaluated.decision().clone();
    if !decision.verify_staged_bytes_match(staged_cand.staged_bytes()) {
        return Err(StoreError::CorruptedRecord {
            path: root.join("blobs"),
            detail: "staged candidate bytes disagreed with Allow decision digest".to_owned(),
        });
    }
    let Some(staged_subject) = decision.staged_subject().cloned() else {
        return Err(StoreError::CorruptedRecord {
            path: root.join("HEAD"),
            detail: "Allow decision missing StagedSubjectBinding".to_owned(),
        });
    };
    let Some(policy_digest) = decision.policy_digest().map(ToOwned::to_owned) else {
        return Err(StoreError::CorruptedRecord {
            path: root.join("HEAD"),
            detail: "Allow decision missing policyDigest".to_owned(),
        });
    };
    let Some(history_snapshot) = evaluated.history_snapshot() else {
        return Err(StoreError::CorruptedRecord {
            path: root.join("HEAD"),
            detail: "Allow decision missing resolved history snapshot".to_owned(),
        });
    };
    Ok((
        staged_cand,
        decision,
        staged_subject,
        policy_digest,
        history_snapshot,
    ))
}

fn stage_decision_record(
    tmp_dir: &Path,
    tx_tag: &str,
    decision: &ReleaseDecision,
    attempt: u32,
    fault_plan: &FaultPlan,
    staged_tmp_files: &mut Vec<PathBuf>,
    trace: &mut TransactionTrace,
) -> Result<(), StoreError> {
    check_fault(
        fault_plan,
        CommitStatement::StageDecisionRecord,
        FaultTiming::Before,
    )?;
    let dec_tmp = tmp_dir.join(format!("{tx_tag}.decision.tmp"));
    let dec_bytes = canonicalize_value_jcs(&decision.to_audit_json())?;
    write_file_synced(&dec_tmp, &dec_bytes)?;
    staged_tmp_files.push(dec_tmp);
    push_trace(
        trace,
        attempt,
        CommitStatement::StageDecisionRecord,
        &format!(
            "staged {:?} decision {}",
            decision.verdict(),
            decision.decision_digest()
        ),
    );
    check_fault(
        fault_plan,
        CommitStatement::StageDecisionRecord,
        FaultTiming::After,
    )?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "applies all atomic Allow records to next generation state and constructs TxPayload"
)]
fn apply_allow_state_updates(
    head: &HeadPayload,
    state: &mut DecodedStoreState,
    next_gen: u64,
    candidate: &CommitCandidateInput<'_>,
    decision: &ReleaseDecision,
    policy_digest: String,
    staged_subject: super::super::decision::StagedSubjectBinding,
    delivery_intent: &DeliveryIntentRecord,
    write_domains: BTreeSet<String>,
    exposure_ids: BTreeSet<String>,
) -> TxPayload {
    state.generation = next_gen;
    state.decisions.insert(
        decision.decision_digest().to_owned(),
        CommittedDecisionEntry {
            decision: decision.clone(),
            committed_generation: next_gen,
            recorded_at_epoch_secs: candidate.recorded_at_epoch_secs,
            exposure_ids: exposure_ids.clone(),
            delivery_intent_id: Some(delivery_intent.intent_id().to_owned()),
        },
    );
    state.delivery_intents.insert(
        delivery_intent.intent_id().to_owned(),
        delivery_intent.clone(),
    );
    state.request_bindings.insert(
        candidate.request_id.clone(),
        CommittedRequestBinding {
            request_id: candidate.request_id.clone(),
            decision_id: decision.decision_digest().to_owned(),
            delivery_intent_id: delivery_intent.intent_id().to_owned(),
            principal: decision.principal().to_owned(),
            destination: decision.destination().to_owned(),
            audience: decision.audience().to_owned(),
            purpose: decision.purpose().to_owned(),
            policy_id: decision.policy_id().to_owned(),
            policy_revision: decision.policy_revision(),
            policy_digest,
            staged_candidate_digest: staged_subject.staged_candidate_digest,
            final_byte_digest: staged_subject.final_byte_digest,
            final_byte_len: staged_subject.final_byte_len,
            exposure_ids,
        },
    );

    TxPayload {
        store_id: state.store_id.clone(),
        generation: next_gen,
        prev_generation: Some(head.generation),
        prev_state_digest: Some(head.state_digest.clone()),
        prev_tx_digest: Some(head.tx_digest.clone()),
        operation: "commit_allow".to_owned(),
        request_id: Some(candidate.request_id.clone()),
        decision_id: Some(decision.decision_digest().to_owned()),
        delivery_intent_id: Some(delivery_intent.intent_id().to_owned()),
        advanced_domains: write_domains,
    }
}

fn build_initial_state(config: StoreInitConfig) -> Result<DecodedStoreState, StoreError> {
    let mut policy_registry = TrustedPolicyRegistry::new(config.trusted_issuers);
    let mut all_domains: BTreeSet<String> = config.initial_domains;
    for dom in config.initial_overlap_index.public_domains() {
        all_domains.insert(dom.clone());
    }
    for rec in config.initial_overlap_index.audiences().values() {
        for dom in &rec.composition_domains {
            all_domains.insert(dom.clone());
        }
    }
    for policy in config.initial_policies {
        all_domains.insert(policy.composition_domain().to_owned());
        policy_registry.register_policy(policy)?;
    }

    let policy_registry_digest = compute_policy_registry_digest(&policy_registry)?;
    let mut ledger = ProtectedHistoryLedger::new();
    ledger.set_min_expected_overlap_generation(config.initial_overlap_index.generation())?;
    for dom in all_domains {
        ledger.insert_partition(LedgerPartition::empty(dom)?)?;
    }

    Ok(DecodedStoreState {
        store_id: config.store_id,
        generation: 0,
        publication_enabled: config.publication_enabled,
        policy_generation: 1,
        policy_registry_digest,
        policy_registry,
        overlap_index: config.initial_overlap_index,
        ledger,
        witness_store: ProtectedWitnessStore::new(),
        decisions: BTreeMap::new(),
        delivery_intents: BTreeMap::new(),
        delivery_attempts: BTreeMap::new(),
        request_bindings: BTreeMap::new(),
    })
}

fn ensure_uninitialized_head(root: &Path) -> Result<(), StoreError> {
    let head_path = root.join("HEAD");
    match fs::symlink_metadata(&head_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StoreError::DisallowedFileType {
                    path: head_path,
                    detail: "HEAD must not be a symbolic link".to_owned(),
                });
            }
            Err(StoreError::StoreAlreadyInitialized {
                path: root.to_path_buf(),
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StoreError::Io {
            operation: "lstat_head_for_init",
            path: head_path,
            source,
        }),
    }
}

fn check_initialized_and_permissions(root: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StoreError::DisallowedFileType {
                    path: root.to_path_buf(),
                    detail: "store root must be a real non-symlink directory".to_owned(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::StoreNotInitialized {
                path: root.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(StoreError::Io {
                operation: "lstat_store_root",
                path: root.to_path_buf(),
                source,
            });
        }
    }

    let head_path = root.join("HEAD");
    match fs::symlink_metadata(&head_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(StoreError::DisallowedFileType {
                    path: head_path,
                    detail: "HEAD must be a regular non-symlink file".to_owned(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::StoreNotInitialized {
                path: root.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(StoreError::Io {
                operation: "lstat_head",
                path: head_path,
                source,
            });
        }
    }

    verify_restricted_permissions(root)?;
    verify_restricted_permissions(&head_path)?;
    for sub in ["blobs", "tx", "state", "tmp", "locks"] {
        let sub_path = root.join(sub);
        match fs::symlink_metadata(&sub_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(StoreError::DisallowedFileType {
                        path: sub_path,
                        detail: "store subdirectory must be a real non-symlink directory"
                            .to_owned(),
                    });
                }
                verify_restricted_permissions(&sub_path)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(StoreError::Io {
                    operation: "lstat_store_subdir",
                    path: sub_path,
                    source,
                });
            }
        }
    }
    Ok(())
}

fn load_head_and_state(
    root: &Path,
    limits: StoreLimits,
) -> Result<(HeadPayload, DecodedStoreState), StoreError> {
    let head_path = root.join("HEAD");
    let head_bytes = read_bounded_file(&head_path, limits.max_record_bytes)?;
    let (head, _head_digest) =
        decode_envelope::<HeadPayload>(&head_path, &head_bytes, STORE_HEAD_DOMAIN)?;

    let state_path = root.join("state").join(state_filename(head.generation));
    let state_bytes = read_bounded_file(&state_path, limits.max_record_bytes)?;
    let (state_payload, actual_state_digest) =
        decode_envelope::<StatePayload>(&state_path, &state_bytes, STORE_STATE_DOMAIN)?;
    if actual_state_digest != head.state_digest {
        return Err(StoreError::CorruptedRecord {
            path: state_path,
            detail: format!(
                "HEAD stateDigest {} disagreed with state envelope digest {actual_state_digest}",
                head.state_digest
            ),
        });
    }
    let decoded = decode_state_payload(&state_path, state_payload)?;
    if decoded.store_id != head.store_id || decoded.generation != head.generation {
        return Err(StoreError::CorruptedRecord {
            path: state_path,
            detail: format!(
                "HEAD ({:?}, gen {}) disagreed with state snapshot ({:?}, gen {})",
                head.store_id, head.generation, decoded.store_id, decoded.generation
            ),
        });
    }
    Ok((head, decoded))
}

fn enforce_record_size_limit(
    dest_path: &Path,
    bytes: &[u8],
    max_record_bytes: u64,
) -> Result<(), StoreError> {
    let observed_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if observed_bytes > max_record_bytes {
        return Err(StoreError::SizeLimitExceeded {
            path: dest_path.to_path_buf(),
            observed_bytes,
            max_bytes: max_record_bytes,
        });
    }
    Ok(())
}

fn publish_generation(
    root: &Path,
    tx: &TxPayload,
    state: &DecodedStoreState,
    tx_tag: &str,
    limits: StoreLimits,
) -> Result<(), StoreError> {
    let tmp_dir = root.join("tmp");
    let tx_path = root.join("tx").join(tx_filename(tx.generation));
    let state_path = root.join("state").join(state_filename(tx.generation));
    let head_path = root.join("HEAD");

    let (tx_bytes, tx_digest) = encode_envelope(STORE_TX_DOMAIN, tx)?;
    let state_payload = encode_state_payload(state);
    let (state_bytes, state_digest) = encode_envelope(STORE_STATE_DOMAIN, &state_payload)?;
    let new_head = HeadPayload {
        store_id: state.store_id.clone(),
        generation: tx.generation,
        state_digest,
        tx_digest,
    };
    let (head_bytes, _head_digest) = encode_envelope(STORE_HEAD_DOMAIN, &new_head)?;

    enforce_record_size_limit(&tx_path, &tx_bytes, limits.max_record_bytes)?;
    enforce_record_size_limit(&state_path, &state_bytes, limits.max_record_bytes)?;
    enforce_record_size_limit(&head_path, &head_bytes, limits.max_record_bytes)?;

    write_atomic_file_synced(
        &tmp_dir.join(format!("{tx_tag}.tx.tmp")),
        &tx_path,
        &tx_bytes,
    )?;
    write_atomic_file_synced(
        &tmp_dir.join(format!("{tx_tag}.state.tmp")),
        &state_path,
        &state_bytes,
    )?;
    write_atomic_file_synced(
        &tmp_dir.join(format!("{tx_tag}.HEAD.tmp")),
        &head_path,
        &head_bytes,
    )?;
    Ok(())
}

fn cleanup_all_temp_files(root: &Path) -> Result<Vec<String>, StoreError> {
    let tmp_dir = root.join("tmp");
    let names = list_sorted_filenames(&tmp_dir)?;
    let mut cleaned = Vec::new();
    for name in names {
        let p = tmp_dir.join(&name);
        let meta = fs::symlink_metadata(&p).map_err(|source| StoreError::Io {
            operation: "lstat_aborted_temp_file",
            path: p.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::DisallowedFileType {
                path: p,
                detail: "symbolic links are disallowed inside store tmp directory".to_owned(),
            });
        }
        if meta.is_file() {
            fs::remove_file(&p).map_err(|source| StoreError::Io {
                operation: "cleanup_aborted_temp_file",
                path: p,
                source,
            })?;
            cleaned.push(format!("tmp/{name}"));
        }
    }
    Ok(cleaned)
}

fn bump_policy_generation(state: &mut DecodedStoreState) -> Result<(), StoreError> {
    state.policy_generation = state.policy_generation.saturating_add(1);
    state.policy_registry_digest = compute_policy_registry_digest(&state.policy_registry)?;
    Ok(())
}

fn ensure_partition_present(
    ledger: &mut ProtectedHistoryLedger,
    domain_id: &str,
) -> Result<(), StoreError> {
    if ledger.partition(domain_id).is_none() {
        ledger.insert_partition(LedgerPartition::empty(domain_id)?)?;
    }
    Ok(())
}

fn evaluate_against_state(
    candidate: &CommitCandidateInput<'_>,
    authorizer: &ReleaseAuthorizer,
    overlap_index: &OverlapIndex,
    ledger: &ProtectedHistoryLedger,
    witness_store: &ProtectedWitnessStore,
) -> Result<ReleaseEvaluationOutcome, StoreError> {
    let req = ReleaseEvaluationRequest {
        request_id: candidate.request_id.clone(),
        package_id: candidate.package_id.clone(),
        auth_request: candidate.auth_request,
        authorizer,
        catalog_pair: candidate.catalog_pair,
        candidate_queries: candidate.candidate_queries,
        auxiliary_associations: candidate.auxiliary_associations,
        trusted_association_labels: candidate.trusted_association_labels,
        coverage: candidate.coverage.clone(),
        source_cut_digests: candidate.source_cut_digests.clone(),
        parent_artifact_digest: candidate.parent_artifact_digest.clone(),
        scenario_digest: candidate.scenario_digest.clone(),
        overlay_digest: candidate.overlay_digest.clone(),
        branch_receipt_digest: candidate.branch_receipt_digest.clone(),
        staged_projection: candidate.staged_projection,
        history_index: overlap_index,
        history_ledger: ledger,
        history_request: candidate.history_request,
        witness_store,
        staged_candidate: candidate.staged_candidate,
        restricted_composition: candidate.restricted_composition,
        cross_policy_comparison: candidate.cross_policy_comparison,
    };
    Ok(evaluate_release(&req)?)
}

fn detect_snapshot_conflicts(
    preflight: &SnapshotPreflight,
    live: &DecodedStoreState,
) -> Result<BTreeSet<SnapshotConflictReason>, StoreError> {
    let mut reasons = BTreeSet::new();
    if preflight.policy_generation != live.policy_generation
        || preflight.policy_registry_digest != live.policy_registry_digest
    {
        reasons.insert(SnapshotConflictReason::PolicyOrGrantsChanged {
            snapshot_policy_generation: preflight.policy_generation,
            current_policy_generation: live.policy_generation,
        });
    }
    if preflight.overlap_index_generation != live.overlap_index.generation() {
        reasons.insert(SnapshotConflictReason::OverlapIndexGenerationChanged {
            snapshot_generation: preflight.overlap_index_generation,
            current_generation: live.overlap_index.generation(),
        });
    }
    if preflight.overlap_index_digest != live.overlap_index.index_digest() {
        reasons.insert(SnapshotConflictReason::OverlapIndexDigestChanged {
            snapshot_digest: preflight.overlap_index_digest.clone(),
            current_digest: live.overlap_index.index_digest().to_owned(),
        });
    }
    match preflight.outcome.history_snapshot() {
        Some(snap) => match snap.check_freshness(&live.overlap_index, &live.ledger)? {
            SnapshotFreshness::Fresh => {}
            SnapshotFreshness::Stale {
                reasons: stale_reasons,
            } => {
                for r in stale_reasons {
                    reasons.insert(map_staleness_reason(r));
                }
            }
        },
        None => {
            if preflight.base_generation != live.generation {
                reasons.insert(SnapshotConflictReason::StaleHistorySnapshotMissing);
            }
        }
    }
    Ok(reasons)
}

fn map_staleness_reason(reason: StalenessReason) -> SnapshotConflictReason {
    match reason {
        StalenessReason::OverlapIndexGenerationChanged {
            snapshot_generation,
            current_generation,
        } => SnapshotConflictReason::OverlapIndexGenerationChanged {
            snapshot_generation,
            current_generation,
        },
        StalenessReason::OverlapIndexDigestChanged {
            snapshot_digest,
            current_digest,
        } => SnapshotConflictReason::OverlapIndexDigestChanged {
            snapshot_digest,
            current_digest,
        },
        StalenessReason::DomainHeadChanged {
            domain_id,
            snapshot_sequence,
            current_sequence,
        } => SnapshotConflictReason::DomainHeadChanged {
            domain_id,
            snapshot_sequence,
            current_sequence,
        },
        StalenessReason::DomainPartitionMissing { domain_id } => {
            SnapshotConflictReason::DomainPartitionMissing { domain_id }
        }
        StalenessReason::DomainPartitionUnhealthy { domain_id } => {
            SnapshotConflictReason::DomainPartitionUnhealthy { domain_id }
        }
        StalenessReason::ApplicableDomainSetChanged { added_domain_id } => {
            SnapshotConflictReason::ApplicableDomainSetChanged { added_domain_id }
        }
    }
}

fn check_existing_request_binding(
    state: &DecodedStoreState,
    candidate: &CommitCandidateInput<'_>,
    trace: &mut TransactionTrace,
) -> Result<Option<CommitOutcome>, StoreError> {
    let Some(binding) = state.request_bindings.get(&candidate.request_id) else {
        return Ok(None);
    };

    let StagedCandidateInput::Staged(staged) = candidate.staged_candidate else {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: "retry lacked immutable staged bytes matching originally committed subject"
                .to_owned(),
        });
    };

    let Some(dec_entry) = state.decisions.get(&binding.decision_id) else {
        return Err(StoreError::CorruptedRecord {
            path: Path::new("<request-bindings>").to_path_buf(),
            detail: format!("bound decision {} missing", binding.decision_id),
        });
    };
    let Some(intent) = state.delivery_intents.get(&binding.delivery_intent_id) else {
        return Err(StoreError::CorruptedRecord {
            path: Path::new("<request-bindings>").to_path_buf(),
            detail: format!(
                "bound delivery intent {} missing",
                binding.delivery_intent_id
            ),
        });
    };

    verify_retry_subject_matches(binding, intent, candidate, staged)?;

    let live_authorizer = ReleaseAuthorizer::new(state.policy_registry.clone());
    let reauth = live_authorizer.authorize(candidate.auth_request);

    push_trace(
        trace,
        trace.attempts,
        CommitStatement::VerifySnapshotAndRecheck,
        "identical request_id retry matched existing committed Allow; rechecked live authority",
    );
    "reused_existing".clone_into(&mut trace.outcome_label);

    Ok(Some(CommitOutcome::ReusedExistingAllow {
        generation: state.generation,
        decision: dec_entry.decision.clone(),
        delivery_intent: intent.clone(),
        current_authorization_verdict: reauth.verdict(),
        trace: trace.clone(),
    }))
}

fn verify_retry_subject_matches(
    binding: &CommittedRequestBinding,
    intent: &DeliveryIntentRecord,
    candidate: &CommitCandidateInput<'_>,
    staged: &StagedPublicationCandidate,
) -> Result<(), StoreError> {
    let actual_sha = sha256_hex(staged.staged_bytes());
    if actual_sha != binding.final_byte_digest
        || staged.staged_bytes().len() != binding.final_byte_len
    {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: "staged byte digest or length disagreed with committed request subject"
                .to_owned(),
        });
    }
    if staged.candidate_digest() != binding.staged_candidate_digest {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: format!(
                "staged candidate digest {:?} disagreed with committed digest {:?}",
                staged.candidate_digest(),
                binding.staged_candidate_digest
            ),
        });
    }
    if candidate.auth_request.policy_id != binding.policy_id {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: format!(
                "policy_id {:?} disagreed with committed policy_id {:?}",
                candidate.auth_request.policy_id, binding.policy_id
            ),
        });
    }
    if candidate.auth_request.policy_revision != binding.policy_revision {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: format!(
                "policy_revision {} disagreed with committed policy_revision {}",
                candidate.auth_request.policy_revision, binding.policy_revision
            ),
        });
    }
    if candidate.auth_request.mode != intent.release_mode() {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: format!(
                "release_mode {:?} disagreed with committed release_mode {:?}",
                candidate.auth_request.mode,
                intent.release_mode()
            ),
        });
    }
    if candidate.auth_request.destination != binding.destination {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: format!(
                "destination {:?} disagreed with committed destination {:?}",
                candidate.auth_request.destination, binding.destination
            ),
        });
    }
    if candidate.auth_request.audience != binding.audience {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: format!(
                "audience {:?} disagreed with committed audience {:?}",
                candidate.auth_request.audience, binding.audience
            ),
        });
    }
    if candidate.auth_request.purpose != binding.purpose {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: "purpose disagreed with committed request subject".to_owned(),
        });
    }
    if candidate.auth_request.principal != binding.principal {
        return Err(StoreError::RequestIdSubjectConflict {
            request_id: candidate.request_id.clone(),
            detail: "principal disagreed with committed request subject".to_owned(),
        });
    }
    Ok(())
}

fn compute_applicable_write_domains(
    mode: ReleaseMode,
    candidate_composition_domain: &str,
    snapshot: &ProtectedHistorySnapshot,
    index: &OverlapIndex,
    ledger: &ProtectedHistoryLedger,
) -> BTreeSet<String> {
    let bound_domains = snapshot.descriptor().applicable_domain_heads();
    match mode {
        ReleaseMode::PublicMaterial => bound_domains.keys().cloned().collect(),
        ReleaseMode::FullDisclosure | ReleaseMode::RestrictedAggregate => {
            let resolved = snapshot.descriptor().resolved_audiences();
            let mut domains = BTreeSet::new();
            domains.insert(candidate_composition_domain.to_owned());
            for rec in index.audiences().values() {
                let in_closure =
                    resolved.contains(&rec.audience_id) || !rec.aliases.is_disjoint(resolved);
                if in_closure {
                    for dom in &rec.composition_domains {
                        if !index.public_domains().contains(dom) && ledger.partition(dom).is_some()
                        {
                            domains.insert(dom.clone());
                        }
                    }
                }
            }
            domains
        }
    }
}

fn build_domain_exposure_and_witness(
    domain_id: &str,
    state: &DecodedStoreState,
    decision: &ReleaseDecision,
    staged_subject: &super::super::decision::StagedSubjectBinding,
    candidate: &CommitCandidateInput<'_>,
    release_summary: Option<&super::super::classifier::PriorReleaseSummary>,
) -> Result<(PriorExposureRecord, Option<PriorExposureWitness>), StoreError> {
    let part = state
        .ledger
        .partition(domain_id)
        .ok_or_else(|| StoreError::CorruptedRecord {
            path: Path::new("<ledger>").to_path_buf(),
            detail: format!("missing ledger partition for domain {domain_id:?}"),
        })?;
    let next_seq =
        part.claimed_head_sequence()
            .checked_add(1)
            .ok_or_else(|| StoreError::CorruptedRecord {
                path: Path::new("<ledger>").to_path_buf(),
                detail: format!("domain {domain_id:?} sequence overflowed u64"),
            })?;
    let dec_short = short_hex(decision.decision_digest(), 24);
    let exposure_id = format!("exp.{dec_short}.{domain_id}");

    let (kind, witness_avail, maybe_witness) = match decision.release_mode() {
        ReleaseMode::RestrictedAggregate => {
            let comp =
                candidate
                    .restricted_composition
                    .ok_or_else(|| StoreError::CorruptedRecord {
                        path: Path::new("<restricted>").to_path_buf(),
                        detail: "Allow RestrictedAggregate missing restricted_composition"
                            .to_owned(),
                    })?;
            let mut cells = Vec::with_capacity(comp.candidate_cells.len());
            let mut seen_cell_digests: BTreeMap<&str, &str> = BTreeMap::new();
            for component in &comp.candidate_cells {
                if let CandidateCellPayload::Checked(cell) = &component.payload {
                    if seen_cell_digests
                        .get(cell.cell_id())
                        .is_some_and(|&digest| digest == cell.map_digest())
                    {
                        continue;
                    }
                    seen_cell_digests
                        .entry(cell.cell_id())
                        .or_insert(cell.map_digest());
                    cells.push((**cell).clone());
                }
            }
            let witness_id = format!("wit.{dec_short}.{domain_id}");
            let wit = PriorExposureWitness::new(
                witness_id.clone(),
                exposure_id.clone(),
                PriorExposureModeling::RestrictedCells {
                    cells,
                    known_units: comp.additional_known_units.clone(),
                },
            )?;
            let digest = wit.witness_digest().to_owned();
            (
                ExposureKind::RestrictedAggregate {
                    membership_witness_id: witness_id,
                },
                WitnessAvailability::Present {
                    witness_digest: digest,
                },
                Some(wit),
            )
        }
        ReleaseMode::PublicMaterial => {
            let (avail, maybe_wit) = build_optional_non_restricted_witness(
                dec_short,
                domain_id,
                &exposure_id,
                candidate.non_restricted_witness.clone(),
            )?;
            (ExposureKind::PublicDisclosure, avail, maybe_wit)
        }
        ReleaseMode::FullDisclosure => {
            let (avail, maybe_wit) = build_optional_non_restricted_witness(
                dec_short,
                domain_id,
                &exposure_id,
                candidate.non_restricted_witness.clone(),
            )?;
            (ExposureKind::FullDisclosure, avail, maybe_wit)
        }
    };

    let exposure = PriorExposureRecord {
        exposure_id,
        domain_id: domain_id.to_owned(),
        sequence: next_seq,
        decision_id: decision.decision_digest().to_owned(),
        audience_id: decision.audience().to_owned(),
        policy_id: decision.policy_id().to_owned(),
        policy_revision: decision.policy_revision(),
        mode: decision.release_mode(),
        kind,
        artifact_name: candidate.artifact_name.clone(),
        byte_digest: staged_subject.final_byte_digest.clone(),
        witness: witness_avail,
        release_summary: release_summary.cloned(),
    };
    Ok((exposure, maybe_witness))
}

fn build_optional_non_restricted_witness(
    dec_short: &str,
    domain_id: &str,
    exposure_id: &str,
    modeling: Option<PriorExposureModeling>,
) -> Result<(WitnessAvailability, Option<PriorExposureWitness>), StoreError> {
    let Some(modeling) = modeling else {
        return Ok((WitnessAvailability::NotRequired, None));
    };
    let wit_id = format!("wit.{dec_short}.{domain_id}");
    let wit = PriorExposureWitness::new(wit_id, exposure_id.to_owned(), modeling)?;
    let digest = wit.witness_digest().to_owned();
    Ok((
        WitnessAvailability::Present {
            witness_digest: digest,
        },
        Some(wit),
    ))
}

fn build_delivery_intent(
    committed_generation: u64,
    decision: &ReleaseDecision,
    policy_digest: &str,
    staged_subject: &super::super::decision::StagedSubjectBinding,
    applicable_domains: BTreeSet<String>,
    exposure_ids: BTreeSet<String>,
) -> Result<DeliveryIntentRecord, StoreError> {
    let intent_id = format!("intent.{}", short_hex(decision.decision_digest(), 32));
    let mut record = DeliveryIntentRecord {
        intent_id,
        intent_digest: String::new(),
        committed_generation,
        request_id: decision.request_id().to_owned(),
        decision_id: decision.decision_digest().to_owned(),
        principal: decision.principal().to_owned(),
        destination: decision.destination().to_owned(),
        audience: decision.audience().to_owned(),
        purpose: decision.purpose().to_owned(),
        policy_id: decision.policy_id().to_owned(),
        policy_revision: decision.policy_revision(),
        policy_digest: policy_digest.to_owned(),
        release_mode: decision.release_mode(),
        staged_candidate_digest: staged_subject.staged_candidate_digest.clone(),
        final_byte_digest: staged_subject.final_byte_digest.clone(),
        final_byte_len: staged_subject.final_byte_len,
        artifact_digest: staged_subject.artifact_digest.clone(),
        distribution_digest: staged_subject.distribution_digest.clone(),
        carrier_kind: staged_subject.carrier_kind,
        applicable_domains,
        exposure_ids,
        state: DeliveryIntentState::Pending,
    };
    record.intent_digest = record.compute_digest()?;
    Ok(record)
}

fn stage_immutable_blob(
    tmp_path: &Path,
    dest_path: &Path,
    bytes: &[u8],
    expected_sha256: &str,
    limits: StoreLimits,
) -> Result<(), StoreError> {
    let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if byte_len > limits.max_blob_bytes {
        return Err(StoreError::SizeLimitExceeded {
            path: dest_path.to_path_buf(),
            observed_bytes: byte_len,
            max_bytes: limits.max_blob_bytes,
        });
    }
    let actual_sha = sha256_hex(bytes);
    if actual_sha != expected_sha256 {
        return Err(StoreError::CorruptedRecord {
            path: dest_path.to_path_buf(),
            detail: format!("staged blob sha256 {actual_sha} disagreed with {expected_sha256}"),
        });
    }
    if dest_path.exists() {
        let existing = read_bounded_file(dest_path, limits.max_blob_bytes)?;
        if sha256_hex(&existing) == expected_sha256 && existing.len() == bytes.len() {
            if let Some(parent) = dest_path.parent() {
                sync_directory(parent)?;
            }
            return Ok(());
        }
        return Err(StoreError::CorruptedRecord {
            path: dest_path.to_path_buf(),
            detail: "existing content-addressed blob failed digest verification".to_owned(),
        });
    }
    write_file_synced(tmp_path, bytes)?;
    fs::rename(tmp_path, dest_path).map_err(|source| StoreError::Io {
        operation: "publish_blob",
        path: dest_path.to_path_buf(),
        source,
    })?;
    if let Some(parent) = dest_path.parent() {
        sync_directory(parent)?;
    }
    Ok(())
}

fn build_store_snapshot(head: HeadPayload, state: DecodedStoreState) -> StoreSnapshot {
    StoreSnapshot {
        store_id: state.store_id,
        generation: state.generation,
        state_digest: head.state_digest,
        tx_digest: head.tx_digest,
        publication_enabled: state.publication_enabled,
        policy_generation: state.policy_generation,
        policy_registry_digest: state.policy_registry_digest,
        policy_registry: state.policy_registry,
        overlap_index: state.overlap_index,
        ledger: state.ledger,
        witness_store: state.witness_store,
        decisions: state.decisions,
        delivery_intents: state.delivery_intents,
        delivery_attempts: state.delivery_attempts,
        request_bindings: state.request_bindings,
    }
}

fn read_committed_blob_from_state(
    root: &Path,
    limits: StoreLimits,
    state: &DecodedStoreState,
    intent_id: &str,
) -> Result<Vec<u8>, StoreError> {
    let Some(intent) = state.delivery_intents.get(intent_id) else {
        return Err(StoreError::UnknownDeliveryIntent {
            intent_id: intent_id.to_owned(),
        });
    };
    let blob_path = root
        .join("blobs")
        .join(format!("{}.blob", intent.final_byte_digest()));
    let bytes = read_bounded_file(&blob_path, limits.max_blob_bytes)?;
    let actual_sha = sha256_hex(&bytes);
    if bytes.len() != intent.final_byte_len() || actual_sha != intent.final_byte_digest() {
        return Err(StoreError::CorruptedRecord {
            path: blob_path,
            detail: format!(
                "committed blob mismatch: expected len={} sha={}, got len={} sha={actual_sha}",
                intent.final_byte_len(),
                intent.final_byte_digest(),
                bytes.len()
            ),
        });
    }
    Ok(bytes)
}

fn scan_uncommitted_trailing_commits(
    root: &Path,
    head: &HeadPayload,
    limits: StoreLimits,
) -> Result<Vec<UncommittedTrailingCommit>, StoreError> {
    let tx_dir = root.join("tx");
    let mut trailing = Vec::new();
    for name in list_sorted_filenames(&tx_dir)? {
        let Some(inner) = name
            .strip_prefix("gen-")
            .and_then(|s| s.strip_suffix(".tx"))
        else {
            continue;
        };
        let Ok(gen_num) = inner.parse::<u64>() else {
            continue;
        };
        if gen_num <= head.generation {
            continue;
        }
        let path = tx_dir.join(&name);
        let filename = format!("tx/{name}");
        match read_bounded_file(&path, limits.max_record_bytes)
            .and_then(|bytes| decode_envelope::<TxPayload>(&path, &bytes, STORE_TX_DOMAIN))
        {
            Ok((tx, _digest)) if tx.store_id == head.store_id && tx.generation == gen_num => {
                trailing.push(UncommittedTrailingCommit {
                    generation: gen_num,
                    filename,
                    valid_envelope: true,
                    operation: Some(tx.operation),
                    request_id: tx.request_id,
                    decision_id: tx.decision_id,
                    delivery_intent_id: tx.delivery_intent_id,
                });
            }
            Err(
                err @ (StoreError::InsecurePermissions { .. }
                | StoreError::DisallowedFileType { .. }),
            ) => return Err(err),
            Ok(_) | Err(_) => trailing.push(UncommittedTrailingCommit {
                generation: gen_num,
                filename,
                valid_envelope: false,
                operation: None,
                request_id: None,
                decision_id: None,
                delivery_intent_id: None,
            }),
        }
    }
    Ok(trailing)
}

fn apply_delivery_transition_in_state(
    state: &mut DecodedStoreState,
    intent_id: &str,
    next_state: DeliveryIntentState,
    attempt: DeliveryAttemptRecord,
) -> Result<DeliveryIntentRecord, StoreError> {
    let existing_attempts = state
        .delivery_attempts
        .get(intent_id)
        .map_or(&[][..], Vec::as_slice);
    let Some(intent) = state.delivery_intents.get(intent_id) else {
        return Err(StoreError::UnknownDeliveryIntent {
            intent_id: intent_id.to_owned(),
        });
    };

    // 1. Compare-and-swap on live intent state + transition matrix + target numeric invariants.
    if attempt.state_before != intent.state || !is_valid_intent_transition(intent, &next_state) {
        return Err(StoreError::InvalidIntentTransition {
            intent_id: intent_id.to_owned(),
            from: intent.state.clone(),
            to: next_state,
        });
    }

    // 2. AmbiguousCommit may exit ONLY via ReconciledAmbiguousCommit.
    let from_ambiguous = matches!(intent.state, DeliveryIntentState::AmbiguousCommit { .. });
    if from_ambiguous && attempt.kind != DeliveryAttemptKind::ReconciledAmbiguousCommit {
        return Err(StoreError::InvalidIntentTransition {
            intent_id: intent_id.to_owned(),
            from: intent.state.clone(),
            to: next_state,
        });
    }
    if !from_ambiguous && attempt.kind == DeliveryAttemptKind::ReconciledAmbiguousCommit {
        return Err(StoreError::InvalidIntentTransition {
            intent_id: intent_id.to_owned(),
            from: intent.state.clone(),
            to: next_state,
        });
    }

    // 3. Validate attempt record identity, attempt_number, bytes_written, and state_after match.
    if attempt.state_after != next_state {
        return Err(StoreError::InvalidDeliveryAttempt {
            intent_id: intent_id.to_owned(),
            detail: "attempt.state_after disagreed with next_state".to_owned(),
        });
    }
    if let Err(detail) = validate_delivery_attempt_record(intent, &attempt) {
        return Err(StoreError::InvalidDeliveryAttempt {
            intent_id: intent_id.to_owned(),
            detail,
        });
    }

    // 4. Enforce kind-specific transition and monotonic attempt_number invariants.
    let highest_prior = highest_transfer_attempt_for_intent(intent, existing_attempts);
    let transition_allowed =
        is_attempt_kind_transition_consistent(&intent.state, &next_state, &attempt, highest_prior);
    if !transition_allowed {
        return Err(StoreError::InvalidIntentTransition {
            intent_id: intent_id.to_owned(),
            from: intent.state.clone(),
            to: next_state,
        });
    }

    let Some(intent_mut) = state.delivery_intents.get_mut(intent_id) else {
        return Err(StoreError::UnknownDeliveryIntent {
            intent_id: intent_id.to_owned(),
        });
    };
    intent_mut.state = next_state;
    let updated = intent_mut.clone();
    state
        .delivery_attempts
        .entry(intent_id.to_owned())
        .or_default()
        .push(attempt);
    Ok(updated)
}

fn is_attempt_kind_transition_consistent(
    current_state: &DeliveryIntentState,
    next_state: &DeliveryIntentState,
    attempt: &DeliveryAttemptRecord,
    highest_prior: u64,
) -> bool {
    match attempt.kind {
        DeliveryAttemptKind::Started => {
            let Some(expected_next) = highest_prior.checked_add(1) else {
                return false;
            };
            let in_progress_resume_ok = match current_state {
                DeliveryIntentState::InProgress { attempt_count, .. } => {
                    attempt_count.checked_add(1) == Some(attempt.attempt_number)
                }
                DeliveryIntentState::Pending
                | DeliveryIntentState::BlockedOnReauthorization { .. } => true,
                DeliveryIntentState::AmbiguousCommit { .. }
                | DeliveryIntentState::Delivered { .. } => false,
            };
            in_progress_resume_ok
                && attempt.attempt_number == expected_next
                && matches!(
                    next_state,
                    DeliveryIntentState::InProgress {
                        attempt_count,
                        bytes_written: 0,
                    } if *attempt_count == expected_next
                )
        }
        DeliveryAttemptKind::PartialTransfer | DeliveryAttemptKind::AmbiguousSinkOutcome => {
            matches!(
                (current_state, next_state),
                (
                    DeliveryIntentState::InProgress {
                        attempt_count: prior_attempt,
                        ..
                    },
                    DeliveryIntentState::InProgress {
                        attempt_count: next_attempt,
                        bytes_written,
                    },
                ) if *prior_attempt == attempt.attempt_number
                    && *next_attempt == attempt.attempt_number
                    && *bytes_written == attempt.bytes_written_this_attempt
            )
        }
        DeliveryAttemptKind::Delivered => {
            let prior_ok = match current_state {
                DeliveryIntentState::InProgress { attempt_count, .. } => {
                    *attempt_count == attempt.attempt_number
                }
                DeliveryIntentState::Pending => {
                    highest_prior.checked_add(1) == Some(attempt.attempt_number)
                }
                DeliveryIntentState::BlockedOnReauthorization { .. }
                | DeliveryIntentState::AmbiguousCommit { .. }
                | DeliveryIntentState::Delivered { .. } => false,
            };
            prior_ok
                && matches!(
                    next_state,
                    DeliveryIntentState::Delivered {
                        attempt_count,
                        bytes_delivered,
                    } if *attempt_count == attempt.attempt_number
                        && *bytes_delivered == attempt.bytes_written_this_attempt
                )
        }
        DeliveryAttemptKind::BlockedOnReauthorization => {
            matches!(
                next_state,
                DeliveryIntentState::BlockedOnReauthorization { .. }
            )
        }
        DeliveryAttemptKind::FlaggedAmbiguousCommit => {
            matches!(next_state, DeliveryIntentState::AmbiguousCommit { .. })
        }
        DeliveryAttemptKind::BlockedAmbiguousCommit => false,
        DeliveryAttemptKind::ReconciledAmbiguousCommit => match next_state {
            DeliveryIntentState::Pending
            | DeliveryIntentState::BlockedOnReauthorization { .. }
            | DeliveryIntentState::AmbiguousCommit { .. } => true,
            DeliveryIntentState::Delivered { attempt_count, .. } => {
                *attempt_count >= highest_prior.max(1)
            }
            DeliveryIntentState::InProgress { .. } => false,
        },
    }
}

fn apply_delivery_audit_event_in_state(
    state: &mut DecodedStoreState,
    intent_id: &str,
    attempt: DeliveryAttemptRecord,
) -> Result<DeliveryIntentRecord, StoreError> {
    let Some(intent) = state.delivery_intents.get(intent_id) else {
        return Err(StoreError::UnknownDeliveryIntent {
            intent_id: intent_id.to_owned(),
        });
    };
    if attempt.state_before != intent.state || attempt.state_after != intent.state {
        return Err(StoreError::InvalidIntentTransition {
            intent_id: intent_id.to_owned(),
            from: intent.state.clone(),
            to: attempt.state_after,
        });
    }
    if let Err(detail) = validate_delivery_attempt_record(intent, &attempt) {
        return Err(StoreError::InvalidDeliveryAttempt {
            intent_id: intent_id.to_owned(),
            detail,
        });
    }
    if attempt.kind != DeliveryAttemptKind::BlockedAmbiguousCommit {
        return Err(StoreError::InvalidDeliveryAttempt {
            intent_id: intent_id.to_owned(),
            detail: format!(
                "record_delivery_audit_event only accepts BlockedAmbiguousCommit, observed {:?}",
                attempt.kind
            ),
        });
    }
    if !matches!(intent.state, DeliveryIntentState::AmbiguousCommit { .. }) {
        return Err(StoreError::InvalidDeliveryAttempt {
            intent_id: intent_id.to_owned(),
            detail: format!(
                "BlockedAmbiguousCommit audit event requires AmbiguousCommit state, observed {:?}",
                intent.state
            ),
        });
    }
    let current = intent.clone();
    state
        .delivery_attempts
        .entry(intent_id.to_owned())
        .or_default()
        .push(attempt);
    Ok(current)
}

fn is_valid_intent_transition(intent: &DeliveryIntentRecord, to: &DeliveryIntentState) -> bool {
    if validate_delivery_intent_state(intent, to).is_err() {
        return false;
    }
    match (&intent.state, to) {
        (
            DeliveryIntentState::InProgress {
                attempt_count: prev_attempts,
                bytes_written: prev_bytes,
            },
            DeliveryIntentState::InProgress {
                attempt_count: next_attempts,
                bytes_written: next_bytes,
            },
        ) => {
            *next_attempts > *prev_attempts
                || (*next_attempts == *prev_attempts && *next_bytes >= *prev_bytes)
        }
        (
            DeliveryIntentState::InProgress {
                attempt_count: prev_attempts,
                ..
            },
            DeliveryIntentState::Delivered {
                attempt_count: next_attempts,
                ..
            },
        ) => *next_attempts >= *prev_attempts,
        (
            DeliveryIntentState::Pending,
            DeliveryIntentState::InProgress { .. }
            | DeliveryIntentState::Delivered { .. }
            | DeliveryIntentState::BlockedOnReauthorization { .. }
            | DeliveryIntentState::AmbiguousCommit { .. },
        )
        | (
            DeliveryIntentState::InProgress { .. },
            DeliveryIntentState::Pending
            | DeliveryIntentState::BlockedOnReauthorization { .. }
            | DeliveryIntentState::AmbiguousCommit { .. },
        )
        | (
            DeliveryIntentState::BlockedOnReauthorization { .. },
            DeliveryIntentState::Pending
            | DeliveryIntentState::InProgress { .. }
            | DeliveryIntentState::BlockedOnReauthorization { .. }
            | DeliveryIntentState::AmbiguousCommit { .. },
        )
        | (
            DeliveryIntentState::AmbiguousCommit { .. },
            DeliveryIntentState::Pending
            | DeliveryIntentState::BlockedOnReauthorization { .. }
            | DeliveryIntentState::AmbiguousCommit { .. }
            | DeliveryIntentState::Delivered { .. },
        ) => true,
        _ => false,
    }
}

fn check_fault(
    plan: &FaultPlan,
    statement: CommitStatement,
    timing: FaultTiming,
) -> Result<(), StoreError> {
    if plan.matches(statement, timing) {
        return Err(StoreError::InjectedFault {
            statement,
            crash_point_id: statement.crash_point_id(),
            detail: format!("deterministic fault injected ({timing:?} {statement:?})"),
        });
    }
    Ok(())
}

fn push_trace(
    trace: &mut TransactionTrace,
    attempt: u32,
    statement: CommitStatement,
    detail: &str,
) {
    trace.steps.push(TraceStep {
        attempt,
        statement,
        crash_point_id: statement.crash_point_id().to_owned(),
        detail: detail.to_owned(),
    });
}

fn short_hex(digest: &str, max_len: usize) -> &str {
    digest.get(..max_len).unwrap_or(digest)
}

fn validate_store_id(field: &'static str, value: &str) -> Result<(), StoreError> {
    if value.trim().is_empty() || value.as_bytes().contains(&0) {
        return Err(StoreError::InvalidIdentifier {
            field,
            detail: "must be non-empty without NUL bytes".to_owned(),
        });
    }
    Ok(())
}
