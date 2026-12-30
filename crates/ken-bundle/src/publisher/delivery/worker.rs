//! Publisher delivery worker orchestrating request identity binding, live pre-handoff
//! reauthorization, committed byte verification, interrupted transfer recovery, and
//! ambiguous-commit reconciliation (`RFC 12` §5–§6, `DC07`, `U10`).

use std::path::Path;

use crate::v2::sha256_hex;

use super::super::authority::{
    PublicReleaseStatus, RELEASE_BLOCKED_CODE, ReleaseAuthDecision, ReleaseVerdict,
};
use super::super::decision::StagedCandidateInput;
use super::super::store::{
    CommitCandidateInput, CommitOutcome, CommittedDecisionEntry, DeliveryAttemptKind,
    DeliveryAttemptRecord, DeliveryIntentRecord, DeliveryIntentState, FaultPlan, PublisherStore,
    RecoveryReport, StoreSnapshot,
};
use super::error::{DeliveryError, ReauthorizationBlockReason, SubjectMismatchKind};
use super::records::{
    AmbiguousCommitResolution, CommitAndDeliverOutcome, DeliveryHandoffOutcome, DeliveryStateTrace,
    DeliveryTraceStep, ExpectedDeliverySubject, HandoffRequest, ReconciledIntentClassification,
    ReconciledIntentEntry, ReconciliationReport,
};
use super::sink::{DeliverySink, SinkDeliveryRequest, SinkWriteOutcome};

/// Publisher delivery worker backed by a durable [`PublisherStore`] (`RFC 12` §5, `DC07`, `U10`).
///
/// Keeps zero authoritative delivery state in process memory: every handoff and restart
/// reconciliation reloads and verifies durable state directly from the protected store.
#[derive(Debug, Clone)]
pub struct PublisherDeliveryWorker {
    store: PublisherStore,
}

impl PublisherDeliveryWorker {
    /// Creates a delivery worker attached to an already-open [`PublisherStore`].
    #[must_use]
    pub const fn new(store: PublisherStore) -> Self {
        Self { store }
    }

    /// Borrows the underlying protected [`PublisherStore`].
    #[must_use]
    pub const fn store(&self) -> &PublisherStore {
        &self.store
    }

    /// Reopens a protected publisher store after restart, verifies full integrity,
    /// cleans aborted ephemeral staging files, inspects uncommitted trailing commits,
    /// and classifies every persisted delivery intent without discarding any exposure.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] if store recovery or integrity verification fails.
    pub fn open_and_reconcile(
        root: impl AsRef<Path>,
    ) -> Result<(Self, ReconciliationReport), DeliveryError> {
        let (store, store_recovery) = PublisherStore::open_and_recover(root)?;
        let worker = Self { store };
        let report = worker.build_reconciliation_report(store_recovery)?;
        Ok((worker, report))
    }

    /// Reconciles and classifies all persisted delivery intents on the currently open store
    /// without discarding any exposure record.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] if integrity verification or snapshot loading fails.
    pub fn reconcile_pending_deliveries(&self) -> Result<ReconciliationReport, DeliveryError> {
        let store_recovery = self.store.verify_integrity()?;
        self.build_reconciliation_report(store_recovery)
    }

    /// Evaluates and commits (or reuses an identical committed `Allow`) `candidate`, then
    /// executes reauthorized byte handoff to `sink` if committed.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] on commit failure, subject conflict, sink destination
    /// mismatch, or storage corruption.
    pub fn commit_and_deliver<S: DeliverySink>(
        &self,
        candidate: &CommitCandidateInput<'_>,
        sink: &mut S,
    ) -> Result<CommitAndDeliverOutcome, DeliveryError> {
        self.commit_with_faults_and_deliver(candidate, &FaultPlan::none(), sink)
    }

    /// Like [`Self::commit_and_deliver`], with an explicit [`FaultPlan`] on the commit phase
    /// for deterministic pre-commit / post-commit interruption testing.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] on injected commit fault, subject conflict, or storage error.
    pub fn commit_with_faults_and_deliver<S: DeliverySink>(
        &self,
        candidate: &CommitCandidateInput<'_>,
        fault_plan: &FaultPlan,
        sink: &mut S,
    ) -> Result<CommitAndDeliverOutcome, DeliveryError> {
        let commit = self
            .store
            .evaluate_and_commit_with_faults(candidate, fault_plan)?;
        match commit {
            CommitOutcome::CommittedRefusal { .. } | CommitOutcome::Conflict { .. } => {
                Ok(CommitAndDeliverOutcome::CommitRefused {
                    commit: Box::new(commit),
                })
            }
            CommitOutcome::CommittedAllow { .. } | CommitOutcome::ReusedExistingAllow { .. } => {
                let expected_subject = match candidate.staged_candidate {
                    StagedCandidateInput::Staged(staged) => ExpectedDeliverySubject {
                        staged_bytes: Some(staged.staged_bytes()),
                        staged_candidate_digest: Some(staged.candidate_digest()),
                        expected_final_byte_digest: Some(staged.final_file_sha256()),
                        expected_final_byte_len: Some(staged.final_byte_len()),
                    },
                    StagedCandidateInput::Blocked(_) | StagedCandidateInput::NotReached => {
                        ExpectedDeliverySubject::default()
                    }
                };
                let handoff = self.deliver_request(
                    &HandoffRequest {
                        request_id: candidate.request_id.clone(),
                        auth_request: candidate.auth_request,
                        expected_subject,
                        recorded_at_epoch_secs: candidate.recorded_at_epoch_secs,
                    },
                    sink,
                )?;
                Ok(CommitAndDeliverOutcome::CommittedAndHandled {
                    commit: Box::new(commit),
                    handoff: Box::new(handoff),
                })
            }
        }
    }

    /// Delivers (or retries) the committed immutable bytes bound to `handoff.request_id`
    /// after verifying request identity, intent state, live authority, and exact byte identity.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] if `request_id` is unknown, subject/destination/bytes
    /// conflict, sink destination mismatches, or committed blob verification fails.
    pub fn deliver_request<S: DeliverySink>(
        &self,
        handoff: &HandoffRequest<'_>,
        sink: &mut S,
    ) -> Result<DeliveryHandoffOutcome, DeliveryError> {
        let _ = self.store.verify_integrity()?;
        let snapshot = self.store.read_snapshot()?;
        let (intent, decision_entry) = lookup_committed_intent(&snapshot, &handoff.request_id)?;
        let reauth = snapshot.authorizer().authorize(handoff.auth_request);

        verify_request_identity_and_subject(&intent, decision_entry, handoff, &reauth)?;
        verify_sink_destination(&intent, sink.destination_id())?;

        let mut trace = init_trace(&intent);
        push_trace(
            &mut trace,
            "verify_request_identity",
            intent.state(),
            intent.state(),
            0,
            "verified request id, destination, audience, subject digest, and sink binding",
        );

        if let Some(early) = self.handle_non_transferable_state(
            &intent,
            &reauth,
            handoff.recorded_at_epoch_secs,
            &mut trace,
        )? {
            return Ok(early);
        }

        if let Some(blocked) = self.enforce_live_reauthorization(
            &snapshot,
            &intent,
            &reauth,
            handoff.recorded_at_epoch_secs,
            &mut trace,
        )? {
            return Ok(blocked);
        }

        let committed_bytes =
            self.load_and_verify_committed_bytes(&intent, decision_entry, handoff, &mut trace)?;
        self.execute_sink_transfer(
            &snapshot,
            &intent,
            &committed_bytes,
            handoff.recorded_at_epoch_secs,
            sink,
            trace,
        )
    }

    /// Flags a committed delivery intent as [`DeliveryIntentState::AmbiguousCommit`]
    /// so all delivery and retry attempts block until explicit reconciliation resolves it.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] if `request_id` is unknown or the transition is invalid.
    pub fn mark_ambiguous_commit(
        &self,
        request_id: &str,
        detail: impl Into<String>,
        recorded_at_epoch_secs: i64,
    ) -> Result<DeliveryIntentRecord, DeliveryError> {
        let detail = detail.into();
        if detail.trim().is_empty() {
            return Err(DeliveryError::InvalidReconciliationResolution {
                intent_id: request_id.to_owned(),
                detail: "ambiguous commit detail must be non-empty".to_owned(),
            });
        }
        let snapshot = self.store.read_snapshot()?;
        let (intent, _) = lookup_committed_intent(&snapshot, request_id)?;
        let next_state = DeliveryIntentState::AmbiguousCommit {
            detail: detail.clone(),
        };
        let attempt = DeliveryAttemptRecord {
            intent_id: intent.intent_id().to_owned(),
            request_id: intent.request_id().to_owned(),
            attempt_number: 0,
            recorded_at_epoch_secs,
            destination: intent.destination().to_owned(),
            kind: DeliveryAttemptKind::FlaggedAmbiguousCommit,
            state_before: intent.state().clone(),
            state_after: next_state.clone(),
            bytes_written_this_attempt: 0,
            detail,
        };
        Ok(self
            .store
            .record_delivery_transition(intent.intent_id(), next_state, attempt)?)
    }

    /// Reconciles an intent in [`DeliveryIntentState::AmbiguousCommit`]
    /// after verifying full store integrity, never discarding committed exposure records.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] if `request_id` is unknown, the intent is not ambiguous,
    /// integrity fails, or the resolution parameters are invalid.
    pub fn reconcile_ambiguous_commit(
        &self,
        request_id: &str,
        resolution: AmbiguousCommitResolution,
        recorded_at_epoch_secs: i64,
    ) -> Result<DeliveryIntentRecord, DeliveryError> {
        let _ = self.store.verify_integrity()?;
        let snapshot = self.store.read_snapshot()?;
        let (intent, _) = lookup_committed_intent(&snapshot, request_id)?;
        if !matches!(intent.state(), DeliveryIntentState::AmbiguousCommit { .. }) {
            return Err(DeliveryError::IntentNotAmbiguous {
                intent_id: intent.intent_id().to_owned(),
                current_state: intent.state().clone(),
            });
        }

        let (next_state, detail) = build_reconciled_state(&intent, resolution)?;
        let attempt = DeliveryAttemptRecord {
            intent_id: intent.intent_id().to_owned(),
            request_id: intent.request_id().to_owned(),
            attempt_number: 0,
            recorded_at_epoch_secs,
            destination: intent.destination().to_owned(),
            kind: DeliveryAttemptKind::ReconciledAmbiguousCommit,
            state_before: intent.state().clone(),
            state_after: next_state.clone(),
            bytes_written_this_attempt: 0,
            detail,
        };
        Ok(self
            .store
            .record_delivery_transition(intent.intent_id(), next_state, attempt)?)
    }

    fn build_reconciliation_report(
        &self,
        store_recovery: RecoveryReport,
    ) -> Result<ReconciliationReport, DeliveryError> {
        let snapshot = self.store.read_snapshot()?;
        let uncommitted_trailing_commits = self.store.inspect_uncommitted_trailing_commits()?;
        let intents = snapshot
            .delivery_intents()
            .values()
            .map(|intent| ReconciledIntentEntry {
                intent_id: intent.intent_id().to_owned(),
                request_id: intent.request_id().to_owned(),
                decision_id: intent.decision_id().to_owned(),
                destination: intent.destination().to_owned(),
                audience: intent.audience().to_owned(),
                final_byte_digest: intent.final_byte_digest().to_owned(),
                final_byte_len: intent.final_byte_len(),
                exposure_ids: intent.exposure_ids().clone(),
                classification: classify_intent_state(intent.state()),
                recorded_attempt_count: snapshot.delivery_attempts_for(intent.intent_id()).len(),
            })
            .collect();

        Ok(ReconciliationReport {
            store_recovery,
            committed_generation: snapshot.generation(),
            publication_enabled: snapshot.publication_enabled(),
            total_exposure_count: snapshot.total_exposure_count(),
            intents,
            uncommitted_trailing_commits,
        })
    }

    fn handle_non_transferable_state(
        &self,
        intent: &DeliveryIntentRecord,
        reauth: &ReleaseAuthDecision,
        recorded_at_epoch_secs: i64,
        trace: &mut DeliveryStateTrace,
    ) -> Result<Option<DeliveryHandoffOutcome>, DeliveryError> {
        match intent.state() {
            DeliveryIntentState::Delivered { .. } => {
                push_trace(
                    trace,
                    "check_intent_state",
                    intent.state(),
                    intent.state(),
                    0,
                    "intent already in terminal Delivered state; zero extra bytes written",
                );
                "already_delivered".clone_into(&mut trace.outcome_label);
                Ok(Some(DeliveryHandoffOutcome::AlreadyDelivered {
                    intent: intent.clone(),
                    current_authorization_verdict: reauth.verdict(),
                    exposure_ids: intent.exposure_ids().clone(),
                    trace: trace.clone(),
                }))
            }
            DeliveryIntentState::AmbiguousCommit { detail } => {
                let audit = DeliveryAttemptRecord {
                    intent_id: intent.intent_id().to_owned(),
                    request_id: intent.request_id().to_owned(),
                    attempt_number: 0,
                    recorded_at_epoch_secs,
                    destination: intent.destination().to_owned(),
                    kind: DeliveryAttemptKind::BlockedAmbiguousCommit,
                    state_before: intent.state().clone(),
                    state_after: intent.state().clone(),
                    bytes_written_this_attempt: 0,
                    detail: format!("handoff blocked pending reconciliation: {detail}"),
                };
                let unchanged = self
                    .store
                    .record_delivery_audit_event(intent.intent_id(), audit)?;
                push_trace(
                    trace,
                    "check_intent_state",
                    intent.state(),
                    unchanged.state(),
                    0,
                    "blocked delivery because commit state is ambiguous; awaiting reconciliation",
                );
                "blocked_ambiguous_commit".clone_into(&mut trace.outcome_label);
                Ok(Some(DeliveryHandoffOutcome::BlockedAmbiguousCommit {
                    intent: unchanged,
                    detail: detail.clone(),
                    public_status: PublicReleaseStatus::Blocked {
                        code: RELEASE_BLOCKED_CODE,
                    },
                    exposure_ids: intent.exposure_ids().clone(),
                    trace: trace.clone(),
                }))
            }
            DeliveryIntentState::Pending
            | DeliveryIntentState::InProgress { .. }
            | DeliveryIntentState::BlockedOnReauthorization { .. } => Ok(None),
        }
    }

    fn enforce_live_reauthorization(
        &self,
        snapshot: &StoreSnapshot,
        intent: &DeliveryIntentRecord,
        reauth: &ReleaseAuthDecision,
        recorded_at_epoch_secs: i64,
        trace: &mut DeliveryStateTrace,
    ) -> Result<Option<DeliveryHandoffOutcome>, DeliveryError> {
        let maybe_block = if snapshot.publication_enabled() {
            match reauth.verdict() {
                ReleaseVerdict::Allow => None,
                ReleaseVerdict::Deny => Some((
                    ReauthorizationBlockReason::AuthorizationDenied {
                        reasons: reauth.deny_reasons().to_vec(),
                    },
                    format!("live reauthorization denied: {:?}", reauth.deny_reasons()),
                )),
                ReleaseVerdict::Review => Some((
                    ReauthorizationBlockReason::AuthorizationReviewRequired {
                        reasons: reauth.review_reasons().to_vec(),
                    },
                    format!(
                        "live reauthorization requires review: {:?}",
                        reauth.review_reasons()
                    ),
                )),
            }
        } else {
            Some((
                ReauthorizationBlockReason::PublicationDisabled,
                "publication is disabled (rollback) before handoff".to_owned(),
            ))
        };

        let Some((block_reason, reason_text)) = maybe_block else {
            push_trace(
                trace,
                "reauthorize_live",
                intent.state(),
                intent.state(),
                0,
                "live pre-handoff reauthorization returned Allow",
            );
            return Ok(None);
        };

        let next_state = DeliveryIntentState::BlockedOnReauthorization {
            reason: reason_text.clone(),
        };
        let attempt = DeliveryAttemptRecord {
            intent_id: intent.intent_id().to_owned(),
            request_id: intent.request_id().to_owned(),
            attempt_number: 0,
            recorded_at_epoch_secs,
            destination: intent.destination().to_owned(),
            kind: DeliveryAttemptKind::BlockedOnReauthorization,
            state_before: intent.state().clone(),
            state_after: next_state.clone(),
            bytes_written_this_attempt: 0,
            detail: reason_text,
        };
        let updated =
            self.store
                .record_delivery_transition(intent.intent_id(), next_state, attempt)?;
        push_trace(
            trace,
            "reauthorize_live",
            intent.state(),
            updated.state(),
            0,
            "live reauthorization blocked handoff; zero bytes written and exposures retained",
        );
        "blocked_reauthorization".clone_into(&mut trace.outcome_label);

        Ok(Some(DeliveryHandoffOutcome::BlockedReauthorization {
            intent: updated,
            block_reason,
            public_status: PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE,
            },
            exposure_ids: intent.exposure_ids().clone(),
            trace: trace.clone(),
        }))
    }

    fn load_and_verify_committed_bytes(
        &self,
        intent: &DeliveryIntentRecord,
        decision_entry: &CommittedDecisionEntry,
        handoff: &HandoffRequest<'_>,
        trace: &mut DeliveryStateTrace,
    ) -> Result<Vec<u8>, DeliveryError> {
        let bytes = self.store.read_committed_blob(intent.intent_id())?;
        let actual_sha = sha256_hex(&bytes);
        if bytes.len() != intent.final_byte_len()
            || actual_sha != intent.final_byte_digest()
            || !decision_entry.decision().verify_staged_bytes_match(&bytes)
        {
            return Err(DeliveryError::CommittedBytesIntegrityFailed {
                intent_id: intent.intent_id().to_owned(),
                expected_sha256: intent.final_byte_digest().to_owned(),
                expected_len: intent.final_byte_len(),
                detail: format!(
                    "recomputed len={} sha256={actual_sha} disagreed with committed decision",
                    bytes.len()
                ),
            });
        }
        if let Some(expected_bytes) = handoff.expected_subject.staged_bytes
            && expected_bytes != bytes.as_slice()
        {
            return Err(DeliveryError::SubjectConflict {
                request_id: handoff.request_id.clone(),
                kind: SubjectMismatchKind::StagedBytesMismatch,
                requires_new_evaluation: false,
                detail: "caller staged bytes disagreed byte-for-byte with committed blob"
                    .to_owned(),
            });
        }
        push_trace(
            trace,
            "verify_committed_bytes",
            intent.state(),
            intent.state(),
            0,
            &format!(
                "verified committed immutable bytes (len={}, sha256={})",
                bytes.len(),
                intent.final_byte_digest()
            ),
        );
        Ok(bytes)
    }

    fn execute_sink_transfer<S: DeliverySink>(
        &self,
        snapshot: &StoreSnapshot,
        intent: &DeliveryIntentRecord,
        committed_bytes: &[u8],
        recorded_at_epoch_secs: i64,
        sink: &mut S,
        mut trace: DeliveryStateTrace,
    ) -> Result<DeliveryHandoffOutcome, DeliveryError> {
        let next_attempt = highest_transfer_attempt(snapshot, intent).saturating_add(1);
        let in_progress_start = DeliveryIntentState::InProgress {
            attempt_count: next_attempt,
            bytes_written: 0,
        };
        let start_record = DeliveryAttemptRecord {
            intent_id: intent.intent_id().to_owned(),
            request_id: intent.request_id().to_owned(),
            attempt_number: next_attempt,
            recorded_at_epoch_secs,
            destination: intent.destination().to_owned(),
            kind: DeliveryAttemptKind::Started,
            state_before: intent.state().clone(),
            state_after: in_progress_start.clone(),
            bytes_written_this_attempt: 0,
            detail: format!("starting reauthorized handoff attempt {next_attempt}"),
        };
        let active_intent = self.store.record_delivery_transition(
            intent.intent_id(),
            in_progress_start,
            start_record,
        )?;
        push_trace(
            &mut trace,
            "begin_transfer",
            intent.state(),
            active_intent.state(),
            0,
            &format!("persisted InProgress before sink write (attempt {next_attempt})"),
        );

        let sink_req = SinkDeliveryRequest {
            intent_id: active_intent.intent_id(),
            request_id: active_intent.request_id(),
            destination: active_intent.destination(),
            attempt_number: next_attempt,
            final_byte_digest: active_intent.final_byte_digest(),
            bytes: committed_bytes,
        };
        let sink_outcome = sink.write_committed_bytes(&sink_req);
        let expected_len = u64::try_from(committed_bytes.len()).unwrap_or(u64::MAX);

        match sink_outcome {
            SinkWriteOutcome::Accepted { bytes_written } if bytes_written == expected_len => self
                .finalize_delivered_transfer(
                    &active_intent,
                    next_attempt,
                    bytes_written,
                    expected_len,
                    recorded_at_epoch_secs,
                    trace,
                ),
            SinkWriteOutcome::Accepted { bytes_written } => {
                let clamped = bytes_written.min(expected_len);
                let detail = format!(
                    "sink reported Accepted with mismatched byte count {bytes_written} (expected {expected_len}); treating as incomplete transfer"
                );
                self.finalize_interrupted_transfer(
                    &active_intent,
                    next_attempt,
                    clamped,
                    expected_len,
                    true,
                    detail,
                    recorded_at_epoch_secs,
                    trace,
                )
            }
            SinkWriteOutcome::PartialTransferInterrupted {
                bytes_written,
                detail,
            } => {
                let clamped = bytes_written.min(expected_len);
                self.finalize_interrupted_transfer(
                    &active_intent,
                    next_attempt,
                    clamped,
                    expected_len,
                    false,
                    detail,
                    recorded_at_epoch_secs,
                    trace,
                )
            }
            SinkWriteOutcome::TransportFailureUnknownReceipt {
                bytes_written,
                detail,
            } => {
                let clamped = bytes_written.min(expected_len);
                self.finalize_interrupted_transfer(
                    &active_intent,
                    next_attempt,
                    clamped,
                    expected_len,
                    true,
                    detail,
                    recorded_at_epoch_secs,
                    trace,
                )
            }
        }
    }

    fn finalize_delivered_transfer(
        &self,
        active_intent: &DeliveryIntentRecord,
        attempt_number: u64,
        bytes_written: u64,
        expected_len: u64,
        recorded_at_epoch_secs: i64,
        mut trace: DeliveryStateTrace,
    ) -> Result<DeliveryHandoffOutcome, DeliveryError> {
        let delivered_state = DeliveryIntentState::Delivered {
            attempt_count: attempt_number,
            bytes_delivered: bytes_written,
        };
        let finish_record = DeliveryAttemptRecord {
            intent_id: active_intent.intent_id().to_owned(),
            request_id: active_intent.request_id().to_owned(),
            attempt_number,
            recorded_at_epoch_secs,
            destination: active_intent.destination().to_owned(),
            kind: DeliveryAttemptKind::Delivered,
            state_before: active_intent.state().clone(),
            state_after: delivered_state.clone(),
            bytes_written_this_attempt: bytes_written,
            detail: format!(
                "sink accepted exact committed bytes ({bytes_written} bytes) on attempt {attempt_number}"
            ),
        };
        let final_intent = self.store.record_delivery_transition(
            active_intent.intent_id(),
            delivered_state,
            finish_record,
        )?;
        push_trace(
            &mut trace,
            "finalize_state",
            active_intent.state(),
            final_intent.state(),
            bytes_written,
            &format!("delivered {bytes_written}/{expected_len} committed bytes"),
        );
        "delivered".clone_into(&mut trace.outcome_label);

        Ok(DeliveryHandoffOutcome::Delivered {
            intent: final_intent,
            attempt_number,
            bytes_written_this_attempt: bytes_written,
            total_committed_bytes: expected_len,
            exposure_ids: active_intent.exposure_ids().clone(),
            trace,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "persists interrupted transfer progress and builds the deterministic trace"
    )]
    fn finalize_interrupted_transfer(
        &self,
        active_intent: &DeliveryIntentRecord,
        attempt_number: u64,
        bytes_written: u64,
        committed_byte_len: u64,
        receipt_unknown: bool,
        detail: String,
        recorded_at_epoch_secs: i64,
        mut trace: DeliveryStateTrace,
    ) -> Result<DeliveryHandoffOutcome, DeliveryError> {
        let interrupted_state = DeliveryIntentState::InProgress {
            attempt_count: attempt_number,
            bytes_written,
        };
        let attempt_kind = if receipt_unknown {
            DeliveryAttemptKind::AmbiguousSinkOutcome
        } else {
            DeliveryAttemptKind::PartialTransfer
        };
        let record = DeliveryAttemptRecord {
            intent_id: active_intent.intent_id().to_owned(),
            request_id: active_intent.request_id().to_owned(),
            attempt_number,
            recorded_at_epoch_secs,
            destination: active_intent.destination().to_owned(),
            kind: attempt_kind,
            state_before: active_intent.state().clone(),
            state_after: interrupted_state.clone(),
            bytes_written_this_attempt: bytes_written,
            detail: detail.clone(),
        };
        let updated = self.store.record_delivery_transition(
            active_intent.intent_id(),
            interrupted_state,
            record,
        )?;
        push_trace(
            &mut trace,
            "finalize_state",
            active_intent.state(),
            updated.state(),
            bytes_written,
            &format!(
                "transfer interrupted after {bytes_written}/{committed_byte_len} bytes (receipt_unknown={receipt_unknown}); exposures retained"
            ),
        );
        "interrupted_transfer".clone_into(&mut trace.outcome_label);

        Ok(DeliveryHandoffOutcome::InterruptedTransfer {
            intent: updated,
            attempt_number,
            bytes_written_this_attempt: bytes_written,
            committed_byte_len,
            receipt_unknown,
            detail,
            exposure_ids: active_intent.exposure_ids().clone(),
            trace,
        })
    }
}

fn lookup_committed_intent<'a>(
    snapshot: &'a StoreSnapshot,
    request_id: &str,
) -> Result<(DeliveryIntentRecord, &'a CommittedDecisionEntry), DeliveryError> {
    let Some(binding) = snapshot.request_binding(request_id) else {
        return Err(DeliveryError::UnknownRequestId {
            request_id: request_id.to_owned(),
        });
    };
    let Some(intent) = snapshot.delivery_intent(&binding.delivery_intent_id) else {
        return Err(DeliveryError::UnknownIntentId {
            intent_id: binding.delivery_intent_id.clone(),
        });
    };
    let Some(decision_entry) = snapshot.decision(&binding.decision_id) else {
        return Err(DeliveryError::CommittedBytesIntegrityFailed {
            intent_id: intent.intent_id().to_owned(),
            expected_sha256: intent.final_byte_digest().to_owned(),
            expected_len: intent.final_byte_len(),
            detail: format!("bound Allow decision {} missing", binding.decision_id),
        });
    };
    Ok((intent.clone(), decision_entry))
}

fn verify_request_identity_and_subject(
    intent: &DeliveryIntentRecord,
    decision_entry: &CommittedDecisionEntry,
    handoff: &HandoffRequest<'_>,
    reauth: &ReleaseAuthDecision,
) -> Result<(), DeliveryError> {
    let req = handoff.auth_request;
    if handoff.request_id != intent.request_id() {
        return Err(subject_conflict(
            &handoff.request_id,
            SubjectMismatchKind::RequestIdMismatch,
            false,
            format!(
                "request id {:?} disagreed with committed intent request id {:?}",
                handoff.request_id,
                intent.request_id()
            ),
        ));
    }
    if req.destination != intent.destination() {
        return Err(subject_conflict(
            &handoff.request_id,
            SubjectMismatchKind::DestinationMismatch,
            false,
            format!(
                "destination {:?} disagreed with committed destination {:?}",
                req.destination,
                intent.destination()
            ),
        ));
    }
    if req.audience != intent.audience() {
        return Err(subject_conflict(
            &handoff.request_id,
            SubjectMismatchKind::AudienceMismatch,
            true,
            format!(
                "audience {:?} disagreed with committed audience {:?}; retry for a new audience requires a fresh evaluation",
                req.audience,
                intent.audience()
            ),
        ));
    }
    if req.principal != intent.principal() {
        return Err(subject_conflict(
            &handoff.request_id,
            SubjectMismatchKind::PrincipalMismatch,
            false,
            format!(
                "principal {:?} disagreed with committed principal {:?}",
                req.principal,
                intent.principal()
            ),
        ));
    }
    if req.purpose != intent.purpose() {
        return Err(subject_conflict(
            &handoff.request_id,
            SubjectMismatchKind::PurposeMismatch,
            false,
            format!(
                "purpose {:?} disagreed with committed purpose {:?}",
                req.purpose,
                intent.purpose()
            ),
        ));
    }
    if req.policy_id != intent.policy_id() || req.policy_revision != intent.policy_revision() {
        return Err(subject_conflict(
            &handoff.request_id,
            SubjectMismatchKind::PolicyBindingMismatch,
            true,
            format!(
                "policy ({:?}, rev {}) disagreed with committed ({:?}, rev {})",
                req.policy_id,
                req.policy_revision,
                intent.policy_id(),
                intent.policy_revision()
            ),
        ));
    }
    if req.mode != intent.release_mode() {
        return Err(subject_conflict(
            &handoff.request_id,
            SubjectMismatchKind::ReleaseModeMismatch,
            true,
            format!(
                "release mode {:?} disagreed with committed mode {:?}",
                req.mode,
                intent.release_mode()
            ),
        ));
    }

    if let Some(auth_snap) = decision_entry.decision().authorization_snapshot()
        && reauth.subject_digest() != auth_snap.authority_subject_digest
    {
        return Err(subject_conflict(
            &handoff.request_id,
            SubjectMismatchKind::AuthSubjectDigestMismatch,
            true,
            "handoff authorization subject coordinates disagreed with committed decision subject"
                .to_owned(),
        ));
    }

    verify_expected_bytes(intent, &handoff.request_id, handoff.expected_subject)
}

fn verify_expected_bytes(
    intent: &DeliveryIntentRecord,
    request_id: &str,
    expected: ExpectedDeliverySubject<'_>,
) -> Result<(), DeliveryError> {
    if let Some(cand_digest) = expected.staged_candidate_digest
        && cand_digest != intent.staged_candidate_digest()
    {
        return Err(subject_conflict(
            request_id,
            SubjectMismatchKind::StagedCandidateDigestMismatch,
            false,
            format!(
                "staged candidate digest {cand_digest} disagreed with committed {}",
                intent.staged_candidate_digest()
            ),
        ));
    }
    if let Some(byte_digest) = expected.expected_final_byte_digest
        && byte_digest != intent.final_byte_digest()
    {
        return Err(subject_conflict(
            request_id,
            SubjectMismatchKind::StagedBytesMismatch,
            false,
            format!(
                "expected byte digest {byte_digest} disagreed with committed {}",
                intent.final_byte_digest()
            ),
        ));
    }
    if let Some(byte_len) = expected.expected_final_byte_len
        && byte_len != intent.final_byte_len()
    {
        return Err(subject_conflict(
            request_id,
            SubjectMismatchKind::StagedBytesMismatch,
            false,
            format!(
                "expected byte length {byte_len} disagreed with committed {}",
                intent.final_byte_len()
            ),
        ));
    }
    if let Some(bytes) = expected.staged_bytes {
        let actual_sha = sha256_hex(bytes);
        if bytes.len() != intent.final_byte_len() || actual_sha != intent.final_byte_digest() {
            return Err(subject_conflict(
                request_id,
                SubjectMismatchKind::StagedBytesMismatch,
                false,
                format!(
                    "retry staged bytes (len={}, sha256={actual_sha}) disagreed with committed (len={}, sha256={})",
                    bytes.len(),
                    intent.final_byte_len(),
                    intent.final_byte_digest()
                ),
            ));
        }
    }
    Ok(())
}

fn verify_sink_destination(
    intent: &DeliveryIntentRecord,
    sink_destination: &str,
) -> Result<(), DeliveryError> {
    if sink_destination != intent.destination() {
        return Err(DeliveryError::SinkDestinationMismatch {
            expected_destination: intent.destination().to_owned(),
            sink_destination: sink_destination.to_owned(),
        });
    }
    Ok(())
}

fn highest_transfer_attempt(snapshot: &StoreSnapshot, intent: &DeliveryIntentRecord) -> u64 {
    let from_state = match intent.state() {
        DeliveryIntentState::InProgress { attempt_count, .. }
        | DeliveryIntentState::Delivered { attempt_count, .. } => *attempt_count,
        DeliveryIntentState::Pending
        | DeliveryIntentState::BlockedOnReauthorization { .. }
        | DeliveryIntentState::AmbiguousCommit { .. } => 0,
    };
    let from_log = snapshot
        .delivery_attempts_for(intent.intent_id())
        .iter()
        .map(|a| a.attempt_number)
        .max()
        .unwrap_or(0);
    from_state.max(from_log)
}

fn classify_intent_state(state: &DeliveryIntentState) -> ReconciledIntentClassification {
    match state {
        DeliveryIntentState::Pending => ReconciledIntentClassification::PendingReady,
        DeliveryIntentState::InProgress {
            attempt_count,
            bytes_written,
        } => ReconciledIntentClassification::InterruptedTransferRecoverable {
            attempt_count: *attempt_count,
            bytes_written: *bytes_written,
        },
        DeliveryIntentState::BlockedOnReauthorization { reason } => {
            ReconciledIntentClassification::BlockedOnReauthorization {
                reason: reason.clone(),
            }
        }
        DeliveryIntentState::AmbiguousCommit { detail } => {
            ReconciledIntentClassification::BlockedAmbiguousCommit {
                detail: detail.clone(),
            }
        }
        DeliveryIntentState::Delivered {
            attempt_count,
            bytes_delivered,
        } => ReconciledIntentClassification::AlreadyDelivered {
            attempt_count: *attempt_count,
            bytes_delivered: *bytes_delivered,
        },
    }
}

fn build_reconciled_state(
    intent: &DeliveryIntentRecord,
    resolution: AmbiguousCommitResolution,
) -> Result<(DeliveryIntentState, String), DeliveryError> {
    match resolution {
        AmbiguousCommitResolution::AllowRetryAfterVerification { audit_note } => {
            if audit_note.trim().is_empty() {
                return Err(DeliveryError::InvalidReconciliationResolution {
                    intent_id: intent.intent_id().to_owned(),
                    detail: "audit_note must be non-empty".to_owned(),
                });
            }
            Ok((DeliveryIntentState::Pending, audit_note))
        }
        AmbiguousCommitResolution::KeepBlocked { reason } => {
            if reason.trim().is_empty() {
                return Err(DeliveryError::InvalidReconciliationResolution {
                    intent_id: intent.intent_id().to_owned(),
                    detail: "keep-blocked reason must be non-empty".to_owned(),
                });
            }
            Ok((
                DeliveryIntentState::BlockedOnReauthorization {
                    reason: reason.clone(),
                },
                reason,
            ))
        }
        AmbiguousCommitResolution::ConfirmDelivered {
            attempt_count,
            bytes_delivered,
            audit_note,
        } => {
            let expected_bytes = u64::try_from(intent.final_byte_len()).unwrap_or(u64::MAX);
            if attempt_count == 0
                || bytes_delivered != expected_bytes
                || audit_note.trim().is_empty()
            {
                return Err(DeliveryError::InvalidReconciliationResolution {
                    intent_id: intent.intent_id().to_owned(),
                    detail: format!(
                        "confirm-delivered requires attempt_count >= 1, bytes_delivered == {expected_bytes}, and non-empty audit_note"
                    ),
                });
            }
            Ok((
                DeliveryIntentState::Delivered {
                    attempt_count,
                    bytes_delivered,
                },
                audit_note,
            ))
        }
    }
}

fn subject_conflict(
    request_id: &str,
    kind: SubjectMismatchKind,
    requires_new_evaluation: bool,
    detail: String,
) -> DeliveryError {
    DeliveryError::SubjectConflict {
        request_id: request_id.to_owned(),
        kind,
        requires_new_evaluation,
        detail,
    }
}

fn init_trace(intent: &DeliveryIntentRecord) -> DeliveryStateTrace {
    DeliveryStateTrace {
        request_id: intent.request_id().to_owned(),
        intent_id: intent.intent_id().to_owned(),
        decision_id: intent.decision_id().to_owned(),
        destination: intent.destination().to_owned(),
        committed_byte_len: intent.final_byte_len(),
        committed_byte_digest: intent.final_byte_digest().to_owned(),
        exposure_ids: intent.exposure_ids().clone(),
        steps: Vec::new(),
        outcome_label: "in_progress".to_owned(),
    }
}

fn push_trace(
    trace: &mut DeliveryStateTrace,
    phase: &str,
    state_before: &DeliveryIntentState,
    state_after: &DeliveryIntentState,
    bytes_written_delta: u64,
    detail: &str,
) {
    let step_index = trace.steps.len().saturating_add(1);
    trace.steps.push(DeliveryTraceStep {
        step_index,
        phase: phase.to_owned(),
        state_before: state_before.clone(),
        state_after: state_after.clone(),
        bytes_written_delta,
        detail: detail.to_owned(),
    });
}
