//! Single authorized managed publication gate routing CLI and workbench submissions
//! through [`super::super::delivery::PublisherDeliveryWorker`] (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`).

use std::collections::BTreeSet;

use super::super::authority::{ReleaseVerdict, SessionExportState};
use super::super::delivery::{
    CommitAndDeliverOutcome, DeliveryHandoffOutcome, DeliverySink, HandoffRequest,
    PublisherDeliveryWorker, ReconciliationReport,
};
use super::super::policy::ReleaseMode;
use super::super::store::{CommitCandidateInput, CommitOutcome, DeliveryIntentRecord, FaultPlan};
use super::audit::{
    AuditEntryMeta, ManagedGateOutcome, ManagedPublicResponse, PrivilegedAuditLog,
    PrivilegedAuditReason, RedactedPublicLog,
};
use super::config::{AdapterInterface, GateOperatorError, ManagedGateConfig, SubmitterSecret};

/// Managed publication submission routed through [`ManagedPublicationGate`].
#[derive(Debug, Clone)]
pub struct ManagedSubmission<'a> {
    /// Entry-point adapter surface submitting this candidate.
    pub interface: AdapterInterface,
    /// Publisher-only submitter identifier.
    pub submitter_id: String,
    /// Publisher-only submitter credential verified in constant time before disclosure evaluation.
    pub submitter_credential: &'a SubmitterSecret,
    /// Result of existing session export authorization (`E23`).
    pub session_export: SessionExportState,
    /// Complete transactional candidate input for [`PublisherDeliveryWorker`].
    pub candidate: CommitCandidateInput<'a>,
}

/// Managed retry/handoff submission for an already-committed request identifier.
#[derive(Debug, Clone)]
pub struct ManagedRetrySubmission<'a> {
    /// Entry-point adapter surface retrying handoff.
    pub interface: AdapterInterface,
    /// Publisher-only submitter identifier.
    pub submitter_id: String,
    /// Publisher-only submitter credential verified in constant time.
    pub submitter_credential: &'a SubmitterSecret,
    /// Result of existing session export authorization (`E23`).
    pub session_export: SessionExportState,
    /// Handoff request bound to the committed delivery intent.
    pub handoff: HandoffRequest<'a>,
}

/// Single authorized managed publication gate backed by [`PublisherDeliveryWorker`] (`U13`, `DC08`).
///
/// Enforces:
/// 1. Offline reader surfaces never gain publication authority (`RFC 12` §6).
/// 2. Opt-in gate enablement (`enabled == true`) and protected store enablement (`publication_enabled == true`).
/// 3. Publisher-only submitter authentication before disclosure evaluation (anti-probing).
/// 4. Existing session export authorization (`SessionExportState::Authorized`).
/// 5. Explicit separate operator approval for [`ReleaseMode::RestrictedAggregate`].
/// 6. Single handoff worker ([`PublisherDeliveryWorker`]) with matching committed [`DeliveryIntentRecord`].
/// 7. Uniform [`ManagedPublicResponse::Blocked`] (`RELEASE_BLOCKED`) and redacted public logs on every refusal.
#[derive(Debug, Clone)]
pub struct ManagedPublicationGate {
    worker: PublisherDeliveryWorker,
    config: ManagedGateConfig,
}

impl ManagedPublicationGate {
    /// Constructs a disabled managed publication gate (safe intermediate state).
    #[must_use]
    pub fn disabled(worker: PublisherDeliveryWorker) -> Self {
        Self {
            worker,
            config: ManagedGateConfig::disabled(),
        }
    }

    /// Constructs a managed publication gate with explicit operator [`ManagedGateConfig`].
    #[must_use]
    pub const fn new(worker: PublisherDeliveryWorker, config: ManagedGateConfig) -> Self {
        Self { worker, config }
    }

    /// Returns `true` iff this gate is configured opt-in enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Returns `true` iff explicit operator opt-in for restricted aggregates is enabled.
    #[must_use]
    pub const fn allows_restricted_aggregate(&self) -> bool {
        self.config.allow_restricted_aggregate
    }

    /// Borrows the underlying [`PublisherDeliveryWorker`].
    #[must_use]
    pub const fn worker(&self) -> &PublisherDeliveryWorker {
        &self.worker
    }

    /// Evaluates, durably commits, reauthorizes, and delivers a candidate through the single
    /// managed worker, exposing only [`ManagedPublicResponse`] and [`RedactedPublicLog`] to callers.
    pub fn submit_and_deliver<S: DeliverySink>(
        &self,
        submission: &ManagedSubmission<'_>,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedGateOutcome {
        self.submit_with_faults_and_deliver(submission, &FaultPlan::none(), sink, audit_log)
    }

    /// Like [`Self::submit_and_deliver`], injecting a deterministic [`FaultPlan`] on the commit phase.
    pub fn submit_with_faults_and_deliver<S: DeliverySink>(
        &self,
        submission: &ManagedSubmission<'_>,
        fault_plan: &FaultPlan,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedGateOutcome {
        let meta = AuditEntryMeta {
            recorded_at_epoch_secs: submission.candidate.recorded_at_epoch_secs,
            interface: submission.interface,
            submitter_id: &submission.submitter_id,
            request_id: &submission.candidate.request_id,
            destination: &submission.candidate.auth_request.destination,
        };

        if let Some(reason) = self.preflight_gate_checks(
            submission.interface,
            &submission.submitter_id,
            submission.submitter_credential,
            submission.session_export,
            submission.candidate.auth_request.session_export,
            submission.candidate.auth_request.mode,
        ) {
            return record_blocked(audit_log, meta, reason);
        }

        match self
            .worker
            .commit_with_faults_and_deliver(&submission.candidate, fault_plan, sink)
        {
            Ok(CommitAndDeliverOutcome::CommitRefused { commit }) => {
                record_blocked(audit_log, meta, audit_reason_for_commit_refusal(&commit))
            }
            Ok(CommitAndDeliverOutcome::CommittedAndHandled { commit, handoff }) => {
                self.finalize_committed_handoff(meta, &commit, &handoff, audit_log)
            }
            Err(err) => record_blocked(
                audit_log,
                meta,
                PrivilegedAuditReason::DeliveryWorkerError {
                    detail: err.to_string(),
                },
            ),
        }
    }

    /// Retries reauthorized delivery of an already-committed request through the single gate.
    pub fn deliver_existing<S: DeliverySink>(
        &self,
        retry: &ManagedRetrySubmission<'_>,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedGateOutcome {
        let meta = AuditEntryMeta {
            recorded_at_epoch_secs: retry.handoff.recorded_at_epoch_secs,
            interface: retry.interface,
            submitter_id: &retry.submitter_id,
            request_id: &retry.handoff.request_id,
            destination: &retry.handoff.auth_request.destination,
        };

        if let Some(reason) = self.preflight_gate_checks(
            retry.interface,
            &retry.submitter_id,
            retry.submitter_credential,
            retry.session_export,
            retry.handoff.auth_request.session_export,
            retry.handoff.auth_request.mode,
        ) {
            return record_blocked(audit_log, meta, reason);
        }

        match self.worker.deliver_request(&retry.handoff, sink) {
            Ok(handoff) => self.finalize_handoff_against_intent(meta, None, &handoff, audit_log),
            Err(err) => record_blocked(
                audit_log,
                meta,
                PrivilegedAuditReason::DeliveryWorkerError {
                    detail: err.to_string(),
                },
            ),
        }
    }

    /// Reconciles pending/interrupted/ambiguous deliveries under verified operator authority.
    ///
    /// # Errors
    ///
    /// Returns [`GateOperatorError`] if operator authority fails or store reconciliation fails.
    pub fn reconcile_as_operator(
        &self,
        credential: &SubmitterSecret,
    ) -> Result<ReconciliationReport, GateOperatorError> {
        if !self.config.verify_operator(credential) {
            return Err(GateOperatorError::UnauthorizedOperator);
        }
        Ok(self.worker.reconcile_pending_deliveries()?)
    }

    /// Disables future managed publication on the protected store while preserving the ledger
    /// and audit records under verified operator authority.
    ///
    /// # Errors
    ///
    /// Returns [`GateOperatorError`] if operator authority fails or store update fails.
    pub fn rollback_as_operator(
        &self,
        credential: &SubmitterSecret,
    ) -> Result<u64, GateOperatorError> {
        if !self.config.verify_operator(credential) {
            return Err(GateOperatorError::UnauthorizedOperator);
        }
        Ok(self.worker.store().disable_publication()?)
    }

    fn preflight_gate_checks(
        &self,
        interface: AdapterInterface,
        submitter_id: &str,
        submitter_credential: &SubmitterSecret,
        adapter_session_export: SessionExportState,
        request_session_export: SessionExportState,
        mode: ReleaseMode,
    ) -> Option<PrivilegedAuditReason> {
        if interface.is_offline_reader() {
            return Some(PrivilegedAuditReason::OfflineReaderAuthorityRefused);
        }
        if !self.config.enabled {
            return Some(PrivilegedAuditReason::ManagedPublishingDisabled);
        }
        if !self
            .config
            .verify_submitter(submitter_id, submitter_credential)
        {
            return Some(PrivilegedAuditReason::UnauthorizedSubmitter {
                submitter_id: submitter_id.to_owned(),
            });
        }
        if adapter_session_export != SessionExportState::Authorized
            || request_session_export != SessionExportState::Authorized
        {
            return Some(PrivilegedAuditReason::SessionExportNotAuthorized {
                detail: "session export authorization required prior to managed publication"
                    .to_owned(),
            });
        }
        if mode == ReleaseMode::RestrictedAggregate && !self.config.allow_restricted_aggregate {
            return Some(PrivilegedAuditReason::RestrictedAggregateNotApprovedByOperator);
        }
        match self.worker.store().read_snapshot() {
            Ok(snap) if !snap.publication_enabled() => {
                Some(PrivilegedAuditReason::PublicationDisabledOnStore)
            }
            Ok(_) => None,
            Err(err) => Some(PrivilegedAuditReason::DeliveryWorkerError {
                detail: err.to_string(),
            }),
        }
    }

    fn finalize_committed_handoff(
        &self,
        meta: AuditEntryMeta<'_>,
        commit: &CommitOutcome,
        handoff: &DeliveryHandoffOutcome,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedGateOutcome {
        let Some(committed_intent) = committed_intent_from_outcome(commit) else {
            return record_blocked(
                audit_log,
                meta,
                PrivilegedAuditReason::MissingCommittedIntentInvariantViolation {
                    detail: "commit outcome lacked a committed delivery intent".to_owned(),
                },
            );
        };
        self.finalize_handoff_against_intent(meta, Some(committed_intent), handoff, audit_log)
    }

    fn finalize_handoff_against_intent(
        &self,
        meta: AuditEntryMeta<'_>,
        expected_intent: Option<&DeliveryIntentRecord>,
        handoff: &DeliveryHandoffOutcome,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedGateOutcome {
        match handoff {
            DeliveryHandoffOutcome::Delivered {
                intent,
                bytes_written_this_attempt,
                exposure_ids,
                ..
            } => self.finalize_approved_delivery(
                meta,
                expected_intent,
                intent,
                exposure_ids,
                *bytes_written_this_attempt,
                false,
                audit_log,
            ),
            DeliveryHandoffOutcome::AlreadyDelivered {
                intent,
                exposure_ids,
                ..
            } => self.finalize_approved_delivery(
                meta,
                expected_intent,
                intent,
                exposure_ids,
                0,
                true,
                audit_log,
            ),
            DeliveryHandoffOutcome::BlockedReauthorization {
                intent,
                block_reason,
                ..
            } => record_blocked(
                audit_log,
                meta,
                PrivilegedAuditReason::ReauthorizationBlocked {
                    intent_id: intent.intent_id().to_owned(),
                    reason: format!("{block_reason:?}"),
                },
            ),
            DeliveryHandoffOutcome::BlockedAmbiguousCommit { intent, detail, .. } => {
                record_blocked(
                    audit_log,
                    meta,
                    PrivilegedAuditReason::AmbiguousCommitBlocked {
                        intent_id: intent.intent_id().to_owned(),
                        detail: detail.clone(),
                    },
                )
            }
            DeliveryHandoffOutcome::InterruptedTransfer {
                intent,
                bytes_written_this_attempt,
                committed_byte_len,
                receipt_unknown,
                detail,
                ..
            } => {
                audit_log.record_entry(
                    meta,
                    false,
                    PrivilegedAuditReason::InterruptedTransfer {
                        intent_id: intent.intent_id().to_owned(),
                        bytes_written: *bytes_written_this_attempt,
                        committed_byte_len: *committed_byte_len,
                        receipt_unknown: *receipt_unknown,
                        detail: detail.clone(),
                    },
                );
                ManagedGateOutcome {
                    public_response: ManagedPublicResponse::blocked(),
                    public_log: RedactedPublicLog::blocked(meta.interface),
                    committed_intent_id: None,
                    delivered_bytes_count: *bytes_written_this_attempt,
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "verifies matching committed intent invariant before emitting Allowed"
    )]
    fn finalize_approved_delivery(
        &self,
        meta: AuditEntryMeta<'_>,
        expected_intent: Option<&DeliveryIntentRecord>,
        intent: &DeliveryIntentRecord,
        exposure_ids: &BTreeSet<String>,
        bytes_written_this_attempt: u64,
        already_delivered: bool,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedGateOutcome {
        if let Err(detail) =
            verify_committed_intent_matches_store(&self.worker, expected_intent, intent)
        {
            return record_blocked(
                audit_log,
                meta,
                PrivilegedAuditReason::MissingCommittedIntentInvariantViolation { detail },
            );
        }
        let reason = if already_delivered {
            PrivilegedAuditReason::AlreadyDelivered {
                intent_id: intent.intent_id().to_owned(),
                decision_id: intent.decision_id().to_owned(),
                final_byte_digest: intent.final_byte_digest().to_owned(),
                final_byte_len: intent.final_byte_len(),
                exposure_ids: exposure_ids.clone(),
            }
        } else {
            PrivilegedAuditReason::Delivered {
                intent_id: intent.intent_id().to_owned(),
                decision_id: intent.decision_id().to_owned(),
                committed_generation: intent.committed_generation(),
                final_byte_digest: intent.final_byte_digest().to_owned(),
                final_byte_len: intent.final_byte_len(),
                exposure_ids: exposure_ids.clone(),
            }
        };
        audit_log.record_entry(meta, true, reason);
        build_allowed_outcome(meta.interface, intent, bytes_written_this_attempt)
    }
}

fn committed_intent_from_outcome(commit: &CommitOutcome) -> Option<&DeliveryIntentRecord> {
    match commit {
        CommitOutcome::CommittedAllow {
            delivery_intent, ..
        }
        | CommitOutcome::ReusedExistingAllow {
            delivery_intent, ..
        } => Some(delivery_intent),
        CommitOutcome::CommittedRefusal { .. } | CommitOutcome::Conflict { .. } => None,
    }
}

fn verify_committed_intent_matches_store(
    worker: &PublisherDeliveryWorker,
    expected_commit_intent: Option<&DeliveryIntentRecord>,
    delivered_intent: &DeliveryIntentRecord,
) -> Result<(), String> {
    if delivered_intent.intent_id().is_empty() || delivered_intent.committed_generation() == 0 {
        return Err("delivered intent lacked valid committed generation or id".to_owned());
    }
    if let Some(expected) = expected_commit_intent
        && (expected.intent_id() != delivered_intent.intent_id()
            || expected.final_byte_digest() != delivered_intent.final_byte_digest()
            || expected.decision_id() != delivered_intent.decision_id())
    {
        return Err("delivered intent disagreed with committed intent binding".to_owned());
    }
    let snapshot = worker
        .store()
        .read_snapshot()
        .map_err(|e| format!("failed verifying committed intent in store: {e}"))?;
    let Some(stored) = snapshot
        .delivery_intents()
        .get(delivered_intent.intent_id())
    else {
        return Err("delivered intent was not present in committed store snapshot".to_owned());
    };
    if stored.final_byte_digest() != delivered_intent.final_byte_digest()
        || stored.decision_id() != delivered_intent.decision_id()
        || stored.request_id() != delivered_intent.request_id()
    {
        return Err("stored delivery intent binding disagreed with delivered intent".to_owned());
    }
    Ok(())
}

fn build_allowed_outcome(
    interface: AdapterInterface,
    intent: &DeliveryIntentRecord,
    delivered_bytes_count: u64,
) -> ManagedGateOutcome {
    ManagedGateOutcome {
        public_response: ManagedPublicResponse::Allowed {
            request_id: intent.request_id().to_owned(),
            intent_id: intent.intent_id().to_owned(),
            destination: intent.destination().to_owned(),
            carrier_kind: intent.carrier_kind(),
            byte_len: intent.final_byte_len(),
            byte_sha256: intent.final_byte_digest().to_owned(),
        },
        public_log: RedactedPublicLog::allowed(interface),
        committed_intent_id: Some(intent.intent_id().to_owned()),
        delivered_bytes_count,
    }
}

fn audit_reason_for_commit_refusal(commit: &CommitOutcome) -> PrivilegedAuditReason {
    match commit {
        CommitOutcome::CommittedRefusal { decision, .. } => {
            let decision_id = Some(decision.decision_digest().to_owned());
            match decision.verdict() {
                ReleaseVerdict::Deny => {
                    let reasons = decision
                        .deny_reasons()
                        .iter()
                        .map(|r| format!("{r:?}"))
                        .collect();
                    PrivilegedAuditReason::ReleaseDenied {
                        decision_id,
                        reasons,
                    }
                }
                ReleaseVerdict::Review | ReleaseVerdict::Allow => {
                    let reasons = decision
                        .review_reasons()
                        .iter()
                        .map(|r| format!("{r:?}"))
                        .collect();
                    PrivilegedAuditReason::ReleaseReviewRequired {
                        decision_id,
                        reasons,
                    }
                }
            }
        }
        CommitOutcome::Conflict { reasons, .. } => PrivilegedAuditReason::SnapshotConflict {
            detail: format!("{reasons:?}"),
        },
        CommitOutcome::CommittedAllow { .. } | CommitOutcome::ReusedExistingAllow { .. } => {
            PrivilegedAuditReason::MissingCommittedIntentInvariantViolation {
                detail: "unexpected allow variant in commit refusal handler".to_owned(),
            }
        }
    }
}

fn record_blocked(
    audit_log: &mut PrivilegedAuditLog,
    meta: AuditEntryMeta<'_>,
    reason: PrivilegedAuditReason,
) -> ManagedGateOutcome {
    audit_log.record_entry(meta, false, reason);
    ManagedGateOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(meta.interface),
        committed_intent_id: None,
        delivered_bytes_count: 0,
    }
}
