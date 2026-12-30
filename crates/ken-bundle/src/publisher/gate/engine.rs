//! Single authorized managed publication gate routing CLI and workbench submissions
//! through [`super::super::delivery::PublisherDeliveryWorker`] (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`).

use std::collections::BTreeSet;

use super::super::authority::{ReleaseVerdict, SessionExportState};
use super::super::delivery::{
    CommitAndDeliverOutcome, DeliveryHandoffOutcome, DeliverySink, HandoffRequest,
    PublisherDeliveryWorker, ReconciliationReport,
};
use super::super::policy::{ReleaseMode, ReleasePolicy};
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

    pub(crate) fn preflight_gate_checks(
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
                current_authorization_verdict,
                exposure_ids,
                ..
            } => {
                if let Err(reason) = verify_already_delivered_reauthorization(
                    &self.worker,
                    intent,
                    *current_authorization_verdict,
                ) {
                    return record_blocked(
                        audit_log,
                        meta,
                        PrivilegedAuditReason::ReauthorizationBlocked {
                            intent_id: intent.intent_id().to_owned(),
                            reason,
                        },
                    );
                }
                self.finalize_approved_delivery(
                    meta,
                    expected_intent,
                    intent,
                    exposure_ids,
                    0,
                    true,
                    audit_log,
                )
            }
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
            } => record_blocked_with_bytes(
                audit_log,
                meta,
                PrivilegedAuditReason::InterruptedTransfer {
                    intent_id: intent.intent_id().to_owned(),
                    bytes_written: *bytes_written_this_attempt,
                    committed_byte_len: *committed_byte_len,
                    receipt_unknown: *receipt_unknown,
                    detail: detail.clone(),
                },
                *bytes_written_this_attempt,
            ),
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
            return record_blocked_with_bytes(
                audit_log,
                meta,
                PrivilegedAuditReason::MissingCommittedIntentInvariantViolation { detail },
                bytes_written_this_attempt,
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

fn verify_already_delivered_reauthorization(
    worker: &PublisherDeliveryWorker,
    intent: &DeliveryIntentRecord,
    current_authorization_verdict: ReleaseVerdict,
) -> Result<(), String> {
    if current_authorization_verdict != ReleaseVerdict::Allow {
        return Err(format!(
            "already-delivered intent failed live reauthorization: {current_authorization_verdict:?}"
        ));
    }
    let snapshot = worker.store().read_snapshot().map_err(|err| {
        format!(
            "failed verifying live store snapshot during already-delivered reauthorization: {err}"
        )
    })?;
    if !snapshot.publication_enabled() {
        return Err(
            "already-delivered intent blocked because publication is disabled on store".to_owned(),
        );
    }
    let current_digest = snapshot
        .policy_registry()
        .resolve(intent.policy_id(), intent.policy_revision())
        .map(ReleasePolicy::policy_digest);
    if current_digest != Some(intent.policy_digest()) {
        return Err(format!(
            "already-delivered intent policy digest {} superseded by live policy digest {current_digest:?}",
            intent.policy_digest()
        ));
    }
    Ok(())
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
    record_blocked_with_bytes(audit_log, meta, reason, 0)
}

fn record_blocked_with_bytes(
    audit_log: &mut PrivilegedAuditLog,
    meta: AuditEntryMeta<'_>,
    reason: PrivilegedAuditReason,
    delivered_bytes_count: u64,
) -> ManagedGateOutcome {
    audit_log.record_entry(meta, false, reason);
    ManagedGateOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(meta.interface),
        committed_intent_id: None,
        delivered_bytes_count,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ken_canon::canonicalize_value_jcs;
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, ProjectedField, QueryIr,
        QueryNode, RelationRef, SemanticType,
    };
    use ken_numeric::EXACT_PROFILE_ID;
    use serde_json::json;

    use crate::publisher::authority::{
        HistoryAvailability, OverlapResolution, QueryAccessState, RELEASE_BLOCKED_CODE,
        ReleaseAuthRequest, ReleaseAuthorizer, TrustedPolicyRegistry,
    };
    use crate::publisher::classifier::{
        CandidateQuerySpec, DisclosureClassifier, DisclosureContext,
    };
    use crate::publisher::decision::{ReleaseCoverageBinding, StagedCandidateInput};
    use crate::publisher::delivery::{ExpectedDeliverySubject, InstrumentedSink};
    use crate::publisher::history::{
        AudienceRecord, HistoryQueryRequest, HistoryWatermarkCheck, OverlapIndex, OverlapIndexSpec,
        SeparationEvidence,
    };
    use crate::publisher::policy::{
        AnalysisLimits, CatalogPairBinding, EffectiveInterval, FieldClassification, GrantEffect,
        RELEASE_POLICY_VERSION, ReleaseGrant, ReleasePolicy, ReleasePolicySpec,
    };
    use crate::publisher::staging::{
        RendererApproval, StagedCarrierKind, StagedPublicationCandidate, StagingLimits,
        StagingOutcome, StagingRequest, StagingTarget, stage_publication,
    };
    use crate::publisher::store::{PublisherStore, StoreInitConfig};
    use crate::{BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, export_bundle_v2};

    use super::*;

    const ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
    const POLICY_ID: &str = "pol.gate-engine-unit/v1";
    const EVAL_EPOCH_SECS: i64 = 1_775_000_000;
    const INTERVAL_START: i64 = 1_770_000_000;
    const INTERVAL_END: i64 = 1_790_000_000;
    const DESTINATION_ID: &str = "dest.unit.public";
    const AUDIENCE_ID: &str = "aud.unit.entitled";
    const PRINCIPAL_ID: &str = "principal.unit.publisher";
    const SUBMITTER_ID: &str = "submitter.unit.publisher";
    const REQUEST_ID: &str = "req.unit.already-delivered.1";
    const DOMAIN_PUBLIC: &str = "dom.unit.public";
    const DOMAIN_PARTNER: &str = "dom.unit.partner";

    static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ken-gate-engine-{label}-{}-{seq}",
                std::process::id()
            ));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if self.path.exists() {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }

    fn load_catalog_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(
            include_str!("../../../../../fixtures/publisher/dc03_catalog_base_v2.json"),
            include_str!("../../../../../fixtures/publisher/dc03_evidence_companion_v1.json"),
        )
        .expect("load dc03 catalog pair")
    }

    fn build_policy(pair: &CheckedCatalogPair, grant_effect: Option<GrantEffect>) -> ReleasePolicy {
        build_policy_with_protected_facts(
            pair,
            grant_effect,
            BTreeSet::from(["individual_bonus".to_owned()]),
        )
    }

    fn build_policy_with_protected_facts(
        pair: &CheckedCatalogPair,
        grant_effect: Option<GrantEffect>,
        protected_facts: BTreeSet<String>,
    ) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair");
        let effective_interval =
            EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
        let grants = grant_effect
            .map(|effect| {
                vec![ReleaseGrant {
                    grant_id: "grant.public.unit".to_owned(),
                    effect,
                    effective_interval,
                    mode: ReleaseMode::PublicMaterial,
                    principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
                    audience: AUDIENCE_ID.to_owned(),
                    purpose: "purpose.public-report".to_owned(),
                    destination: DESTINATION_ID.to_owned(),
                    operations: BTreeSet::from(["export_bundle".to_owned()]),
                    catalog_pair: catalog_pair.clone(),
                    scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                    allowed_fields: BTreeSet::from(["display_name".to_owned()]),
                    allowed_relationships: BTreeSet::new(),
                    allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                    allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                    distribution_conditions: if effect == GrantEffect::Allow {
                        BTreeSet::from(["cond.no-redistribution".to_owned()])
                    } else {
                        BTreeSet::new()
                    },
                }]
            })
            .unwrap_or_default();

        ReleasePolicy::from_spec(ReleasePolicySpec {
            version: RELEASE_POLICY_VERSION.to_owned(),
            policy_id: POLICY_ID.to_owned(),
            revision: 1,
            issuer: ISSUER_ID.to_owned(),
            effective_interval,
            permitted_principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            permitted_audiences: BTreeSet::from([AUDIENCE_ID.to_owned()]),
            permitted_purposes: BTreeSet::from(["purpose.public-report".to_owned()]),
            permitted_destinations: BTreeSet::from([DESTINATION_ID.to_owned()]),
            permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            catalog_pair,
            provider_namespaces: BTreeSet::from(["parley.synthetic".to_owned()]),
            permitted_cut_scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            unit_of_protection: Some("employee_id".to_owned()),
            identity_domains: BTreeSet::from(["clinic.record/v1".to_owned()]),
            exportable_fields: BTreeSet::from(["display_name".to_owned()]),
            exportable_relationships: BTreeSet::new(),
            permitted_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
            composition_domain: DOMAIN_PARTNER.to_owned(),
            protected_facts,
            review_triggers: BTreeSet::new(),
            analysis_limits: AnalysisLimits {
                max_units: 10_000,
                max_cells: 128,
                max_bytes: 16 * 1024 * 1024,
                max_work_steps: 250_000,
            },
            field_classifications: BTreeMap::from([(
                "display_name".to_owned(),
                FieldClassification::Public,
            )]),
            restricted_aggregate: None,
            grants,
        })
        .expect("valid policy")
    }

    fn build_overlap_index() -> OverlapIndex {
        OverlapIndex::from_spec(OverlapIndexSpec {
            generation: 1,
            public_domains: BTreeSet::from([DOMAIN_PUBLIC.to_owned()]),
            audiences: vec![AudienceRecord {
                audience_id: AUDIENCE_ID.to_owned(),
                aliases: BTreeSet::new(),
                composition_domains: BTreeSet::from([DOMAIN_PARTNER.to_owned()]),
                collusion_groups: BTreeSet::from(["cg.unit".to_owned()]),
                policy_namespaces: BTreeSet::from(["ns.unit".to_owned()]),
                separation: SeparationEvidence::VerifiedDisjoint {
                    attestation_id: "att.unit".to_owned(),
                    attested_by: ISSUER_ID.to_owned(),
                },
            }],
            edges: Vec::new(),
        })
        .expect("valid overlap index")
    }

    fn build_auth_request(
        pair: &CheckedCatalogPair,
        evaluated_at_epoch_secs: i64,
        history_availability: HistoryAvailability,
    ) -> ReleaseAuthRequest {
        ReleaseAuthRequest {
            policy_id: POLICY_ID.to_owned(),
            policy_revision: 1,
            principal: PRINCIPAL_ID.to_owned(),
            audience: AUDIENCE_ID.to_owned(),
            purpose: "purpose.public-report".to_owned(),
            destination: DESTINATION_ID.to_owned(),
            operation: "export_bundle".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair"),
            provider_namespace: "parley.synthetic".to_owned(),
            scope: "ClinicRoster".to_owned(),
            mode: ReleaseMode::PublicMaterial,
            requested_fields: BTreeSet::from(["display_name".to_owned()]),
            requested_relationships: BTreeSet::new(),
            requested_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            output_shape: "bundle.portable/v2".to_owned(),
            template: "template.ken-v2/v1".to_owned(),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs,
            query_access: QueryAccessState::Established,
            session_export: SessionExportState::Authorized,
            overlap_resolution: OverlapResolution::Resolved,
            history_availability,
            active_review_triggers: BTreeSet::new(),
        }
    }

    fn build_candidate_query() -> CandidateQuerySpec {
        CandidateQuerySpec {
            dataset_id: "ClinicPublicRoster".to_owned(),
            query: QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            name: "ClinicRoster".to_owned(),
                            layer: Layer::Silver,
                            schema_digest: None,
                        },
                    }),
                    fields: vec![ProjectedField {
                        alias: "label".to_owned(),
                        expr: Expr::Field {
                            field_id: "display_name".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            },
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        }
    }

    fn build_public_bundle() -> crate::PortableBundleV2 {
        let result_json =
            canonicalize_value_jcs(&json!({ "label": "Ward Alpha" })).expect("canonical json");
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            vec![
                BundleEntryInputV2::Embedded {
                    path: "query/public.json".to_owned(),
                    role: BundleRoleV2::Query,
                    bytes: b"{\"label\":\"Ward Alpha\"}".to_vec(),
                },
                BundleEntryInputV2::Embedded {
                    path: "catalog/base.json".to_owned(),
                    role: BundleRoleV2::BaseCatalog,
                    bytes: b"{\"format\":\"wesley-data-catalog/v2\"}".to_vec(),
                },
                BundleEntryInputV2::Embedded {
                    path: "catalog/evidence.json".to_owned(),
                    role: BundleRoleV2::EvidenceCatalog,
                    bytes: b"{\"format\":\"ken.evidence-catalog/v1\"}".to_vec(),
                },
                BundleEntryInputV2::Embedded {
                    path: "profiles/numeric.json".to_owned(),
                    role: BundleRoleV2::NumericProfile,
                    bytes: b"{\"numericProfile\":\"bunny.exact/v1\"}".to_vec(),
                },
                BundleEntryInputV2::Embedded {
                    path: "profiles/execution.json".to_owned(),
                    role: BundleRoleV2::ExecutionProfile,
                    bytes: b"{\"executionProfile\":\"ken.exec/v1\"}".to_vec(),
                },
                BundleEntryInputV2::Embedded {
                    path: "coverage/manifest.json".to_owned(),
                    role: BundleRoleV2::CoverageManifest,
                    bytes: b"{\"coverage\":\"established\"}".to_vec(),
                },
                BundleEntryInputV2::Embedded {
                    path: "inputs/pinned.json".to_owned(),
                    role: BundleRoleV2::PinnedInput,
                    bytes: b"{\"pinned\":\"Ward Alpha\"}".to_vec(),
                },
                BundleEntryInputV2::Embedded {
                    path: "expected/result.json".to_owned(),
                    role: BundleRoleV2::ExpectedResult,
                    bytes: result_json,
                },
                BundleEntryInputV2::Embedded {
                    path: "expected/lineage.json".to_owned(),
                    role: BundleRoleV2::ExpectedLineage,
                    bytes: b"{\"lineage\":[]}".to_vec(),
                },
            ],
            BundleLimitsV2::default(),
        )
        .expect("export bundle v2")
    }

    fn stage_public_candidate(
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        query_spec: &CandidateQuerySpec,
    ) -> StagedPublicationCandidate {
        let mut registry = TrustedPolicyRegistry::new([ISSUER_ID.to_owned()]);
        registry
            .register_policy(policy.clone())
            .expect("register policy");
        let authorizer = ReleaseAuthorizer::new(registry);
        let context = DisclosureContext {
            prior_releases: Vec::new(),
            auxiliary_associations: Vec::new(),
            trusted_association_labels: BTreeMap::new(),
        };
        let disclosure = DisclosureClassifier::new()
            .evaluate(pair, &authorizer, auth_req, query_spec, &context)
            .expect("disclosure eval");
        let bundle = build_public_bundle();
        let renderer = RendererApproval {
            template_id: "template.ken-v2/v1".to_owned(),
            output_shape: "bundle.portable/v2".to_owned(),
            carrier_kind: StagedCarrierKind::KenBinaryV2,
            approved_shell_version: None,
            approved_wasm_sha256: None,
            approved_script_sha256_integrity: None,
            approved_style_sha256_integrity: None,
            approved_worker_sha256: None,
            allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
            allow_nested_carriers: false,
            allow_external_entries: false,
        };
        match stage_publication(&StagingRequest {
            policy,
            disclosure_decision: &disclosure,
            staged_projection: None,
            bundle: &bundle,
            renderer: &renderer,
            target: &StagingTarget::KenBinaryV2,
            protected_markers: BTreeSet::new(),
            limits: StagingLimits::default(),
        })
        .expect("stage publication")
        {
            StagingOutcome::Staged(staged) => *staged,
            StagingOutcome::Blocked {
                verdict,
                deny_reasons,
                review_reasons,
            } => {
                panic!(
                    "expected staged candidate, got blocked ({verdict:?}, deny={deny_reasons:?}, review={review_reasons:?})"
                )
            }
        }
    }

    fn replay_existing_request(
        gate: &ManagedPublicationGate,
        submitter_secret: &SubmitterSecret,
        request_id: &str,
        auth_request: &ReleaseAuthRequest,
        recorded_at_epoch_secs: i64,
        sink: &mut InstrumentedSink,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedGateOutcome {
        gate.deliver_existing(
            &ManagedRetrySubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: submitter_secret,
                session_export: SessionExportState::Authorized,
                handoff: HandoffRequest {
                    request_id: request_id.to_owned(),
                    auth_request,
                    expected_subject: ExpectedDeliverySubject::default(),
                    recorded_at_epoch_secs,
                },
            },
            sink,
            audit_log,
        )
    }

    fn assert_uniform_blocked_replay(outcome: &ManagedGateOutcome, sink: &InstrumentedSink) {
        assert_eq!(
            outcome.public_response.blocked_code(),
            Some(RELEASE_BLOCKED_CODE)
        );
        assert_eq!(
            outcome.public_log,
            RedactedPublicLog::blocked(AdapterInterface::Cli)
        );
        assert!(outcome.committed_intent_id.is_none());
        assert_eq!(outcome.delivered_bytes_count, 0);
        assert_eq!(sink.attempts().len(), 1);
    }

    fn submit_initial_delivery(
        gate: &ManagedPublicationGate,
        submitter_secret: &SubmitterSecret,
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_allow: &ReleaseAuthRequest,
        sink: &mut InstrumentedSink,
        audit_log: &mut PrivilegedAuditLog,
    ) -> String {
        let query_spec = build_candidate_query();
        let staged = stage_public_candidate(pair, policy, auth_allow, &query_spec);
        let history_req = HistoryQueryRequest::from_policy(
            policy,
            AUDIENCE_ID,
            "ward-alpha.ken",
            HistoryWatermarkCheck::LedgerOnly,
        );
        let initial = gate.submit_and_deliver(
            &ManagedSubmission {
                interface: AdapterInterface::Cli,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: submitter_secret,
                session_export: SessionExportState::Authorized,
                candidate: CommitCandidateInput {
                    request_id: REQUEST_ID.to_owned(),
                    package_id: None,
                    artifact_name: "ward-alpha.ken".to_owned(),
                    auth_request: auth_allow,
                    catalog_pair: pair,
                    candidate_queries: std::slice::from_ref(&query_spec),
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: None,
                    },
                    source_cut_digests: BTreeSet::from(["a".repeat(64)]),
                    parent_artifact_digest: None,
                    scenario_digest: None,
                    overlay_digest: None,
                    branch_receipt_digest: None,
                    staged_projection: None,
                    history_request: &history_req,
                    staged_candidate: StagedCandidateInput::Staged(&staged),
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                },
            },
            sink,
            audit_log,
        );
        assert!(initial.public_response.is_allowed());
        assert_eq!(sink.attempts().len(), 1);
        initial.committed_intent_id.expect("committed intent id")
    }

    #[test]
    fn already_delivered_replay_enforces_live_reauthorization_verdict() {
        let dir = TempDirGuard::new("already-delivered-reauth");
        let pair = load_catalog_pair();
        let allow_policy = build_policy(&pair, Some(GrantEffect::Allow));
        let mut init_cfg = StoreInitConfig::new(
            "store.unit.gate-engine",
            BTreeSet::from([ISSUER_ID.to_owned()]),
            vec![allow_policy.clone()],
            build_overlap_index(),
        );
        init_cfg.initial_domains =
            BTreeSet::from([DOMAIN_PUBLIC.to_owned(), DOMAIN_PARTNER.to_owned()]);
        init_cfg.publication_enabled = true;
        let store = PublisherStore::initialize(dir.path(), init_cfg).expect("init store");

        let submitter_secret = SubmitterSecret::new("unit-submitter-secret");
        let audit_secret = SubmitterSecret::new("unit-audit-secret");
        let gate_cfg = ManagedGateConfig::opt_in()
            .with_submitter(SUBMITTER_ID, submitter_secret.clone())
            .with_audit_access_secret(audit_secret.clone());
        let gate =
            ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);

        let auth_allow = build_auth_request(&pair, EVAL_EPOCH_SECS, HistoryAvailability::Available);
        let mut sink = InstrumentedSink::new(DESTINATION_ID);
        let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

        let committed_intent_id = submit_initial_delivery(
            &gate,
            &submitter_secret,
            &pair,
            &allow_policy,
            &auth_allow,
            &mut sink,
            &mut audit_log,
        );

        // Live Allow replay still returns Allowed with zero extra sink bytes.
        let replay_allow = replay_existing_request(
            &gate,
            &submitter_secret,
            REQUEST_ID,
            &auth_allow,
            EVAL_EPOCH_SECS + 10,
            &mut sink,
            &mut audit_log,
        );
        assert!(replay_allow.public_response.is_allowed());
        assert_eq!(replay_allow.delivered_bytes_count, 0);
        assert_eq!(sink.attempts().len(), 1);

        // Live Review replay emits uniform RELEASE_BLOCKED with ReauthorizationBlocked audit.
        let auth_review =
            build_auth_request(&pair, EVAL_EPOCH_SECS + 20, HistoryAvailability::Missing);
        let replay_review = replay_existing_request(
            &gate,
            &submitter_secret,
            REQUEST_ID,
            &auth_review,
            EVAL_EPOCH_SECS + 20,
            &mut sink,
            &mut audit_log,
        );
        assert_uniform_blocked_replay(&replay_review, &sink);

        // Grant revocation (live Deny) emits uniform RELEASE_BLOCKED with ReauthorizationBlocked audit.
        store
            .update_policy(build_policy(&pair, Some(GrantEffect::Deny)))
            .expect("revoke grant in policy");
        let replay_revoked = replay_existing_request(
            &gate,
            &submitter_secret,
            REQUEST_ID,
            &auth_allow,
            EVAL_EPOCH_SECS + 30,
            &mut sink,
            &mut audit_log,
        );
        assert_uniform_blocked_replay(&replay_revoked, &sink);

        let records = audit_log
            .read_authorized(&audit_secret)
            .expect("read privileged audit records");
        assert_eq!(records.len(), 4);
        assert!(matches!(
            &records[1].reason,
            PrivilegedAuditReason::AlreadyDelivered { intent_id, .. }
            if intent_id == &committed_intent_id
        ));
        assert!(matches!(
            &records[2].reason,
            PrivilegedAuditReason::ReauthorizationBlocked { intent_id, reason }
            if intent_id == &committed_intent_id && reason.contains("Review")
        ));
        assert!(matches!(
            &records[3].reason,
            PrivilegedAuditReason::ReauthorizationBlocked { intent_id, reason }
            if intent_id == &committed_intent_id && reason.contains("Deny")
        ));
    }

    #[test]
    fn already_delivered_replay_blocks_when_live_policy_digest_is_superseded() {
        let dir = TempDirGuard::new("already-delivered-digest-superseded");
        let pair = load_catalog_pair();
        let allow_policy = build_policy(&pair, Some(GrantEffect::Allow));
        let mut init_cfg = StoreInitConfig::new(
            "store.unit.gate-engine.superseded",
            BTreeSet::from([ISSUER_ID.to_owned()]),
            vec![allow_policy.clone()],
            build_overlap_index(),
        );
        init_cfg.initial_domains =
            BTreeSet::from([DOMAIN_PUBLIC.to_owned(), DOMAIN_PARTNER.to_owned()]);
        init_cfg.publication_enabled = true;
        let store = PublisherStore::initialize(dir.path(), init_cfg).expect("init store");

        let submitter_secret = SubmitterSecret::new("unit-submitter-secret");
        let audit_secret = SubmitterSecret::new("unit-audit-secret");
        let gate_cfg = ManagedGateConfig::opt_in()
            .with_submitter(SUBMITTER_ID, submitter_secret.clone())
            .with_audit_access_secret(audit_secret.clone());
        let gate =
            ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);

        let auth_allow = build_auth_request(&pair, EVAL_EPOCH_SECS, HistoryAvailability::Available);
        let mut sink = InstrumentedSink::new(DESTINATION_ID);
        let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

        let committed_intent_id = submit_initial_delivery(
            &gate,
            &submitter_secret,
            &pair,
            &allow_policy,
            &auth_allow,
            &mut sink,
            &mut audit_log,
        );

        // Update policy in-place at the same (policy_id, revision) while preserving GrantEffect::Allow
        // so live authorization verdict stays Allow even though policy_digest changed.
        let superseded_policy = build_policy_with_protected_facts(
            &pair,
            Some(GrantEffect::Allow),
            BTreeSet::from(["individual_bonus".to_owned(), "clinic_salary".to_owned()]),
        );
        assert_ne!(
            superseded_policy.policy_digest(),
            allow_policy.policy_digest()
        );
        store
            .update_policy(superseded_policy)
            .expect("update policy in place at same revision");

        let live_snapshot = store.read_snapshot().expect("read live store snapshot");
        assert_eq!(
            live_snapshot.authorizer().authorize(&auth_allow).verdict(),
            ReleaseVerdict::Allow
        );

        let replay_superseded = replay_existing_request(
            &gate,
            &submitter_secret,
            REQUEST_ID,
            &auth_allow,
            EVAL_EPOCH_SECS + 40,
            &mut sink,
            &mut audit_log,
        );
        assert_uniform_blocked_replay(&replay_superseded, &sink);

        let records = audit_log
            .read_authorized(&audit_secret)
            .expect("read privileged audit records");
        assert_eq!(records.len(), 2);
        assert!(matches!(
            &records[1].reason,
            PrivilegedAuditReason::ReauthorizationBlocked { intent_id, reason }
            if intent_id == &committed_intent_id && reason.contains("superseded")
        ));

        // Disabling publication on the live store also fails already-delivered reauthorization.
        store.disable_publication().expect("disable publication");
        let disabled_snapshot = store.read_snapshot().expect("read disabled snapshot");
        let stored_intent = disabled_snapshot
            .delivery_intents()
            .get(&committed_intent_id)
            .expect("committed intent present");
        let disabled_err = verify_already_delivered_reauthorization(
            gate.worker(),
            stored_intent,
            ReleaseVerdict::Allow,
        )
        .expect_err("disabled publication must fail already-delivered reauthorization");
        assert!(disabled_err.contains("publication is disabled"));
    }

    fn init_enabled_test_gate(
        dir: &TempDirGuard,
        store_id: &str,
        allow_policy: &ReleasePolicy,
        submitter_secret: &SubmitterSecret,
        audit_secret: &SubmitterSecret,
    ) -> ManagedPublicationGate {
        let mut init_cfg = StoreInitConfig::new(
            store_id,
            BTreeSet::from([ISSUER_ID.to_owned()]),
            vec![allow_policy.clone()],
            build_overlap_index(),
        );
        init_cfg.initial_domains =
            BTreeSet::from([DOMAIN_PUBLIC.to_owned(), DOMAIN_PARTNER.to_owned()]);
        init_cfg.publication_enabled = true;
        let store = PublisherStore::initialize(dir.path(), init_cfg).expect("init store");

        let gate_cfg = ManagedGateConfig::opt_in()
            .with_submitter(SUBMITTER_ID, submitter_secret.clone())
            .with_audit_access_secret(audit_secret.clone());
        ManagedPublicationGate::new(PublisherDeliveryWorker::new(store), gate_cfg)
    }

    fn commit_and_deliver_public_candidate(
        gate: &ManagedPublicationGate,
        pair: &CheckedCatalogPair,
        allow_policy: &ReleasePolicy,
        request_id: &str,
    ) -> (Box<CommitOutcome>, Box<DeliveryHandoffOutcome>) {
        let auth_allow = build_auth_request(pair, EVAL_EPOCH_SECS, HistoryAvailability::Available);
        let query_spec = build_candidate_query();
        let staged = stage_public_candidate(pair, allow_policy, &auth_allow, &query_spec);
        let history_req = HistoryQueryRequest::from_policy(
            allow_policy,
            AUDIENCE_ID,
            "ward-alpha.ken",
            HistoryWatermarkCheck::LedgerOnly,
        );
        let candidate = CommitCandidateInput {
            request_id: request_id.to_owned(),
            package_id: None,
            artifact_name: "ward-alpha.ken".to_owned(),
            auth_request: &auth_allow,
            catalog_pair: pair,
            candidate_queries: std::slice::from_ref(&query_spec),
            auxiliary_associations: &[],
            trusted_association_labels: &BTreeMap::new(),
            coverage: ReleaseCoverageBinding {
                query_access: QueryAccessState::Established,
                coverage_decision_digest: None,
                footprint_digest: None,
                operation_kind: None,
            },
            source_cut_digests: BTreeSet::from(["a".repeat(64)]),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: None,
            history_request: &history_req,
            staged_candidate: StagedCandidateInput::Staged(&staged),
            restricted_composition: None,
            cross_policy_comparison: None,
            non_restricted_witness: None,
            recorded_at_epoch_secs: EVAL_EPOCH_SECS,
        };

        let mut sink = InstrumentedSink::new(DESTINATION_ID);
        let CommitAndDeliverOutcome::CommittedAndHandled { commit, handoff } = gate
            .worker()
            .commit_with_faults_and_deliver(&candidate, &FaultPlan::none(), &mut sink)
            .expect("commit and deliver candidate")
        else {
            panic!("expected committed handoff");
        };
        (commit, handoff)
    }

    #[test]
    fn post_delivery_store_verification_failure_blocks_while_preserving_delivered_bytes() {
        let dir = TempDirGuard::new("post-delivery-verify-fail");
        let pair = load_catalog_pair();
        let allow_policy = build_policy(&pair, Some(GrantEffect::Allow));
        let submitter_secret = SubmitterSecret::new("unit-submitter-secret");
        let audit_secret = SubmitterSecret::new("unit-audit-secret");
        let gate = init_enabled_test_gate(
            &dir,
            "store.unit.gate-engine.post-verify",
            &allow_policy,
            &submitter_secret,
            &audit_secret,
        );

        let request_id = "req.unit.post-delivery-verify-fail.1";
        let (commit, handoff) =
            commit_and_deliver_public_candidate(&gate, &pair, &allow_policy, request_id);
        let DeliveryHandoffOutcome::Delivered {
            bytes_written_this_attempt: expected_bytes,
            ..
        } = *handoff
        else {
            panic!("expected Delivered handoff, got: {handoff:?}");
        };
        assert!(expected_bytes > 0, "delivered payload must be non-empty");

        // Simulate a transient store snapshot I/O error occurring after the sink already
        // accepted the committed bytes, before post-delivery verification completes.
        fs::remove_dir_all(dir.path()).expect("remove store dir to trigger snapshot read error");

        let meta = AuditEntryMeta {
            recorded_at_epoch_secs: EVAL_EPOCH_SECS,
            interface: AdapterInterface::Cli,
            submitter_id: SUBMITTER_ID,
            request_id,
            destination: DESTINATION_ID,
        };
        let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
        let outcome = gate.finalize_committed_handoff(meta, &commit, &handoff, &mut audit_log);

        assert_eq!(
            outcome.public_response,
            ManagedPublicResponse::Blocked {
                code: RELEASE_BLOCKED_CODE.to_owned(),
            }
        );
        assert_eq!(
            outcome.public_log,
            RedactedPublicLog::blocked(AdapterInterface::Cli)
        );
        assert!(outcome.committed_intent_id.is_none());
        assert_eq!(
            outcome.delivered_bytes_count, expected_bytes,
            "post-delivery verification failure must preserve bytes already delivered to the sink"
        );

        let records = audit_log
            .read_authorized(&audit_secret)
            .expect("read privileged audit records");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].public_status, "blocked");
        assert!(matches!(
            &records[0].reason,
            PrivilegedAuditReason::MissingCommittedIntentInvariantViolation { detail }
            if detail.contains("failed verifying committed intent in store")
        ));
    }
}
