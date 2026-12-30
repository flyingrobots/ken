//! Managed child publication adapter enforcing an independent `ken.release-decision/v1`
//! on the exact final bytes of every governed child handoff across `.ken` and `.html`
//! carriers (`RFC 13` §5, `RFC 12` §5–§6, `PR07`, `T14`).

use std::collections::{BTreeMap, BTreeSet};

use ken_catalog::CheckedCatalogPair;

use crate::child::StagedChildInvestigation;
use crate::v2::sha256_hex;

use super::super::authority::{ReleaseAuthRequest, ReleaseVerdict, SessionExportState};
use super::super::classifier::{
    AuxiliaryAssociation, CandidateQuerySpec, DisclosureClassifier, DisclosureContext,
    DisclosureDecision,
};
use super::super::decision::{
    CrossPolicyComparisonContext, PriorExposureModeling, ReleaseCoverageBinding,
    RestrictedCompositionInput, StagedCandidateInput,
};
use super::super::delivery::{DeliverySink, ExpectedDeliverySubject, HandoffRequest};
use super::super::gate::{
    AdapterInterface, AuditEntryMeta, ManagedPublicResponse, ManagedPublicationGate,
    ManagedRetrySubmission, ManagedSubmission, PrivilegedAuditLog, PrivilegedAuditReason,
    RedactedPublicLog, SubmitterSecret,
};
use super::super::history::{
    HistoryQueryRequest, HistoryResolutionOutcome, resolve_history_snapshot,
};
use super::super::policy::{ReleaseMode, ReleasePolicy};
use super::super::projection::StagedProjection;
use super::super::staging::{
    RendererApproval, StagedCarrierKind, StagedPublicationCandidate, StagingBlockReason,
    StagingLimits, StagingOutcome, StagingRequest, StagingTarget, stage_publication,
    verify_and_stage_candidate_bytes,
};
use super::super::store::{CommitCandidateInput, DeliveryIntentState, FaultPlan, PublisherStore};
use super::inventory::{
    ChildCarrierInventory, ChildParentLinkPolicy, ChildReleaseBindingError,
    augment_replayable_child_candidate_queries, inspect_child_carrier_inventory,
    verify_detached_child_decision,
};
use super::rebuild::{RebuiltAggregateOnlyChild, verify_aggregate_only_carrier_clean};

/// Child carrier candidate submitted to [`ManagedChildPublisher`] (`PR07`, `T14`).
#[derive(Debug, Clone)]
pub enum ChildCandidateCarrier<'a> {
    /// Full replayable counterfactual `BundleKindV2::Branch` child candidate assembled via `T11`.
    ReplayableBranch {
        /// Privately staged child investigation carrying zero inherited publication grant.
        staged_child: &'a StagedChildInvestigation,
        /// Target carrier format and approved presentation shell (`.ken` or `.html`).
        target: &'a StagingTarget,
        /// Pinned renderer, template, asset, and allowed role approval.
        renderer: &'a RendererApproval,
        /// Explicit parent-link authorization policy verified before staging and commit.
        parent_link_policy: ChildParentLinkPolicy,
        /// Optional pre-rendered candidate bytes verified byte-for-byte against deterministic
        /// rebuild via execution-free reparsing (`None` builds deterministically from inputs).
        candidate_bytes_override: Option<&'a [u8]>,
        /// Synthetic or policy-protected markers scanned across every surface.
        protected_markers: BTreeSet<String>,
        /// Bounded staging and reparsing limits.
        staging_limits: StagingLimits,
    },
    /// Aggregate-only child rebuilt over a fresh approved public cut with zero parent references
    /// or branch receipts.
    AggregateOnly {
        /// Clean rebuilt aggregate-only child candidate.
        rebuilt: &'a RebuiltAggregateOnlyChild,
        /// Target carrier format and approved presentation shell (`.ken` or `.html`).
        target: &'a StagingTarget,
        /// Pinned renderer, template, asset, and allowed role approval.
        renderer: &'a RendererApproval,
        /// Optional pre-rendered candidate bytes verified byte-for-byte against deterministic rebuild.
        candidate_bytes_override: Option<&'a [u8]>,
        /// Additional synthetic or policy-protected markers scanned across every surface.
        protected_markers: BTreeSet<String>,
        /// Bounded staging and reparsing limits.
        staging_limits: StagingLimits,
    },
}

/// Complete managed publication request for a child carrier (`.ken` or `.html`) (`PR07`, `T14`).
#[derive(Debug, Clone)]
pub struct ChildPublishRequest<'a> {
    /// Entry-point adapter surface (`OfflineReader` is unconditionally refused).
    pub interface: AdapterInterface,
    /// Publisher-only submitter identifier.
    pub submitter_id: String,
    /// Publisher-only submitter credential verified in constant time.
    pub submitter_credential: &'a SubmitterSecret,
    /// Existing session export authorization state (`E23`).
    pub session_export: SessionExportState,
    /// Publisher-issued request identifier unique to this carrier release.
    pub request_id: String,
    /// Optional multi-query package identifier.
    pub package_id: Option<String>,
    /// Logical artifact filename recorded on committed exposures.
    pub artifact_name: String,
    /// Bound validated `ken.release-policy/v1`.
    pub policy: &'a ReleasePolicy,
    /// Subject authorization coordinates evaluated fresh against the live policy registry.
    pub auth_request: &'a ReleaseAuthRequest,
    /// Verified base + evidence catalog pair.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// One or more logical candidate queries.
    pub candidate_queries: &'a [CandidateQuerySpec],
    /// Declared auxiliary associations checked alongside prior releases.
    pub auxiliary_associations: &'a [AuxiliaryAssociation],
    /// Trusted publisher association-label overrides.
    pub trusted_association_labels: &'a BTreeMap<String, String>,
    /// Verified query admission and coverage outcome.
    pub coverage: ReleaseCoverageBinding,
    /// Ordered source cut digests participating in this candidate.
    pub source_cut_digests: BTreeSet<String>,
    /// `U05` overlapping-audience history query coordinates.
    pub history_request: &'a HistoryQueryRequest,
    /// Exact-sum candidate composition (required for `RestrictedAggregate`).
    pub restricted_composition: Option<&'a RestrictedCompositionInput>,
    /// Optional cross-policy comparison context.
    pub cross_policy_comparison: Option<&'a CrossPolicyComparisonContext>,
    /// Optional protected witness modeling for non-restricted releases.
    pub non_restricted_witness: Option<PriorExposureModeling>,
    /// Explicitly injected operational timestamp (UTC epoch seconds).
    pub recorded_at_epoch_secs: i64,
    /// Child carrier candidate (replayable branch or aggregate-only rebuild).
    pub carrier: ChildCandidateCarrier<'a>,
}

/// Retry/handoff request for an already-committed child publication after interruption (`PR07`).
#[derive(Debug, Clone)]
pub struct ChildRetryRequest<'a> {
    /// Entry-point adapter surface (`OfflineReader` is unconditionally refused).
    pub interface: AdapterInterface,
    /// Publisher-only submitter identifier.
    pub submitter_id: String,
    /// Publisher-only submitter credential verified in constant time.
    pub submitter_credential: &'a SubmitterSecret,
    /// Existing session export authorization state (`E23`).
    pub session_export: SessionExportState,
    /// Bound publisher-issued request identifier for the committed child release.
    pub request_id: String,
    /// Current authorization coordinates rechecked live before handoff.
    pub auth_request: &'a ReleaseAuthRequest,
    /// Exact bytes presented for retry verification (must match committed bytes byte-for-byte).
    pub presented_bytes: &'a [u8],
    /// Optional expected `U07` staged candidate digest checked against the committed intent.
    pub expected_staged_candidate_digest: Option<&'a str>,
    /// Explicitly injected operational timestamp (UTC epoch seconds).
    pub recorded_at_epoch_secs: i64,
}

/// Outcome returned by [`ManagedChildPublisher::publish_child`] and
/// [`ManagedChildPublisher::retry_child_delivery`] (`PR07`, `T14`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ChildPublishOutcome {
    /// Uniform public response (`Allowed` or `Blocked { code: "RELEASE_BLOCKED" }`).
    pub public_response: ManagedPublicResponse,
    /// Strictly redacted public operational log entry.
    pub public_log: RedactedPublicLog,
    /// Committed delivery intent identifier (present strictly on `Allowed`).
    pub committed_intent_id: Option<String>,
    /// Committed detached `ken.release-decision/v1` digest (present strictly on `Allowed`).
    pub committed_decision_id: Option<String>,
    /// Exact bytes written to the sink during this call (`0` on any pre-handoff refusal).
    pub delivered_bytes_count: u64,
    /// Private child carrier inventory when a replayable branch was approved and released
    /// (present strictly on `Allowed`; never serialized).
    pub child_inventory: Option<ChildCarrierInventory>,
}

/// Verified audit record proving a delivered child carrier matches its committed detached
/// `ken.release-decision/v1`, separate `DeliveryIntentRecord`, and recorded exposures (`PR07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedChildAudit {
    /// Committed detached `ken.release-decision/v1` digest.
    pub decision_id: String,
    /// Committed separate delivery intent identifier.
    pub intent_id: String,
    /// Bound publisher-issued request identifier.
    pub request_id: String,
    /// Committed carrier format family (`.ken` or `.html`).
    pub carrier_kind: StagedCarrierKind,
    /// Exact lowercase 64-hex SHA-256 digest of the released bytes.
    pub final_byte_digest: String,
    /// Exact byte length of the released bytes.
    pub final_byte_len: usize,
    /// Canonical v2 investigation `artifactDigest`.
    pub artifact_digest: String,
    /// Canonical distribution digest.
    pub distribution_digest: String,
    /// Recorded exposure identifiers committed across all applicable composition domains.
    pub exposure_ids: BTreeSet<String>,
    /// Bound parent investigation `artifactDigest` (present for replayable branches; `None` for aggregate-only).
    pub parent_artifact_digest: Option<String>,
    /// Bound `ken.scenario/v1` digest (present for replayable branches; `None` for aggregate-only).
    pub scenario_digest: Option<String>,
    /// Bound `ken.assertion-overlay/v1` digest (present for replayable branches; `None` for aggregate-only).
    pub overlay_digest: Option<String>,
    /// Bound `ken.branch-receipt/v1` digest (present for replayable branches; `None` for aggregate-only).
    pub branch_receipt_digest: Option<String>,
}

/// Opt-in managed publication adapter for counterfactual child carriers (`RFC 13` §5, `PR07`, `T14`).
///
/// **Safe intermediate state:** Disabled by default ([`Self::disabled`]) until configured
/// with an enabled [`ManagedPublicationGate`]. Offline readers have zero publication authority.
#[derive(Debug, Clone, Default)]
pub struct ManagedChildPublisher {
    gate: Option<ManagedPublicationGate>,
}

impl ManagedChildPublisher {
    /// Constructs a disabled child publication adapter (safe intermediate state).
    #[must_use]
    pub const fn disabled() -> Self {
        Self { gate: None }
    }

    /// Constructs an opt-in child publication adapter backed by a configured [`ManagedPublicationGate`].
    #[must_use]
    pub const fn enabled(gate: ManagedPublicationGate) -> Self {
        Self { gate: Some(gate) }
    }

    /// Returns `true` iff a release authority gate is attached and enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.gate
            .as_ref()
            .is_some_and(ManagedPublicationGate::is_enabled)
    }

    /// Borrows the configured [`ManagedPublicationGate`], if attached.
    #[must_use]
    pub const fn gate(&self) -> Option<&ManagedPublicationGate> {
        self.gate.as_ref()
    }

    /// Inventories, stages, evaluates, commits, and delivers a governed child carrier through
    /// the configured [`ManagedPublicationGate`].
    pub fn publish_child<S: DeliverySink>(
        &self,
        request: &ChildPublishRequest<'_>,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ChildPublishOutcome {
        self.publish_child_with_faults(request, &FaultPlan::none(), sink, audit_log)
    }

    /// Like [`Self::publish_child`], injecting a deterministic [`FaultPlan`] on the commit phase.
    pub fn publish_child_with_faults<S: DeliverySink>(
        &self,
        request: &ChildPublishRequest<'_>,
        fault_plan: &FaultPlan,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ChildPublishOutcome {
        let meta = AuditEntryMeta {
            recorded_at_epoch_secs: request.recorded_at_epoch_secs,
            interface: request.interface,
            submitter_id: &request.submitter_id,
            request_id: &request.request_id,
            destination: &request.auth_request.destination,
        };

        let gate = match self.preflight_adapter_access(
            request.interface,
            &request.submitter_id,
            request.submitter_credential,
            request.session_export,
            request.auth_request.session_export,
            request.auth_request.mode,
        ) {
            Ok(g) => g,
            Err(reason) => return record_blocked_child(audit_log, meta, reason),
        };

        if request.candidate_queries.is_empty() {
            return record_blocked_child(
                audit_log,
                meta,
                PrivilegedAuditReason::DeliveryWorkerError {
                    detail: "child publication request supplied zero candidate queries".to_owned(),
                },
            );
        }

        let (effective_queries, inherited_block) =
            match derive_effective_child_candidate_queries(request) {
                Ok(queries) => (queries, None),
                Err(detail) => (
                    request.candidate_queries.to_vec(),
                    Some(StagingOutcome::Blocked {
                        verdict: ReleaseVerdict::Deny,
                        deny_reasons: vec![StagingBlockReason::PolicyBindingMismatch { detail }],
                        review_reasons: Vec::new(),
                    }),
                ),
            };

        let prepared = if let Some(blocked_outcome) = inherited_block {
            PreparedChildSubmission {
                staging: PreparedStaging::Blocked(blocked_outcome),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                child_inventory: None,
            }
        } else {
            let disclosure = match preflight_child_disclosure(gate, request, &effective_queries) {
                Ok(d) => d,
                Err(detail) => {
                    return record_blocked_child(
                        audit_log,
                        meta,
                        PrivilegedAuditReason::DeliveryWorkerError { detail },
                    );
                }
            };

            match prepare_child_candidate(request, &disclosure) {
                Ok(p) => p,
                Err(detail) => {
                    return record_blocked_child(
                        audit_log,
                        meta,
                        PrivilegedAuditReason::DeliveryWorkerError { detail },
                    );
                }
            }
        };

        let staged_input = match &prepared.staging {
            PreparedStaging::Staged(cand) => StagedCandidateInput::Staged(cand),
            PreparedStaging::Blocked(outcome) => StagedCandidateInput::Blocked(outcome),
        };
        let submission =
            build_managed_child_submission(request, &effective_queries, &prepared, staged_input);

        let gate_outcome =
            gate.submit_with_faults_and_deliver(&submission, fault_plan, sink, audit_log);
        let committed_decision_id = lookup_committed_decision_id(
            gate.worker().store(),
            gate_outcome.committed_intent_id.as_deref(),
        );
        let child_inventory = gate_outcome
            .public_response
            .is_allowed()
            .then_some(prepared.child_inventory)
            .flatten();
        ChildPublishOutcome {
            public_response: gate_outcome.public_response,
            public_log: gate_outcome.public_log,
            committed_intent_id: gate_outcome.committed_intent_id,
            committed_decision_id,
            delivered_bytes_count: gate_outcome.delivered_bytes_count,
            child_inventory,
        }
    }

    fn preflight_adapter_access(
        &self,
        interface: AdapterInterface,
        submitter_id: &str,
        submitter_credential: &SubmitterSecret,
        session_export: SessionExportState,
        request_session_export: SessionExportState,
        mode: ReleaseMode,
    ) -> Result<&ManagedPublicationGate, PrivilegedAuditReason> {
        if interface.is_offline_reader() {
            return Err(PrivilegedAuditReason::OfflineReaderAuthorityRefused);
        }
        let Some(gate) = &self.gate else {
            return Err(PrivilegedAuditReason::ManagedPublishingDisabled);
        };
        if let Some(reason) = gate.preflight_gate_checks(
            interface,
            submitter_id,
            submitter_credential,
            session_export,
            request_session_export,
            mode,
        ) {
            return Err(reason);
        }
        Ok(gate)
    }

    /// Retries reauthorized delivery of an already-committed child candidate after a mid-write
    /// interruption, rejecting substituted bytes without adding duplicate exposures.
    pub fn retry_child_delivery<S: DeliverySink>(
        &self,
        request: &ChildRetryRequest<'_>,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ChildPublishOutcome {
        let meta = AuditEntryMeta {
            recorded_at_epoch_secs: request.recorded_at_epoch_secs,
            interface: request.interface,
            submitter_id: &request.submitter_id,
            request_id: &request.request_id,
            destination: &request.auth_request.destination,
        };

        let gate = match self.preflight_adapter_access(
            request.interface,
            &request.submitter_id,
            request.submitter_credential,
            request.session_export,
            request.auth_request.session_export,
            request.auth_request.mode,
        ) {
            Ok(g) => g,
            Err(reason) => return record_blocked_child(audit_log, meta, reason),
        };

        let presented_sha = sha256_hex(request.presented_bytes);
        let retry = ManagedRetrySubmission {
            interface: request.interface,
            submitter_id: request.submitter_id.clone(),
            submitter_credential: request.submitter_credential,
            session_export: request.session_export,
            handoff: HandoffRequest {
                request_id: request.request_id.clone(),
                auth_request: request.auth_request,
                expected_subject: ExpectedDeliverySubject {
                    staged_bytes: Some(request.presented_bytes),
                    staged_candidate_digest: request.expected_staged_candidate_digest,
                    expected_final_byte_digest: Some(presented_sha.as_str()),
                    expected_final_byte_len: Some(request.presented_bytes.len()),
                },
                recorded_at_epoch_secs: request.recorded_at_epoch_secs,
            },
        };

        let gate_outcome = gate.deliver_existing(&retry, sink, audit_log);
        let committed_decision_id = lookup_committed_decision_id(
            gate.worker().store(),
            gate_outcome.committed_intent_id.as_deref(),
        );
        ChildPublishOutcome {
            public_response: gate_outcome.public_response,
            public_log: gate_outcome.public_log,
            committed_intent_id: gate_outcome.committed_intent_id,
            committed_decision_id,
            delivered_bytes_count: gate_outcome.delivered_bytes_count,
            child_inventory: None,
        }
    }

    /// Audits an emitted child carrier against its committed detached `ken.release-decision/v1`,
    /// delivery intent, and exposure records in this publisher's [`PublisherStore`].
    ///
    /// # Errors
    ///
    /// Returns [`ChildReleaseBindingError`] if the adapter is disabled or audit verification fails.
    pub fn audit_committed_child_release(
        &self,
        intent_id: &str,
        emitted_bytes: &[u8],
        expected_artifact_digest: &str,
        expected_carrier_kind: StagedCarrierKind,
        expected_parent_artifact_digest: Option<&str>,
    ) -> Result<CommittedChildAudit, ChildReleaseBindingError> {
        let Some(gate) = &self.gate else {
            return Err(ChildReleaseBindingError::CommittedAuditFailed {
                field: "gate",
                detail: "managed child publisher is disabled".to_owned(),
            });
        };
        verify_committed_child_release(
            gate.worker().store(),
            intent_id,
            emitted_bytes,
            expected_artifact_digest,
            expected_carrier_kind,
            expected_parent_artifact_digest,
        )
    }
}

/// Audits emitted child carrier bytes against a separate committed delivery record,
/// detached `ken.release-decision/v1`, and recorded exposure in `store` (`PR07`, `T14`).
///
/// # Errors
///
/// Returns [`ChildReleaseBindingError`] if the store cannot be read, the intent or decision
/// is missing, exposures are absent, or the bytes/artifact/carrier/parent link disagree.
pub fn verify_committed_child_release(
    store: &PublisherStore,
    intent_id: &str,
    emitted_bytes: &[u8],
    expected_artifact_digest: &str,
    expected_carrier_kind: StagedCarrierKind,
    expected_parent_artifact_digest: Option<&str>,
) -> Result<CommittedChildAudit, ChildReleaseBindingError> {
    let snapshot =
        store
            .read_snapshot()
            .map_err(|err| ChildReleaseBindingError::CommittedAuditFailed {
                field: "store",
                detail: err.to_string(),
            })?;
    let Some(intent) = snapshot.delivery_intent(intent_id) else {
        return Err(ChildReleaseBindingError::CommittedAuditFailed {
            field: "deliveryIntent",
            detail: format!("delivery intent {intent_id:?} was not found in store"),
        });
    };
    if !matches!(intent.state(), DeliveryIntentState::Delivered { .. }) {
        return Err(ChildReleaseBindingError::CommittedAuditFailed {
            field: "deliveryIntentState",
            detail: format!(
                "delivery intent {intent_id:?} is not in Delivered state (found {:?})",
                intent.state()
            ),
        });
    }
    let Some(decision_entry) = snapshot.decision(intent.decision_id()) else {
        return Err(ChildReleaseBindingError::CommittedAuditFailed {
            field: "releaseDecision",
            detail: format!(
                "committed decision {:?} bound by intent {intent_id:?} was not found",
                intent.decision_id()
            ),
        });
    };

    if intent.exposure_ids().is_empty() {
        return Err(ChildReleaseBindingError::CommittedAuditFailed {
            field: "exposureIds",
            detail: format!("delivery intent {intent_id:?} recorded zero exposures"),
        });
    }
    if intent.exposure_ids() != decision_entry.exposure_ids() {
        return Err(ChildReleaseBindingError::CommittedAuditFailed {
            field: "exposureIds",
            detail: "delivery intent exposure_ids disagreed with committed decision exposure_ids"
                .to_owned(),
        });
    }
    if intent.carrier_kind() != expected_carrier_kind {
        return Err(ChildReleaseBindingError::CarrierKindMismatch {
            expected: expected_carrier_kind,
            actual: intent.carrier_kind(),
        });
    }
    if intent.artifact_digest() != expected_artifact_digest {
        return Err(ChildReleaseBindingError::ArtifactDigestMismatch {
            expected: expected_artifact_digest.to_owned(),
            actual: intent.artifact_digest().to_owned(),
        });
    }
    let actual_sha = sha256_hex(emitted_bytes);
    if intent.final_byte_len() != emitted_bytes.len() || intent.final_byte_digest() != actual_sha {
        return Err(ChildReleaseBindingError::ExactBytesMismatch {
            expected_sha256: intent.final_byte_digest().to_owned(),
            actual_sha256: actual_sha,
            expected_len: intent.final_byte_len(),
            actual_len: emitted_bytes.len(),
        });
    }

    let decision = decision_entry.decision();
    verify_detached_child_decision(
        decision,
        emitted_bytes,
        expected_artifact_digest,
        expected_carrier_kind,
        expected_parent_artifact_digest,
    )?;

    let source = decision.source_identities();
    Ok(CommittedChildAudit {
        decision_id: decision.decision_digest().to_owned(),
        intent_id: intent.intent_id().to_owned(),
        request_id: intent.request_id().to_owned(),
        carrier_kind: intent.carrier_kind(),
        final_byte_digest: intent.final_byte_digest().to_owned(),
        final_byte_len: intent.final_byte_len(),
        artifact_digest: intent.artifact_digest().to_owned(),
        distribution_digest: intent.distribution_digest().to_owned(),
        exposure_ids: intent.exposure_ids().clone(),
        parent_artifact_digest: source.and_then(|s| s.parent_artifact_digest.clone()),
        scenario_digest: source.and_then(|s| s.scenario_digest.clone()),
        overlay_digest: source.and_then(|s| s.overlay_digest.clone()),
        branch_receipt_digest: source.and_then(|s| s.branch_receipt_digest.clone()),
    })
}

enum PreparedStaging {
    Staged(Box<StagedPublicationCandidate>),
    Blocked(StagingOutcome),
}

struct PreparedChildSubmission<'a> {
    staging: PreparedStaging,
    parent_artifact_digest: Option<String>,
    scenario_digest: Option<String>,
    overlay_digest: Option<String>,
    branch_receipt_digest: Option<String>,
    staged_projection: Option<&'a StagedProjection>,
    child_inventory: Option<ChildCarrierInventory>,
}

fn derive_effective_child_candidate_queries(
    request: &ChildPublishRequest<'_>,
) -> Result<Vec<CandidateQuerySpec>, String> {
    match &request.carrier {
        ChildCandidateCarrier::ReplayableBranch {
            staged_child,
            staging_limits,
            ..
        } => augment_replayable_child_candidate_queries(
            staged_child,
            request.catalog_pair,
            request.policy,
            request.auth_request,
            request.candidate_queries,
            staging_limits,
        ),
        ChildCandidateCarrier::AggregateOnly { .. } => Ok(request.candidate_queries.to_vec()),
    }
}

fn preflight_child_disclosure(
    gate: &ManagedPublicationGate,
    request: &ChildPublishRequest<'_>,
    effective_queries: &[CandidateQuerySpec],
) -> Result<DisclosureDecision, String> {
    if effective_queries.is_empty() {
        return Err("child publication request supplied zero candidate queries".to_owned());
    }
    let snapshot = gate
        .worker()
        .store()
        .read_snapshot()
        .map_err(|err| format!("failed reading publisher store snapshot: {err}"))?;
    let prior_releases = match resolve_history_snapshot(
        snapshot.overlap_index(),
        snapshot.ledger(),
        request.history_request,
    ) {
        Ok(HistoryResolutionOutcome::Resolved(hist)) => hist.prior_release_summaries(),
        Ok(HistoryResolutionOutcome::Blocked { .. }) => Vec::new(),
        Err(err) => return Err(format!("failed resolving history snapshot: {err}")),
    };

    let authorizer = snapshot.authorizer();
    let context = DisclosureContext {
        prior_releases,
        auxiliary_associations: request.auxiliary_associations.to_vec(),
        trusted_association_labels: request.trusted_association_labels.clone(),
    };
    let classifier = DisclosureClassifier::new();
    if effective_queries.len() == 1 {
        classifier
            .evaluate(
                request.catalog_pair,
                &authorizer,
                request.auth_request,
                &effective_queries[0],
                &context,
            )
            .map_err(|err| format!("disclosure evaluation failed: {err}"))
    } else {
        let pkg_id = request
            .package_id
            .as_deref()
            .unwrap_or(&effective_queries[0].dataset_id);
        classifier
            .evaluate_multi_dataset(
                request.catalog_pair,
                &authorizer,
                request.auth_request,
                pkg_id,
                effective_queries,
                &context,
            )
            .map_err(|err| format!("multi-dataset disclosure evaluation failed: {err}"))
    }
}

fn prepare_child_candidate<'a>(
    request: &'a ChildPublishRequest<'a>,
    disclosure: &DisclosureDecision,
) -> Result<PreparedChildSubmission<'a>, String> {
    match &request.carrier {
        ChildCandidateCarrier::ReplayableBranch {
            staged_child,
            target,
            renderer,
            parent_link_policy,
            candidate_bytes_override,
            protected_markers,
            staging_limits,
        } => prepare_replayable_branch(
            request,
            disclosure,
            staged_child,
            target,
            renderer,
            parent_link_policy,
            *candidate_bytes_override,
            protected_markers,
            staging_limits,
        ),
        ChildCandidateCarrier::AggregateOnly {
            rebuilt,
            target,
            renderer,
            candidate_bytes_override,
            protected_markers,
            staging_limits,
        } => prepare_aggregate_only(
            request,
            disclosure,
            rebuilt,
            target,
            renderer,
            *candidate_bytes_override,
            protected_markers,
            staging_limits,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "stages and inventories a replayable branch child with parent-link policy checks"
)]
fn prepare_replayable_branch<'a>(
    request: &'a ChildPublishRequest<'a>,
    disclosure: &DisclosureDecision,
    staged_child: &StagedChildInvestigation,
    target: &StagingTarget,
    renderer: &RendererApproval,
    parent_link_policy: &ChildParentLinkPolicy,
    candidate_bytes_override: Option<&[u8]>,
    protected_markers: &BTreeSet<String>,
    staging_limits: &StagingLimits,
) -> Result<PreparedChildSubmission<'a>, String> {
    if let Some(blocked) = check_parent_link_policy_authorization(
        request.policy,
        request.auth_request,
        parent_link_policy,
    ) {
        return Ok(PreparedChildSubmission {
            staging: PreparedStaging::Blocked(blocked),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: None,
            child_inventory: None,
        });
    }

    if disclosure.verdict() != ReleaseVerdict::Allow {
        let (deny_reasons, review_reasons) = match disclosure.verdict() {
            ReleaseVerdict::Deny => (
                vec![StagingBlockReason::DisclosureBlocked {
                    verdict: ReleaseVerdict::Deny,
                }],
                Vec::new(),
            ),
            ReleaseVerdict::Review => (
                Vec::new(),
                vec![StagingBlockReason::DisclosureBlocked {
                    verdict: ReleaseVerdict::Review,
                }],
            ),
            ReleaseVerdict::Allow => (Vec::new(), Vec::new()),
        };
        return Ok(PreparedChildSubmission {
            staging: PreparedStaging::Blocked(StagingOutcome::Blocked {
                verdict: disclosure.verdict(),
                deny_reasons,
                review_reasons,
            }),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: None,
            child_inventory: None,
        });
    }

    let staging_req = StagingRequest {
        policy: request.policy,
        disclosure_decision: disclosure,
        staged_projection: None,
        bundle: staged_child.bundle(),
        renderer,
        target,
        protected_markers: protected_markers.clone(),
        limits: *staging_limits,
    };
    let staging_outcome = run_staging_or_verify(&staging_req, candidate_bytes_override)?;

    let StagingOutcome::Staged(candidate) = staging_outcome else {
        return Ok(PreparedChildSubmission {
            staging: PreparedStaging::Blocked(staging_outcome),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: None,
            child_inventory: None,
        });
    };

    match inspect_child_carrier_inventory(staged_child, &candidate, parent_link_policy) {
        Ok(inv) => {
            let refs = inv.stable_references();
            Ok(PreparedChildSubmission {
                staging: PreparedStaging::Staged(candidate),
                parent_artifact_digest: Some(refs.parent_artifact_digest.clone()),
                scenario_digest: Some(refs.scenario_digest.clone()),
                overlay_digest: Some(refs.overlay_digest.clone()),
                branch_receipt_digest: Some(refs.branch_receipt_digest.clone()),
                staged_projection: None,
                child_inventory: Some(inv),
            })
        }
        Err(err) => Ok(PreparedChildSubmission {
            staging: PreparedStaging::Blocked(StagingOutcome::Blocked {
                verdict: ReleaseVerdict::Deny,
                deny_reasons: vec![StagingBlockReason::PolicyBindingMismatch {
                    detail: err.to_string(),
                }],
                review_reasons: Vec::new(),
            }),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: None,
            child_inventory: None,
        }),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "stages and verifies a clean aggregate-only child carrier with zero parent links"
)]
fn prepare_aggregate_only<'a>(
    request: &'a ChildPublishRequest<'a>,
    disclosure: &DisclosureDecision,
    rebuilt: &'a RebuiltAggregateOnlyChild,
    target: &StagingTarget,
    renderer: &RendererApproval,
    candidate_bytes_override: Option<&[u8]>,
    protected_markers: &BTreeSet<String>,
    staging_limits: &StagingLimits,
) -> Result<PreparedChildSubmission<'a>, String> {
    let mut merged_markers = rebuilt.forbidden_provenance_markers().clone();
    merged_markers.extend(protected_markers.iter().cloned());

    let staging_req = StagingRequest {
        policy: request.policy,
        disclosure_decision: disclosure,
        staged_projection: Some(rebuilt.staged_projection()),
        bundle: rebuilt.bundle(),
        renderer,
        target,
        protected_markers: merged_markers.clone(),
        limits: *staging_limits,
    };
    let staging_outcome = run_staging_or_verify(&staging_req, candidate_bytes_override)?;

    let StagingOutcome::Staged(candidate) = staging_outcome else {
        return Ok(PreparedChildSubmission {
            staging: PreparedStaging::Blocked(staging_outcome),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: Some(rebuilt.staged_projection()),
            child_inventory: None,
        });
    };

    if let Err(err) = verify_aggregate_only_carrier_clean(
        rebuilt.bundle(),
        candidate.staged_bytes(),
        target.carrier_kind(),
        &merged_markers,
        *staging_limits,
    ) {
        return Ok(PreparedChildSubmission {
            staging: PreparedStaging::Blocked(StagingOutcome::Blocked {
                verdict: ReleaseVerdict::Deny,
                deny_reasons: vec![StagingBlockReason::PolicyBindingMismatch {
                    detail: err.to_string(),
                }],
                review_reasons: Vec::new(),
            }),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: Some(rebuilt.staged_projection()),
            child_inventory: None,
        });
    }

    Ok(PreparedChildSubmission {
        staging: PreparedStaging::Staged(candidate),
        parent_artifact_digest: None,
        scenario_digest: None,
        overlay_digest: None,
        branch_receipt_digest: None,
        staged_projection: Some(rebuilt.staged_projection()),
        child_inventory: None,
    })
}

fn build_managed_child_submission<'a>(
    request: &'a ChildPublishRequest<'a>,
    effective_queries: &'a [CandidateQuerySpec],
    prepared: &PreparedChildSubmission<'a>,
    staged_input: StagedCandidateInput<'a>,
) -> ManagedSubmission<'a> {
    ManagedSubmission {
        interface: request.interface,
        submitter_id: request.submitter_id.clone(),
        submitter_credential: request.submitter_credential,
        session_export: request.session_export,
        candidate: CommitCandidateInput {
            request_id: request.request_id.clone(),
            package_id: request.package_id.clone(),
            artifact_name: request.artifact_name.clone(),
            auth_request: request.auth_request,
            catalog_pair: request.catalog_pair,
            candidate_queries: effective_queries,
            auxiliary_associations: request.auxiliary_associations,
            trusted_association_labels: request.trusted_association_labels,
            coverage: request.coverage.clone(),
            source_cut_digests: request.source_cut_digests.clone(),
            parent_artifact_digest: prepared.parent_artifact_digest.clone(),
            scenario_digest: prepared.scenario_digest.clone(),
            overlay_digest: prepared.overlay_digest.clone(),
            branch_receipt_digest: prepared.branch_receipt_digest.clone(),
            staged_projection: prepared.staged_projection,
            history_request: request.history_request,
            staged_candidate: staged_input,
            restricted_composition: request.restricted_composition,
            cross_policy_comparison: request.cross_policy_comparison,
            non_restricted_witness: request.non_restricted_witness.clone(),
            recorded_at_epoch_secs: request.recorded_at_epoch_secs,
        },
    }
}

fn check_parent_link_policy_authorization(
    policy: &ReleasePolicy,
    auth_request: &ReleaseAuthRequest,
    parent_link_policy: &ChildParentLinkPolicy,
) -> Option<StagingOutcome> {
    match parent_link_policy {
        ChildParentLinkPolicy::Forbidden => Some(StagingOutcome::Blocked {
            verdict: ReleaseVerdict::Deny,
            deny_reasons: vec![StagingBlockReason::PolicyBindingMismatch {
                detail: "parent link is forbidden by ChildParentLinkPolicy::Forbidden".to_owned(),
            }],
            review_reasons: Vec::new(),
        }),
        ChildParentLinkPolicy::AuthorizedParent {
            authorized_relationship,
            ..
        } => {
            if authorized_relationship.trim().is_empty()
                || !policy
                    .spec()
                    .exportable_relationships
                    .contains(authorized_relationship)
                || !auth_request
                    .requested_relationships
                    .contains(authorized_relationship)
            {
                return Some(StagingOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    deny_reasons: vec![StagingBlockReason::PolicyBindingMismatch {
                        detail: format!(
                            "parent-link relationship {authorized_relationship:?} is not authorized by policy and request"
                        ),
                    }],
                    review_reasons: Vec::new(),
                });
            }
            None
        }
    }
}

fn run_staging_or_verify(
    staging_req: &StagingRequest<'_>,
    candidate_bytes_override: Option<&[u8]>,
) -> Result<StagingOutcome, String> {
    match candidate_bytes_override {
        Some(bytes) => verify_and_stage_candidate_bytes(bytes, staging_req)
            .map_err(|err| format!("child byte verification failed: {err}")),
        None => stage_publication(staging_req)
            .map_err(|err| format!("child publication staging failed: {err}")),
    }
}

fn lookup_committed_decision_id(store: &PublisherStore, intent_id: Option<&str>) -> Option<String> {
    let intent_id = intent_id?;
    let snapshot = store.read_snapshot().ok()?;
    snapshot
        .delivery_intent(intent_id)
        .map(|intent| intent.decision_id().to_owned())
}

fn record_blocked_child(
    audit_log: &mut PrivilegedAuditLog,
    meta: AuditEntryMeta<'_>,
    reason: PrivilegedAuditReason,
) -> ChildPublishOutcome {
    audit_log.record_entry(meta, false, reason);
    ChildPublishOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(meta.interface),
        committed_intent_id: None,
        committed_decision_id: None,
        delivered_bytes_count: 0,
        child_inventory: None,
    }
}
