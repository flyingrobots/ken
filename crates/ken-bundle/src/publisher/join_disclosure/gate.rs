//! Managed publication gate integration for `data-query-ir/v2` joined results (`V08`).
//!
//! Routes joined candidates through the single opt-in [`ManagedPublicationGate`]
//! backed by [`PublisherDeliveryWorker`] and [`super::super::store::PublisherStore`],
//! enforcing:
//! 1. Identical publisher-only preflight checks (offline reader refusal, opt-in enablement,
//!    constant-time submitter authentication, session export authorization, restricted
//!    aggregate operator opt-in, and store `publication_enabled`).
//! 2. Authoritative v2 join disclosure evaluation (`evaluate_join_disclosure`) against the
//!    live store snapshot (policies, grants, overlap index, prior exposures, witness store).
//! 3. Uniform `RELEASE_BLOCKED` public responses, redacted public logs, and zero delivered
//!    bytes on every `Deny` or `Review` verdict, with detailed private causes (including
//!    unprojected relationship names and earlier audience files requiring review) written
//!    strictly to [`PrivilegedAuditLog`].
//! 4. Durable atomic commit and exact committed-byte delivery on `Allow` through the
//!    single [`ManagedPublicationGate`] + [`PublisherDeliveryWorker`] path.

use std::collections::{BTreeMap, BTreeSet};

use ken_catalog::CheckedCatalogPair;
use ken_compiler::{
    AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, Measure,
    ProjectedField, QueryIr, QueryNode, RelationRef, SemanticType,
};
use ken_numeric::EXACT_PROFILE_ID;

use crate::v2::PortableBundleV2;

use super::super::authority::{ReleaseAuthRequest, ReleaseVerdict, SessionExportState};
use super::super::classifier::{
    AuxiliaryAssociation, CandidateQuerySpec, DisclosureClassifier, DisclosureContext,
    HiddenJoinDependency,
};
use super::super::decision::{
    BranchValueBasis, CandidateCellComponent, CandidateCellRole, PriorExposureModeling,
    ReleaseCoverageBinding, RestrictedCompositionInput, StagedCandidateInput,
};
use super::super::delivery::{DeliverySink, PublisherDeliveryWorker};
use super::super::gate::{
    AdapterInterface, AuditEntryMeta, ManagedGateConfig, ManagedPublicResponse,
    ManagedPublicationGate, ManagedSubmission, PrivilegedAuditLog, PrivilegedAuditReason,
    RedactedPublicLog, SubmitterSecret,
};
use super::super::history::{
    HistoryQueryRequest, HistoryResolutionOutcome, resolve_history_snapshot,
};
use super::super::inventory::SourceFieldRef;
use super::super::policy::ReleaseMode;
use super::super::projection::StagedProjection;
use super::super::residual_classes::KnownUnitDisclosure;
use super::super::staging::{
    RendererApproval, StagingLimits, StagingOutcome, StagingRequest, StagingTarget,
    stage_publication,
};
use super::super::store::{CommitCandidateInput, StoreSnapshot};
use super::evaluator::{
    JoinDisclosureDecision, JoinDisclosureEvalRequest, JoinDisclosureReason,
    evaluate_join_disclosure,
};
use super::inventory::{JoinCandidateSpec, is_purely_public_join_domain};
use super::units::JoinedCellResolutionSpec;

/// Complete joined candidate submission routed through [`ManagedJoinPublicationGate`] (`V08`).
#[derive(Debug, Clone)]
pub struct ManagedJoinSubmission<'a> {
    /// Entry-point adapter surface submitting this candidate.
    pub interface: AdapterInterface,
    /// Publisher-only submitter identifier.
    pub submitter_id: String,
    /// Publisher-only submitter credential verified in constant time before evaluation.
    pub submitter_credential: &'a SubmitterSecret,
    /// Result of existing session export authorization (`E23`).
    pub session_export: SessionExportState,
    /// Publisher-issued request identifier bound to destination and staged bytes.
    pub request_id: String,
    /// Logical artifact filename recorded on committed exposures.
    pub artifact_name: String,
    /// Subject authorization coordinates checked fresh against the live store policy registry.
    pub auth_request: &'a ReleaseAuthRequest,
    /// Verified base + evidence catalog pair.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// Joined `data-query-ir/v2` plan, optional `V06` receipt, and extra surfaces.
    pub candidate: &'a JoinCandidateSpec,
    /// Declared auxiliary associations checked alongside audience prior releases.
    pub auxiliary_associations: &'a [AuxiliaryAssociation],
    /// Trusted publisher association-label overrides from the policy owner.
    pub trusted_association_labels: &'a BTreeMap<String, String>,
    /// Verified query admission and coverage binding.
    pub coverage: ReleaseCoverageBinding,
    /// Ordered source cut digests participating in this candidate.
    pub source_cut_digests: BTreeSet<String>,
    /// `U05` history query coordinates for overlapping audience resolution.
    pub history_request: &'a HistoryQueryRequest,
    /// Allowlisted v2 bundle to stage and deliver on `Allow`.
    pub bundle: &'a PortableBundleV2,
    /// Pinned renderer, template, and allowed bundle-role approval.
    pub renderer: &'a RendererApproval,
    /// Target carrier format (`.ken` or approved HTML shell).
    pub staging_target: &'a StagingTarget,
    /// Explicit synthetic or policy-protected markers forbidden on every staged surface.
    pub protected_markers: BTreeSet<String>,
    /// Bounded staging and reparsing resource limits.
    pub staging_limits: StagingLimits,
    /// Private joined cell unit-resolution specs (required for `RestrictedAggregate`).
    pub joined_cells: &'a [JoinedCellResolutionSpec],
    /// Value-basis provenance for restricted joined cells.
    pub restricted_value_basis: BranchValueBasis,
    /// Additional known unit disclosures modeled during restricted composition.
    pub restricted_known_units: &'a [KnownUnitDisclosure],
    /// Optional bound `U06` staged projection.
    pub staged_projection: Option<&'a StagedProjection>,
    /// Optional protected witness modeling for non-restricted releases.
    pub non_restricted_witness: Option<PriorExposureModeling>,
    /// Explicitly injected operational timestamp (UTC epoch seconds) for audit records.
    pub recorded_at_epoch_secs: i64,
}

/// Combined outcome of [`ManagedJoinPublicationGate::submit_joined_and_deliver`] (`V08`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ManagedJoinGateOutcome {
    /// Uniform unprivileged public response (`Allowed` or `Blocked { code: "RELEASE_BLOCKED" }`).
    pub public_response: ManagedPublicResponse,
    /// Strictly redacted public operational log entry.
    pub public_log: RedactedPublicLog,
    /// Committed delivery intent identifier (`Some` strictly when `public_response.is_allowed()`).
    pub committed_intent_id: Option<String>,
    /// Exact bytes written to the recipient sink (`0` on every blocked path).
    pub delivered_bytes_count: u64,
    /// Private trusted-publisher join disclosure decision (`None` only if blocked at preflight
    /// before disclosure evaluation).
    pub private_decision: Option<JoinDisclosureDecision>,
}

/// Managed publication gate for `data-query-ir/v2` joined results backed by
/// [`ManagedPublicationGate`] (`V08`, `RFC 11` §J07, `RFC 12` §2–§6).
#[derive(Debug, Clone)]
pub struct ManagedJoinPublicationGate {
    inner: ManagedPublicationGate,
    config: ManagedGateConfig,
}

impl ManagedJoinPublicationGate {
    /// Constructs a disabled managed join publication gate (safe intermediate state).
    #[must_use]
    pub fn disabled(worker: PublisherDeliveryWorker) -> Self {
        Self {
            inner: ManagedPublicationGate::disabled(worker),
            config: ManagedGateConfig::disabled(),
        }
    }

    /// Constructs a managed join publication gate with explicit [`ManagedGateConfig`].
    #[must_use]
    pub fn new(worker: PublisherDeliveryWorker, config: ManagedGateConfig) -> Self {
        let inner = ManagedPublicationGate::new(worker, config.clone());
        Self { inner, config }
    }

    /// Borrows the underlying v1/shared [`ManagedPublicationGate`].
    #[must_use]
    pub const fn inner_gate(&self) -> &ManagedPublicationGate {
        &self.inner
    }

    /// Evaluates a joined candidate against live policy, relationship grants, overlapping
    /// audience history, earlier-audience-file review triggers, and protected-unit rules,
    /// delivering exact committed bytes to `sink` strictly on `Allow`.
    pub fn submit_joined_and_deliver<S: DeliverySink>(
        &self,
        submission: &ManagedJoinSubmission<'_>,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedJoinGateOutcome {
        let meta = AuditEntryMeta {
            recorded_at_epoch_secs: submission.recorded_at_epoch_secs,
            interface: submission.interface,
            submitter_id: &submission.submitter_id,
            request_id: &submission.request_id,
            destination: &submission.auth_request.destination,
        };

        if let Some(reason) = self.preflight_checks(submission) {
            return record_blocked(audit_log, meta, reason, None);
        }

        let snapshot = match self.inner.worker().store().read_snapshot() {
            Ok(snap) => snap,
            Err(err) => {
                return record_blocked(
                    audit_log,
                    meta,
                    PrivilegedAuditReason::DeliveryWorkerError {
                        detail: err.to_string(),
                    },
                    None,
                );
            }
        };

        let history_snapshot = match resolve_history_snapshot(
            snapshot.overlap_index(),
            snapshot.ledger(),
            submission.history_request,
        ) {
            Ok(HistoryResolutionOutcome::Resolved(snap)) => snap,
            Ok(HistoryResolutionOutcome::Blocked { reasons, .. }) => {
                let summary: Vec<String> = reasons.iter().map(|r| format!("{r:?}")).collect();
                return record_blocked(
                    audit_log,
                    meta,
                    PrivilegedAuditReason::ReleaseReviewRequired {
                        decision_id: None,
                        reasons: summary,
                    },
                    None,
                );
            }
            Err(err) => {
                return record_blocked(
                    audit_log,
                    meta,
                    PrivilegedAuditReason::DeliveryWorkerError {
                        detail: err.to_string(),
                    },
                    None,
                );
            }
        };

        let authorizer = snapshot.authorizer();
        let context = DisclosureContext {
            prior_releases: history_snapshot.prior_release_summaries(),
            auxiliary_associations: submission.auxiliary_associations.to_vec(),
            trusted_association_labels: submission.trusted_association_labels.clone(),
        };

        let join_decision = match evaluate_join_disclosure(&JoinDisclosureEvalRequest {
            auth_request: submission.auth_request,
            authorizer: &authorizer,
            catalog_pair: submission.catalog_pair,
            candidate: submission.candidate,
            context: &context,
            history_snapshot: Some(&history_snapshot),
            witness_store: Some(snapshot.witness_store()),
            coverage: submission.coverage.clone(),
            joined_cells: submission.joined_cells,
            restricted_value_basis: submission.restricted_value_basis.clone(),
            restricted_known_units: submission.restricted_known_units,
        }) {
            Ok(dec) => dec,
            Err(err) => {
                return record_blocked(
                    audit_log,
                    meta,
                    PrivilegedAuditReason::ReleaseDenied {
                        decision_id: None,
                        reasons: vec![format!("join_disclosure_error: {err}")],
                    },
                    None,
                );
            }
        };

        if join_decision.verdict().blocks_release() {
            let reason = build_join_block_audit_reason(&join_decision);
            return record_blocked(audit_log, meta, reason, Some(join_decision));
        }

        // Verdict is `Allow`: stage immutable bytes and commit/deliver through the single
        // durable `ManagedPublicationGate` + `PublisherDeliveryWorker`.
        self.stage_commit_and_deliver_allowed(
            meta,
            submission,
            &snapshot,
            &context,
            join_decision,
            sink,
            audit_log,
        )
    }

    fn preflight_checks(
        &self,
        submission: &ManagedJoinSubmission<'_>,
    ) -> Option<PrivilegedAuditReason> {
        if submission.interface.is_offline_reader() {
            return Some(PrivilegedAuditReason::OfflineReaderAuthorityRefused);
        }
        if !self.config.enabled {
            return Some(PrivilegedAuditReason::ManagedPublishingDisabled);
        }
        if !self
            .config
            .verify_submitter(&submission.submitter_id, submission.submitter_credential)
        {
            return Some(PrivilegedAuditReason::UnauthorizedSubmitter {
                submitter_id: submission.submitter_id.clone(),
            });
        }
        if submission.session_export != SessionExportState::Authorized
            || submission.auth_request.session_export != SessionExportState::Authorized
        {
            return Some(PrivilegedAuditReason::SessionExportNotAuthorized {
                detail: "session export authorization required prior to managed publication"
                    .to_owned(),
            });
        }
        if submission.auth_request.mode == ReleaseMode::RestrictedAggregate
            && !self.config.allow_restricted_aggregate
        {
            return Some(PrivilegedAuditReason::RestrictedAggregateNotApprovedByOperator);
        }
        match self.inner.worker().store().read_snapshot() {
            Ok(snap) if !snap.publication_enabled() => {
                Some(PrivilegedAuditReason::PublicationDisabledOnStore)
            }
            Ok(_) => None,
            Err(err) => Some(PrivilegedAuditReason::DeliveryWorkerError {
                detail: err.to_string(),
            }),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "stages and commits an admitted joined candidate through the single managed gate"
    )]
    fn stage_commit_and_deliver_allowed<S: DeliverySink>(
        &self,
        meta: AuditEntryMeta<'_>,
        submission: &ManagedJoinSubmission<'_>,
        snapshot: &StoreSnapshot,
        context: &DisclosureContext,
        join_decision: JoinDisclosureDecision,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> ManagedJoinGateOutcome {
        let Some(policy) = snapshot.policy_registry().resolve(
            &submission.auth_request.policy_id,
            submission.auth_request.policy_revision,
        ) else {
            return record_blocked(
                audit_log,
                meta,
                PrivilegedAuditReason::ReleaseDenied {
                    decision_id: None,
                    reasons: vec!["policy disappeared prior to staging".to_owned()],
                },
                Some(join_decision),
            );
        };

        let effective_auth_req =
            build_effective_commit_auth_request(submission.auth_request, policy, &join_decision);
        let (bridge_queries, bridge_labels, package_id) = build_ledger_bridge_queries(
            submission.catalog_pair,
            submission.candidate,
            &join_decision,
            &context.prior_releases,
            submission.trusted_association_labels,
        );
        let bridge_disclosure = match evaluate_bridge_disclosure(
            submission,
            snapshot,
            &effective_auth_req,
            &bridge_queries,
            &bridge_labels,
            package_id.as_deref(),
            context,
        ) {
            Ok(dec) => dec,
            Err(reason) => return record_blocked(audit_log, meta, reason, Some(join_decision)),
        };

        let staged_candidate = match stage_join_candidate(policy, &bridge_disclosure, submission) {
            Ok(candidate) => candidate,
            Err(reason) => return record_blocked(audit_log, meta, reason, Some(join_decision)),
        };

        let restricted_comp = build_restricted_composition_input(
            submission.auth_request.mode,
            &join_decision,
            &submission.restricted_value_basis,
            submission.restricted_known_units,
        );

        let managed_sub = ManagedSubmission {
            interface: submission.interface,
            submitter_id: submission.submitter_id.clone(),
            submitter_credential: submission.submitter_credential,
            session_export: submission.session_export,
            candidate: CommitCandidateInput {
                request_id: submission.request_id.clone(),
                package_id,
                artifact_name: submission.artifact_name.clone(),
                auth_request: &effective_auth_req,
                catalog_pair: submission.catalog_pair,
                candidate_queries: &bridge_queries,
                auxiliary_associations: submission.auxiliary_associations,
                trusted_association_labels: &bridge_labels,
                coverage: submission.coverage.clone(),
                source_cut_digests: submission.source_cut_digests.clone(),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: submission.staged_projection,
                history_request: submission.history_request,
                staged_candidate: StagedCandidateInput::Staged(&staged_candidate),
                restricted_composition: restricted_comp.as_ref(),
                cross_policy_comparison: None,
                non_restricted_witness: submission.non_restricted_witness.clone(),
                recorded_at_epoch_secs: submission.recorded_at_epoch_secs,
            },
        };

        let gate_outcome = self.inner.submit_and_deliver(&managed_sub, sink, audit_log);

        ManagedJoinGateOutcome {
            public_response: gate_outcome.public_response,
            public_log: gate_outcome.public_log,
            committed_intent_id: gate_outcome.committed_intent_id,
            delivered_bytes_count: gate_outcome.delivered_bytes_count,
            private_decision: Some(join_decision),
        }
    }
}

fn evaluate_bridge_disclosure(
    submission: &ManagedJoinSubmission<'_>,
    snapshot: &StoreSnapshot,
    effective_auth_req: &ReleaseAuthRequest,
    bridge_queries: &[CandidateQuerySpec],
    bridge_labels: &BTreeMap<String, String>,
    package_id: Option<&str>,
    context: &DisclosureContext,
) -> Result<super::super::classifier::DisclosureDecision, PrivilegedAuditReason> {
    let bridge_context = DisclosureContext {
        prior_releases: context.prior_releases.clone(),
        auxiliary_associations: context.auxiliary_associations.clone(),
        trusted_association_labels: bridge_labels.clone(),
    };
    let authorizer = snapshot.authorizer();
    let classifier = DisclosureClassifier::new();
    let result = if bridge_queries.len() == 1 {
        classifier.evaluate(
            submission.catalog_pair,
            &authorizer,
            effective_auth_req,
            &bridge_queries[0],
            &bridge_context,
        )
    } else {
        let pkg = package_id.unwrap_or(&submission.candidate.dataset_id);
        classifier.evaluate_multi_dataset(
            submission.catalog_pair,
            &authorizer,
            effective_auth_req,
            pkg,
            bridge_queries,
            &bridge_context,
        )
    };
    match result {
        Ok(dec) if dec.verdict().is_allow() => Ok(dec),
        Ok(dec) => {
            if dec.verdict() == ReleaseVerdict::Deny {
                Err(PrivilegedAuditReason::ReleaseDenied {
                    decision_id: None,
                    reasons: dec
                        .deny_reasons()
                        .iter()
                        .map(|r| format!("{r:?}"))
                        .collect(),
                })
            } else {
                Err(PrivilegedAuditReason::ReleaseReviewRequired {
                    decision_id: None,
                    reasons: dec
                        .review_reasons()
                        .iter()
                        .map(|r| format!("{r:?}"))
                        .collect(),
                })
            }
        }
        Err(err) => Err(PrivilegedAuditReason::DeliveryWorkerError {
            detail: format!("ledger bridge classification failed: {err}"),
        }),
    }
}

fn stage_join_candidate(
    policy: &super::super::policy::ReleasePolicy,
    bridge_disclosure: &super::super::classifier::DisclosureDecision,
    submission: &ManagedJoinSubmission<'_>,
) -> Result<Box<super::super::staging::StagedPublicationCandidate>, PrivilegedAuditReason> {
    match stage_publication(&StagingRequest {
        policy,
        disclosure_decision: bridge_disclosure,
        staged_projection: submission.staged_projection,
        bundle: submission.bundle,
        renderer: submission.renderer,
        target: submission.staging_target,
        protected_markers: submission.protected_markers.clone(),
        limits: submission.staging_limits,
    }) {
        Ok(StagingOutcome::Staged(candidate)) => Ok(candidate),
        Ok(StagingOutcome::Blocked {
            verdict,
            deny_reasons,
            review_reasons,
            ..
        }) => {
            if verdict == ReleaseVerdict::Deny {
                Err(PrivilegedAuditReason::ReleaseDenied {
                    decision_id: None,
                    reasons: deny_reasons.iter().map(|r| format!("{r:?}")).collect(),
                })
            } else {
                Err(PrivilegedAuditReason::ReleaseReviewRequired {
                    decision_id: None,
                    reasons: review_reasons.iter().map(|r| format!("{r:?}")).collect(),
                })
            }
        }
        Err(err) => Err(PrivilegedAuditReason::DeliveryWorkerError {
            detail: format!("join staging error: {err}"),
        }),
    }
}

fn build_effective_commit_auth_request(
    auth_request: &ReleaseAuthRequest,
    policy: &super::super::policy::ReleasePolicy,
    decision: &JoinDisclosureDecision,
) -> ReleaseAuthRequest {
    let mut effective = auth_request.clone();
    let inv = decision.join_inventory().disclosure_inventory();
    let spec = policy.spec();
    for entry in inv.entries().values() {
        for src in entry
            .value_dependencies
            .iter()
            .chain(entry.hidden_dependencies.iter())
        {
            let canonical = src.canonical_id();
            if spec.exportable_fields.contains(&canonical) {
                effective.requested_fields.insert(canonical);
            } else if spec.exportable_fields.contains(&src.field_id) {
                effective.requested_fields.insert(src.field_id.clone());
            } else {
                effective.requested_fields.insert(canonical);
            }
        }
    }
    for assoc in inv.associations().values() {
        effective
            .requested_relationships
            .insert(assoc.required_relationship_label().to_owned());
    }
    effective
}

fn build_restricted_composition_input(
    mode: ReleaseMode,
    decision: &JoinDisclosureDecision,
    value_basis: &BranchValueBasis,
    known_units: &[KnownUnitDisclosure],
) -> Option<RestrictedCompositionInput> {
    if mode != ReleaseMode::RestrictedAggregate {
        return None;
    }
    let first = decision.checked_cells().first()?;
    let candidate_cells = decision
        .checked_cells()
        .iter()
        .enumerate()
        .map(|(idx, cell)| {
            CandidateCellComponent::from_checked(
                format!("join_cell_{idx}"),
                CandidateCellRole::Baseline,
                value_basis.clone(),
                cell.clone(),
            )
        })
        .collect();
    Some(RestrictedCompositionInput {
        cut_digest: first.cut_digest().to_owned(),
        measure_name: first.measure_name().to_owned(),
        time_basis: first.time_basis().to_owned(),
        unit_spec: first.unit_spec().clone(),
        candidate_cells,
        additional_known_units: known_units.to_vec(),
    })
}

fn build_ledger_bridge_queries(
    catalog_pair: &CheckedCatalogPair,
    candidate: &JoinCandidateSpec,
    decision: &JoinDisclosureDecision,
    prior_releases: &[super::super::classifier::PriorReleaseSummary],
    base_labels: &BTreeMap<String, String>,
) -> (
    Vec<CandidateQuerySpec>,
    BTreeMap<String, String>,
    Option<String>,
) {
    let lineage = decision.join_inventory().join_lineage();
    let hidden_join = HiddenJoinDependency {
        relationship_name: Some(lineage.relationship.clone()),
        left_key: lineage.left_key_fields.clone(),
        right_key: lineage.right_key_fields.clone(),
        target_relation: lineage.right_relation.clone(),
        presence_only: lineage.both_join_keys_dropped,
    };

    let left_root = build_relation_projection_root(
        &lineage.left_relation,
        decision.projected_left_fields(),
        &lineage.left_key_fields,
        lineage.has_grouping,
    );
    let left_ds_id = if decision.projected_right_fields().is_empty() {
        candidate.dataset_id.clone()
    } else {
        format!("{}__left", candidate.dataset_id)
    };
    let left_spec = CandidateQuerySpec {
        dataset_id: left_ds_id.clone(),
        query: QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: left_root,
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        },
        hidden_joins: vec![hidden_join],
        extra_surfaces: candidate.extra_surfaces.clone(),
        stable_references: candidate.stable_references.clone(),
    };

    let mut labels = base_labels.clone();
    let public_domains = collect_public_join_domains(catalog_pair, lineage);
    bind_prior_public_domain_labels(
        &left_ds_id,
        &lineage.relationship,
        &public_domains,
        prior_releases,
        &mut labels,
    );

    if decision.projected_right_fields().is_empty() {
        return (vec![left_spec], labels, None);
    }

    let right_ds_id = format!("{}__right", candidate.dataset_id);
    bind_prior_public_domain_labels(
        &right_ds_id,
        &lineage.relationship,
        &public_domains,
        prior_releases,
        &mut labels,
    );
    let right_root = build_relation_projection_root(
        &lineage.right_relation,
        decision.projected_right_fields(),
        &lineage.right_key_fields,
        false,
    );
    let right_spec = CandidateQuerySpec {
        dataset_id: right_ds_id.clone(),
        query: QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: right_root,
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        },
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };

    bind_pair_domain_labels(
        catalog_pair,
        &left_ds_id,
        &right_ds_id,
        lineage,
        &mut labels,
    );

    (
        vec![left_spec, right_spec],
        labels,
        Some(candidate.dataset_id.clone()),
    )
}

fn collect_public_join_domains(
    catalog_pair: &CheckedCatalogPair,
    lineage: &super::inventory::JoinMatchLineageSummary,
) -> BTreeSet<String> {
    let mut public_domains = BTreeSet::new();
    for key_ref in lineage
        .left_key_fields
        .iter()
        .chain(lineage.right_key_fields.iter())
    {
        if let Some(ev) = catalog_pair.field_evidence(&key_ref.relation, &key_ref.field_id)
            && let Some(domain) = &ev.domain
            && is_purely_public_join_domain(catalog_pair, &lineage.relationship, domain)
        {
            public_domains.insert(domain.clone());
        }
    }
    public_domains
}

fn bind_prior_public_domain_labels(
    ds_id: &str,
    relationship: &str,
    public_domains: &BTreeSet<String>,
    prior_releases: &[super::super::classifier::PriorReleaseSummary],
    labels: &mut BTreeMap<String, String>,
) {
    for prior in prior_releases {
        let (ds_a, ds_b) = if ds_id <= prior.dataset_id.as_str() {
            (ds_id, prior.dataset_id.as_str())
        } else {
            (prior.dataset_id.as_str(), ds_id)
        };
        for domain in public_domains {
            let assoc_id = format!("assoc.shared_token.{domain}.{ds_a}<->{ds_b}");
            labels
                .entry(assoc_id)
                .or_insert_with(|| relationship.to_owned());
        }
    }
}

fn bind_pair_domain_labels(
    catalog_pair: &CheckedCatalogPair,
    left_ds_id: &str,
    right_ds_id: &str,
    lineage: &super::inventory::JoinMatchLineageSummary,
    labels: &mut BTreeMap<String, String>,
) {
    let (ds_a, ds_b) = if left_ds_id <= right_ds_id {
        (left_ds_id, right_ds_id)
    } else {
        (right_ds_id, left_ds_id)
    };
    for key_ref in lineage
        .left_key_fields
        .iter()
        .chain(lineage.right_key_fields.iter())
    {
        if let Some(ev) = catalog_pair.field_evidence(&key_ref.relation, &key_ref.field_id)
            && let Some(domain) = &ev.domain
        {
            let assoc_id = format!("assoc.shared_token.{domain}.{ds_a}<->{ds_b}");
            labels
                .entry(assoc_id)
                .or_insert_with(|| lineage.relationship.clone());
        }
    }
}

fn build_relation_projection_root(
    relation: &str,
    projected_fields: &BTreeSet<String>,
    fallback_keys: &[SourceFieldRef],
    grouped: bool,
) -> QueryNode {
    let scan = QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: relation.to_owned(),
            schema_digest: None,
        },
    };
    let field_names: Vec<String> = if projected_fields.is_empty() {
        fallback_keys.iter().map(|k| k.field_id.clone()).collect()
    } else {
        projected_fields.iter().cloned().collect()
    };

    if grouped {
        let measures = field_names
            .iter()
            .map(|f| Measure {
                alias: format!("sum_{f}"),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: f.clone(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            })
            .collect();
        return QueryNode::Group {
            input: Box::new(scan),
            keys: Vec::new(),
            measures,
        };
    }

    let fields = field_names
        .iter()
        .map(|f| ProjectedField {
            alias: f.clone(),
            expr: Expr::Field {
                field_id: f.clone(),
                semantic_type: SemanticType::String,
            },
            semantic_type: SemanticType::String,
        })
        .collect();
    QueryNode::Project {
        input: Box::new(scan),
        fields,
    }
}

fn build_join_block_audit_reason(decision: &JoinDisclosureDecision) -> PrivilegedAuditReason {
    let join_inv_id = Some(decision.join_inventory().join_inventory_digest().to_owned());
    let mut lines: Vec<String> = Vec::new();
    for r in decision.deny_reasons() {
        lines.push(format_join_reason(r));
    }
    for r in decision.review_reasons() {
        lines.push(format_join_reason(r));
    }
    match decision.verdict() {
        ReleaseVerdict::Deny => PrivilegedAuditReason::ReleaseDenied {
            decision_id: join_inv_id,
            reasons: lines,
        },
        ReleaseVerdict::Review | ReleaseVerdict::Allow => {
            PrivilegedAuditReason::ReleaseReviewRequired {
                decision_id: join_inv_id,
                reasons: lines,
            }
        }
    }
}

fn format_join_reason(reason: &JoinDisclosureReason) -> String {
    match reason {
        JoinDisclosureReason::MissingRelationshipGrant {
            relationship,
            left_relation,
            right_relation,
            join_kind,
            direction,
        } => format!(
            "missing_relationship_grant: relationship={relationship} ({left_relation} {join_kind:?}/{direction:?} {right_relation})"
        ),
        JoinDisclosureReason::ForbiddenRelationshipGrant {
            relationship,
            grant_id,
        } => format!("forbidden_relationship_grant: relationship={relationship} grant={grant_id}"),
        JoinDisclosureReason::PriorAudienceFilesRequireReview {
            relationship,
            earlier_files,
        } => {
            let names: Vec<&str> = earlier_files
                .iter()
                .map(|f| f.artifact_name.as_str())
                .collect();
            format!(
                "prior_audience_files_require_review: relationship={relationship} files=[{}]",
                names.join(",")
            )
        }
        other => format!("{other:?}"),
    }
}

fn record_blocked(
    audit_log: &mut PrivilegedAuditLog,
    meta: AuditEntryMeta<'_>,
    reason: PrivilegedAuditReason,
    private_decision: Option<JoinDisclosureDecision>,
) -> ManagedJoinGateOutcome {
    audit_log.record_entry(meta, false, reason);
    ManagedJoinGateOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(meta.interface),
        committed_intent_id: None,
        delivered_bytes_count: 0,
        private_decision,
    }
}
