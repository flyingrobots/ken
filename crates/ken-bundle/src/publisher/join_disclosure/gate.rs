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

use ken_canon::decode_strict_json;
use ken_catalog::{
    CatalogV2, CheckedCatalogPair, EvidenceCatalogV1, catalog_digest_hex,
    evidence_catalog_digest_hex,
};
use ken_compiler::{
    DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, ExprV2, GroupKey, GroupKeyV2, JoinKind,
    JoinSide, Layer, Measure, MeasureV2, ProjectedField, QueryIr, QueryIrV2, QueryNode,
    QueryNodeV2, RelationRef, SemanticType, query_ir_v2_digest_hex,
};
use ken_numeric::EXACT_PROFILE_ID;
use serde_json::Value;

use crate::v2::{BundleRoleV2, EntryResolutionV2, PortableBundleV2, sha256_hex};

use super::super::authority::{ReleaseAuthRequest, ReleaseVerdict, SessionExportState};
use super::super::classifier::{
    AuxiliaryAssociation, CandidateQuerySpec, DisclosureClassifier, DisclosureContext,
    HiddenJoinDependency, SurfaceAttachment,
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
use super::super::inventory::{SourceFieldRef, SurfaceKind};
use super::super::policy::{ReleaseMode, ReleasePolicy};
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

        if let Err(reason) = verify_join_bundle_binding(submission, &join_decision) {
            return record_blocked(audit_log, meta, reason, Some(join_decision));
        }

        let effective_auth_req =
            build_effective_commit_auth_request(submission.auth_request, policy, &join_decision);
        let (bridge_queries, bridge_labels, package_id) = match build_ledger_bridge_queries(
            submission.catalog_pair,
            policy,
            submission.candidate,
            &join_decision,
            &context.prior_releases,
            submission.trusted_association_labels,
        ) {
            Ok(bridge) => bridge,
            Err(reason) => return record_blocked(audit_log, meta, reason, Some(join_decision)),
        };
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

fn bundle_binding_denied(
    decision: &JoinDisclosureDecision,
    detail: impl Into<String>,
) -> PrivilegedAuditReason {
    PrivilegedAuditReason::ReleaseDenied {
        decision_id: Some(decision.join_inventory().join_inventory_digest().to_owned()),
        reasons: vec![format!("bundle_binding_mismatch: {}", detail.into())],
    }
}

fn decode_embedded_json_entry(
    res: EntryResolutionV2<'_>,
    role_label: &str,
) -> Result<Value, String> {
    let EntryResolutionV2::Embedded { entry, bytes } = res else {
        return Err(format!("{role_label} entry must be embedded, not external"));
    };
    if sha256_hex(bytes) != entry.sha256 {
        return Err(format!(
            "{role_label} entry bytes digest disagreed with manifest sha256"
        ));
    }
    decode_strict_json(bytes).map_err(|err| format!("{role_label} entry invalid JSON: {err}"))
}

fn verify_join_bundle_binding(
    submission: &ManagedJoinSubmission<'_>,
    decision: &JoinDisclosureDecision,
) -> Result<(), PrivilegedAuditReason> {
    let expected_query_digest = decision.query_ir_v2_digest();
    if let Some(receipt) = &submission.candidate.join_receipt {
        if receipt.query_ir_digest != expected_query_digest {
            return Err(bundle_binding_denied(
                decision,
                "candidate join_receipt query_ir_digest disagreed with assessed QueryIrV2",
            ));
        }
        if receipt.base_catalog_digest != submission.catalog_pair.base_digest()
            || receipt.evidence_catalog_digest != submission.catalog_pair.companion_digest()
        {
            return Err(bundle_binding_denied(
                decision,
                "candidate join_receipt catalog digests disagreed with bound CheckedCatalogPair",
            ));
        }
    }

    if submission.staged_projection.is_some() {
        return Ok(());
    }

    verify_bundle_query_entry(submission, decision, expected_query_digest)?;
    verify_bundle_result_entry(submission, decision)?;
    verify_bundle_lineage_and_receipt_entries(submission, decision, expected_query_digest)?;
    verify_bundle_profile_and_catalog_entries(submission, decision)?;
    Ok(())
}

fn verify_bundle_query_entry(
    submission: &ManagedJoinSubmission<'_>,
    decision: &JoinDisclosureDecision,
    expected_query_digest: &str,
) -> Result<(), PrivilegedAuditReason> {
    let query_entries = submission.bundle.resolve_role(BundleRoleV2::Query);
    let [query_res] = query_entries.as_slice() else {
        return Err(bundle_binding_denied(
            decision,
            format!(
                "expected exactly one embedded Query entry, found {}",
                query_entries.len()
            ),
        ));
    };
    let query_val = decode_embedded_json_entry(*query_res, "Query")
        .map_err(|detail| bundle_binding_denied(decision, detail))?;
    let embedded_query: QueryIrV2 = serde_json::from_value(query_val).map_err(|err| {
        bundle_binding_denied(
            decision,
            format!("bundle Query entry is not a valid QueryIrV2: {err}"),
        )
    })?;
    let embedded_digest = query_ir_v2_digest_hex(&embedded_query).map_err(|err| {
        bundle_binding_denied(decision, format!("bundle Query entry digest failed: {err}"))
    })?;
    if embedded_query != submission.candidate.query || embedded_digest != expected_query_digest {
        return Err(bundle_binding_denied(
            decision,
            "bundle Query entry disagreed with assessed QueryIrV2 candidate",
        ));
    }
    Ok(())
}

fn extract_result_rows_and_digest(result_val: &Value) -> Result<(&[Value], Option<&str>), String> {
    match result_val {
        Value::Array(rows) => Ok((rows.as_slice(), None)),
        Value::Object(map) => {
            for key in map.keys() {
                if !matches!(key.as_str(), "rows" | "resultDigest" | "rowCount") {
                    return Err(format!(
                        "ExpectedResult envelope contained unexpected key {key:?}"
                    ));
                }
            }
            let Some(Value::Array(rows)) = map.get("rows") else {
                return Err("ExpectedResult envelope missing array field \"rows\"".to_owned());
            };
            if let Some(count_val) = map.get("rowCount") {
                let Some(count) = count_val.as_u64() else {
                    return Err(
                        "ExpectedResult envelope \"rowCount\" must be a non-negative integer"
                            .to_owned(),
                    );
                };
                if count != u64::try_from(rows.len()).unwrap_or(u64::MAX) {
                    return Err(
                        "ExpectedResult envelope \"rowCount\" disagreed with rows length"
                            .to_owned(),
                    );
                }
            }
            let result_digest = match map.get("resultDigest") {
                Some(Value::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return Err(
                        "ExpectedResult envelope \"resultDigest\" must be a string".to_owned()
                    );
                }
                None => None,
            };
            Ok((rows.as_slice(), result_digest))
        }
        _ => Err("ExpectedResult must be a JSON row array or result envelope object".to_owned()),
    }
}

fn verify_bundle_result_entry(
    submission: &ManagedJoinSubmission<'_>,
    decision: &JoinDisclosureDecision,
) -> Result<(), PrivilegedAuditReason> {
    let expected_cols = expected_output_columns_for_v2_query(
        submission.catalog_pair,
        &submission.candidate.query.root,
    )
    .ok_or_else(|| {
        bundle_binding_denied(
            decision,
            "unable to derive expected output columns from assessed QueryIrV2",
        )
    })?;

    let result_entries = submission.bundle.resolve_role(BundleRoleV2::ExpectedResult);
    let [result_res] = result_entries.as_slice() else {
        return Err(bundle_binding_denied(
            decision,
            format!(
                "expected exactly one embedded ExpectedResult entry, found {}",
                result_entries.len()
            ),
        ));
    };
    let result_val = decode_embedded_json_entry(*result_res, "ExpectedResult")
        .map_err(|detail| bundle_binding_denied(decision, detail))?;
    let (rows, embedded_result_digest) = extract_result_rows_and_digest(&result_val)
        .map_err(|detail| bundle_binding_denied(decision, detail))?;

    for (idx, row) in rows.iter().enumerate() {
        let Some(row_obj) = row.as_object() else {
            return Err(bundle_binding_denied(
                decision,
                format!("ExpectedResult row {idx} must be a JSON object"),
            ));
        };
        let row_cols: BTreeSet<String> = row_obj.keys().cloned().collect();
        if row_cols != expected_cols {
            return Err(bundle_binding_denied(
                decision,
                format!(
                    "ExpectedResult row {idx} columns disagreed with assessed QueryIrV2 projected schema"
                ),
            ));
        }
    }

    if let Some(receipt) = &submission.candidate.join_receipt {
        if rows.len() != receipt.row_lineages.len() {
            return Err(bundle_binding_denied(
                decision,
                "ExpectedResult row count disagreed with candidate join_receipt",
            ));
        }
        if let Some(digest) = embedded_result_digest
            && digest != receipt.result_digest
        {
            return Err(bundle_binding_denied(
                decision,
                "ExpectedResult resultDigest disagreed with candidate join_receipt",
            ));
        }
    }
    Ok(())
}

fn verify_bundle_lineage_and_receipt_entries(
    submission: &ManagedJoinSubmission<'_>,
    decision: &JoinDisclosureDecision,
    expected_query_digest: &str,
) -> Result<(), PrivilegedAuditReason> {
    let roles = [
        (BundleRoleV2::ExpectedLineage, "ExpectedLineage"),
        (BundleRoleV2::BaselineReceipt, "BaselineReceipt"),
        (BundleRoleV2::BranchReceipt, "BranchReceipt"),
    ];
    for (role, label) in roles {
        for res in submission.bundle.resolve_role(role) {
            let val = decode_embedded_json_entry(res, label)
                .map_err(|detail| bundle_binding_denied(decision, detail))?;
            let Some(obj) = val.as_object() else {
                return Err(bundle_binding_denied(
                    decision,
                    format!("{label} entry must be a JSON object"),
                ));
            };
            if let Some(qd) = obj.get("queryIrDigest")
                && qd.as_str() != Some(expected_query_digest)
            {
                return Err(bundle_binding_denied(
                    decision,
                    format!("{label} queryIrDigest disagreed with assessed QueryIrV2"),
                ));
            }
            if let Some(receipt) = &submission.candidate.join_receipt {
                if let Some(rd) = obj.get("receiptDigest")
                    && rd.as_str() != Some(receipt.receipt_digest.as_str())
                {
                    return Err(bundle_binding_denied(
                        decision,
                        format!("{label} receiptDigest disagreed with candidate join_receipt"),
                    ));
                }
                if let Some(ld) = obj.get("lineageDigest")
                    && ld.as_str() != Some(receipt.lineage_digest.as_str())
                {
                    return Err(bundle_binding_denied(
                        decision,
                        format!("{label} lineageDigest disagreed with candidate join_receipt"),
                    ));
                }
                if let Some(res_d) = obj.get("resultDigest")
                    && res_d.as_str() != Some(receipt.result_digest.as_str())
                {
                    return Err(bundle_binding_denied(
                        decision,
                        format!("{label} resultDigest disagreed with candidate join_receipt"),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn verify_bundle_profile_and_catalog_entries(
    submission: &ManagedJoinSubmission<'_>,
    decision: &JoinDisclosureDecision,
) -> Result<(), PrivilegedAuditReason> {
    for res in submission.bundle.resolve_role(BundleRoleV2::NumericProfile) {
        let val = decode_embedded_json_entry(res, "NumericProfile")
            .map_err(|detail| bundle_binding_denied(decision, detail))?;
        if let Some(prof) = val.get("numericProfile").and_then(Value::as_str)
            && prof != submission.candidate.query.numeric_profile
        {
            return Err(bundle_binding_denied(
                decision,
                "NumericProfile entry disagreed with assessed QueryIrV2 numeric_profile",
            ));
        }
    }
    for res in submission
        .bundle
        .resolve_role(BundleRoleV2::ExecutionProfile)
    {
        let val = decode_embedded_json_entry(res, "ExecutionProfile")
            .map_err(|detail| bundle_binding_denied(decision, detail))?;
        if let Some(prof) = val.get("executionProfile").and_then(Value::as_str)
            && prof != submission.candidate.query.execution_profile
        {
            return Err(bundle_binding_denied(
                decision,
                "ExecutionProfile entry disagreed with assessed QueryIrV2 execution_profile",
            ));
        }
    }
    for res in submission.bundle.resolve_role(BundleRoleV2::BaseCatalog) {
        let val = decode_embedded_json_entry(res, "BaseCatalog")
            .map_err(|detail| bundle_binding_denied(decision, detail))?;
        if val.get("relations").is_some() {
            let base: CatalogV2 = serde_json::from_value(val).map_err(|err| {
                bundle_binding_denied(decision, format!("invalid BaseCatalog entry: {err}"))
            })?;
            let digest = catalog_digest_hex(&base).map_err(|err| {
                bundle_binding_denied(decision, format!("BaseCatalog digest failed: {err}"))
            })?;
            if digest != submission.catalog_pair.base_digest() {
                return Err(bundle_binding_denied(
                    decision,
                    "BaseCatalog entry digest disagreed with bound CheckedCatalogPair",
                ));
            }
        }
    }
    for res in submission
        .bundle
        .resolve_role(BundleRoleV2::EvidenceCatalog)
    {
        let val = decode_embedded_json_entry(res, "EvidenceCatalog")
            .map_err(|detail| bundle_binding_denied(decision, detail))?;
        if let Some(bd) = val.get("baseCatalogDigest")
            && bd.as_str() != Some(submission.catalog_pair.base_digest())
        {
            return Err(bundle_binding_denied(
                decision,
                "EvidenceCatalog baseCatalogDigest disagreed with bound CheckedCatalogPair",
            ));
        }
        if val.get("relations").is_some() {
            let comp: EvidenceCatalogV1 = serde_json::from_value(val).map_err(|err| {
                bundle_binding_denied(decision, format!("invalid EvidenceCatalog entry: {err}"))
            })?;
            let digest = evidence_catalog_digest_hex(&comp).map_err(|err| {
                bundle_binding_denied(decision, format!("EvidenceCatalog digest failed: {err}"))
            })?;
            if digest != submission.catalog_pair.companion_digest() {
                return Err(bundle_binding_denied(
                    decision,
                    "EvidenceCatalog entry digest disagreed with bound CheckedCatalogPair",
                ));
            }
        }
    }
    Ok(())
}

fn expected_output_columns_for_v2_query(
    catalog_pair: &CheckedCatalogPair,
    node: &QueryNodeV2,
) -> Option<BTreeSet<String>> {
    match node {
        QueryNodeV2::Filter { input, .. }
        | QueryNodeV2::Sort { input, .. }
        | QueryNodeV2::Limit { input, .. } => {
            expected_output_columns_for_v2_query(catalog_pair, input)
        }
        QueryNodeV2::Project { fields, .. } => {
            Some(fields.iter().map(|f| f.alias.clone()).collect())
        }
        QueryNodeV2::Group { keys, measures, .. } => {
            let mut cols = BTreeSet::new();
            for k in keys {
                cols.insert(k.alias.clone());
            }
            for m in measures {
                cols.insert(m.alias.clone());
            }
            Some(cols)
        }
        QueryNodeV2::Join(join) => {
            let mut cols = BTreeSet::new();
            let left_rel = &join.left.scan_relation().name;
            let left_ev = catalog_pair.relation_evidence(left_rel)?;
            if join.kind == JoinKind::Anti {
                for field_id in left_ev.fields.keys() {
                    cols.insert(field_id.clone());
                }
            } else {
                for field_id in left_ev.fields.keys() {
                    cols.insert(format!("left.{field_id}"));
                }
                let right_rel = &join.right.scan_relation().name;
                let right_ev = catalog_pair.relation_evidence(right_rel)?;
                for field_id in right_ev.fields.keys() {
                    cols.insert(format!("right.{field_id}"));
                }
            }
            Some(cols)
        }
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
    policy: &ReleasePolicy,
    decision: &JoinDisclosureDecision,
) -> ReleaseAuthRequest {
    let mut effective = auth_request.clone();
    let inv = decision.join_inventory().disclosure_inventory();
    let spec = policy.spec();
    let mut all_sources = BTreeSet::new();
    for entry in inv.entries().values() {
        all_sources.extend(entry.value_dependencies.iter().cloned());
        all_sources.extend(entry.hidden_dependencies.iter().cloned());
    }
    all_sources.extend(
        inv.after_projection_graph()
            .hidden_context_dependencies
            .iter()
            .cloned(),
    );
    for src in &all_sources {
        let canonical = src.canonical_id();
        if spec.exportable_fields.contains(&canonical) {
            effective.requested_fields.insert(canonical);
        } else if spec.exportable_fields.contains(&src.field_id) {
            effective.requested_fields.insert(src.field_id.clone());
        } else {
            effective.requested_fields.insert(canonical);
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

type LedgerBridgeResult = (
    Vec<CandidateQuerySpec>,
    BTreeMap<String, String>,
    Option<String>,
);

fn wrap_bridge_query_ir(root: QueryNode) -> QueryIr {
    QueryIr {
        version: DATA_QUERY_IR_VERSION.to_owned(),
        root,
        parameters: BTreeMap::new(),
        numeric_profile: EXACT_PROFILE_ID.to_owned(),
        execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
    }
}

fn bridge_budget_denied(decision: &JoinDisclosureDecision) -> PrivilegedAuditReason {
    PrivilegedAuditReason::ReleaseDenied {
        decision_id: Some(decision.join_inventory().join_inventory_digest().to_owned()),
        reasons: vec![format!(
            "bridge_expr_node_budget_exceeded: limit={MAX_BRIDGE_EXPR_NODES}"
        )],
    }
}

fn build_ledger_bridge_queries(
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    candidate: &JoinCandidateSpec,
    decision: &JoinDisclosureDecision,
    prior_releases: &[super::super::classifier::PriorReleaseSummary],
    base_labels: &BTreeMap<String, String>,
) -> Result<LedgerBridgeResult, PrivilegedAuditReason> {
    let lineage = decision.join_inventory().join_lineage();
    let hidden_join = HiddenJoinDependency {
        relationship_name: Some(lineage.relationship.clone()),
        left_key: lineage.left_key_fields.clone(),
        right_key: lineage.right_key_fields.clone(),
        target_relation: lineage.right_relation.clone(),
        presence_only: lineage.both_join_keys_dropped,
    };

    let mut extra_surfaces = candidate.extra_surfaces.clone();
    let hidden_surface_fields = collect_non_projected_hidden_dependencies(decision);
    if !hidden_surface_fields.is_empty() {
        let location =
            unique_surface_location(&extra_surfaces, "metadata.join_hidden_dependencies");
        extra_surfaces.push(SurfaceAttachment {
            logical_location: location,
            surface_kind: SurfaceKind::Metadata,
            source_fields: hidden_surface_fields.clone(),
            stable_references: BTreeSet::new(),
            explicit_roles: BTreeSet::new(),
            association_label: Some(lineage.relationship.clone()),
            unclassified: false,
        });
    }

    let left_root = build_side_bridge_root(
        &lineage.left_relation,
        JoinSide::Left,
        &candidate.query.root,
        decision.projected_left_fields(),
    )
    .map_err(|_| bridge_budget_denied(decision))?;
    let left_ds_id = if decision.projected_right_fields().is_empty() {
        candidate.dataset_id.clone()
    } else {
        format!("{}__left", candidate.dataset_id)
    };
    let left_spec = CandidateQuerySpec {
        dataset_id: left_ds_id.clone(),
        query: wrap_bridge_query_ir(left_root),
        hidden_joins: vec![hidden_join],
        extra_surfaces,
        stable_references: candidate.stable_references.clone(),
    };

    let mut labels = base_labels.clone();
    let public_domains = collect_public_join_domains(catalog_pair, policy, lineage);
    bind_prior_public_domain_labels(
        &left_ds_id,
        &lineage.relationship,
        &public_domains,
        prior_releases,
        &mut labels,
    );

    if decision.projected_right_fields().is_empty() {
        return Ok((vec![left_spec], labels, None));
    }

    let right_ds_id = format!("{}__right", candidate.dataset_id);
    bind_prior_public_domain_labels(
        &right_ds_id,
        &lineage.relationship,
        &public_domains,
        prior_releases,
        &mut labels,
    );
    let right_root = build_side_bridge_root(
        &lineage.right_relation,
        JoinSide::Right,
        &candidate.query.root,
        decision.projected_right_fields(),
    )
    .map_err(|_| bridge_budget_denied(decision))?;
    let right_spec = CandidateQuerySpec {
        dataset_id: right_ds_id.clone(),
        query: wrap_bridge_query_ir(right_root),
        hidden_joins: Vec::new(),
        extra_surfaces: Vec::new(),
        stable_references: Vec::new(),
    };

    bind_pair_domain_labels(
        catalog_pair,
        &left_ds_id,
        &right_ds_id,
        lineage,
        &hidden_surface_fields,
        &mut labels,
    );

    Ok((
        vec![left_spec, right_spec],
        labels,
        Some(candidate.dataset_id.clone()),
    ))
}

fn collect_non_projected_hidden_dependencies(
    decision: &JoinDisclosureDecision,
) -> BTreeSet<SourceFieldRef> {
    let inv = decision.join_inventory().disclosure_inventory();
    let mut projected_value_deps = BTreeSet::new();
    let mut hidden_deps = BTreeSet::new();
    for entry in inv.entries().values() {
        projected_value_deps.extend(entry.value_dependencies.iter().cloned());
        hidden_deps.extend(entry.hidden_dependencies.iter().cloned());
    }
    hidden_deps.extend(
        inv.after_projection_graph()
            .hidden_context_dependencies
            .iter()
            .cloned(),
    );
    for projected in &projected_value_deps {
        hidden_deps.remove(projected);
    }
    hidden_deps
}

fn unique_surface_location(existing: &[SurfaceAttachment], base: &str) -> String {
    if !existing.iter().any(|s| s.logical_location == base) {
        return base.to_owned();
    }
    let mut idx = 0usize;
    loop {
        let candidate = format!("{base}.{idx}");
        if !existing.iter().any(|s| s.logical_location == candidate) {
            return candidate;
        }
        idx = idx.saturating_add(1);
    }
}

fn collect_public_join_domains(
    catalog_pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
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
            && is_purely_public_join_domain(
                catalog_pair,
                Some(policy),
                &lineage.relationship,
                domain,
            )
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
    hidden_surface_fields: &BTreeSet<SourceFieldRef>,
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
        .chain(hidden_surface_fields.iter())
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

/// Hard node-allocation budget for expression alias substitution and translation during
/// ledger bridge construction (`CR-4`), bounding exponential alias doubling (`x = AND(x, x)`).
const MAX_BRIDGE_EXPR_NODES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BridgeExprBudgetExceeded;

fn charge_bridge_node(budget: &mut usize) -> Result<(), BridgeExprBudgetExceeded> {
    let Some(next) = budget.checked_sub(1) else {
        return Err(BridgeExprBudgetExceeded);
    };
    *budget = next;
    Ok(())
}

fn clone_v2_expr_budgeted(
    expr: &ExprV2,
    budget: &mut usize,
) -> Result<ExprV2, BridgeExprBudgetExceeded> {
    charge_bridge_node(budget)?;
    match expr {
        ExprV2::JoinField { .. }
        | ExprV2::AliasRef { .. }
        | ExprV2::AggregateRef { .. }
        | ExprV2::Literal { .. } => Ok(expr.clone()),
        ExprV2::Compare { cmp, left, right } => Ok(ExprV2::Compare {
            cmp: *cmp,
            left: Box::new(clone_v2_expr_budgeted(left, budget)?),
            right: Box::new(clone_v2_expr_budgeted(right, budget)?),
        }),
        ExprV2::Boolean { bool_op, args } => {
            let mut cloned_args = Vec::with_capacity(args.len());
            for arg in args {
                cloned_args.push(clone_v2_expr_budgeted(arg, budget)?);
            }
            Ok(ExprV2::Boolean {
                bool_op: *bool_op,
                args: cloned_args,
            })
        }
        ExprV2::IsNull { input, negated } => Ok(ExprV2::IsNull {
            input: Box::new(clone_v2_expr_budgeted(input, budget)?),
            negated: *negated,
        }),
        ExprV2::In {
            input,
            values,
            negated,
        } => {
            let cloned_input = Box::new(clone_v2_expr_budgeted(input, budget)?);
            let mut cloned_values = Vec::with_capacity(values.len());
            for val in values {
                cloned_values.push(clone_v2_expr_budgeted(val, budget)?);
            }
            Ok(ExprV2::In {
                input: cloned_input,
                values: cloned_values,
                negated: *negated,
            })
        }
        ExprV2::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => Ok(ExprV2::Like {
            input: Box::new(clone_v2_expr_budgeted(input, budget)?),
            pattern: pattern.clone(),
            case_insensitive: *case_insensitive,
            negated: *negated,
        }),
    }
}

fn build_side_bridge_root(
    relation: &str,
    side: JoinSide,
    query_root: &QueryNodeV2,
    projected_fields: &BTreeSet<String>,
) -> Result<QueryNode, BridgeExprBudgetExceeded> {
    let scan = QueryNode::Scan {
        relation: RelationRef {
            layer: Layer::Silver,
            name: relation.to_owned(),
            schema_digest: None,
        },
    };

    let mut budget = MAX_BRIDGE_EXPR_NODES;
    if let Some((keys, measures, alias_map, surviving_aliases)) =
        find_outermost_group_context(query_root, &mut budget)?
    {
        return build_side_group_root(
            scan,
            side,
            keys,
            measures,
            &alias_map,
            surviving_aliases.as_ref(),
            projected_fields,
            &mut budget,
        );
    }

    if projected_fields.is_empty() {
        return Ok(QueryNode::Project {
            input: Box::new(scan),
            fields: Vec::new(),
        });
    }

    let fields = projected_fields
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
    Ok(QueryNode::Project {
        input: Box::new(scan),
        fields,
    })
}

type GroupContext<'a> = (
    &'a [GroupKeyV2],
    &'a [MeasureV2],
    BTreeMap<String, ExprV2>,
    Option<BTreeSet<String>>,
);

fn find_outermost_group_context<'a>(
    root: &'a QueryNodeV2,
    budget: &mut usize,
) -> Result<Option<GroupContext<'a>>, BridgeExprBudgetExceeded> {
    let mut cursor = root;
    let mut surviving_aliases: Option<BTreeSet<String>> = None;
    loop {
        match cursor {
            QueryNodeV2::Group {
                input,
                keys,
                measures,
            } => {
                let mut alias_map = BTreeMap::new();
                collect_inner_project_aliases(input, &mut alias_map, budget)?;
                return Ok(Some((keys, measures, alias_map, surviving_aliases)));
            }
            QueryNodeV2::Project { input, fields } => {
                let mut next = BTreeSet::new();
                for f in fields {
                    if surviving_aliases
                        .as_ref()
                        .is_none_or(|prev| prev.contains(&f.alias))
                    {
                        collect_v2_alias_refs(&f.expr, &mut next);
                    }
                }
                surviving_aliases = Some(next);
                cursor = input.as_ref();
            }
            QueryNodeV2::Filter { input, .. }
            | QueryNodeV2::Sort { input, .. }
            | QueryNodeV2::Limit { input, .. } => {
                cursor = input.as_ref();
            }
            QueryNodeV2::Join(_) => return Ok(None),
        }
    }
}

fn collect_inner_project_aliases(
    node: &QueryNodeV2,
    alias_map: &mut BTreeMap<String, ExprV2>,
    budget: &mut usize,
) -> Result<(), BridgeExprBudgetExceeded> {
    match node {
        QueryNodeV2::Project { input, fields } => {
            collect_inner_project_aliases(input, alias_map, budget)?;
            let mut next_map = BTreeMap::new();
            for f in fields {
                let substituted = substitute_v2_aliases(&f.expr, alias_map, budget)?;
                next_map.insert(f.alias.clone(), substituted);
            }
            *alias_map = next_map;
        }
        QueryNodeV2::Group {
            input,
            keys,
            measures,
        } => {
            collect_inner_project_aliases(input, alias_map, budget)?;
            let mut next_map = BTreeMap::new();
            for key in keys {
                let substituted = substitute_v2_aliases(&key.expr, alias_map, budget)?;
                next_map.insert(key.alias.clone(), substituted);
            }
            for measure in measures {
                if let Some(expr) = &measure.expr {
                    let substituted = substitute_v2_aliases(expr, alias_map, budget)?;
                    next_map.insert(measure.alias.clone(), substituted);
                }
            }
            *alias_map = next_map;
        }
        QueryNodeV2::Filter { input, .. }
        | QueryNodeV2::Sort { input, .. }
        | QueryNodeV2::Limit { input, .. } => {
            collect_inner_project_aliases(input, alias_map, budget)?;
        }
        QueryNodeV2::Join(_) => {}
    }
    Ok(())
}

fn substitute_v2_aliases(
    expr: &ExprV2,
    alias_map: &BTreeMap<String, ExprV2>,
    budget: &mut usize,
) -> Result<ExprV2, BridgeExprBudgetExceeded> {
    match expr {
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            if let Some(mapped) = alias_map.get(alias) {
                clone_v2_expr_budgeted(mapped, budget)
            } else {
                charge_bridge_node(budget)?;
                Ok(expr.clone())
            }
        }
        ExprV2::JoinField { .. } | ExprV2::Literal { .. } => {
            charge_bridge_node(budget)?;
            Ok(expr.clone())
        }
        ExprV2::Compare { cmp, left, right } => {
            charge_bridge_node(budget)?;
            Ok(ExprV2::Compare {
                cmp: *cmp,
                left: Box::new(substitute_v2_aliases(left, alias_map, budget)?),
                right: Box::new(substitute_v2_aliases(right, alias_map, budget)?),
            })
        }
        ExprV2::Boolean { bool_op, args } => {
            charge_bridge_node(budget)?;
            let mut substituted = Vec::with_capacity(args.len());
            for arg in args {
                substituted.push(substitute_v2_aliases(arg, alias_map, budget)?);
            }
            Ok(ExprV2::Boolean {
                bool_op: *bool_op,
                args: substituted,
            })
        }
        ExprV2::IsNull { input, negated } => {
            charge_bridge_node(budget)?;
            Ok(ExprV2::IsNull {
                input: Box::new(substitute_v2_aliases(input, alias_map, budget)?),
                negated: *negated,
            })
        }
        ExprV2::In {
            input,
            values,
            negated,
        } => {
            charge_bridge_node(budget)?;
            let sub_input = Box::new(substitute_v2_aliases(input, alias_map, budget)?);
            let mut sub_values = Vec::with_capacity(values.len());
            for val in values {
                sub_values.push(substitute_v2_aliases(val, alias_map, budget)?);
            }
            Ok(ExprV2::In {
                input: sub_input,
                values: sub_values,
                negated: *negated,
            })
        }
        ExprV2::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => {
            charge_bridge_node(budget)?;
            Ok(ExprV2::Like {
                input: Box::new(substitute_v2_aliases(input, alias_map, budget)?),
                pattern: pattern.clone(),
                case_insensitive: *case_insensitive,
                negated: *negated,
            })
        }
    }
}

fn collect_v2_alias_refs(expr: &ExprV2, out: &mut BTreeSet<String>) {
    match expr {
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            out.insert(alias.clone());
        }
        ExprV2::JoinField { .. } | ExprV2::Literal { .. } => {}
        ExprV2::Compare { left, right, .. } => {
            collect_v2_alias_refs(left, out);
            collect_v2_alias_refs(right, out);
        }
        ExprV2::Boolean { args, .. } => {
            for arg in args {
                collect_v2_alias_refs(arg, out);
            }
        }
        ExprV2::IsNull { input, .. } | ExprV2::Like { input, .. } => {
            collect_v2_alias_refs(input, out);
        }
        ExprV2::In { input, values, .. } => {
            collect_v2_alias_refs(input, out);
            for v in values {
                collect_v2_alias_refs(v, out);
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "mirrors outer Group keys and measures into a budgeted per-side v1 bridge query"
)]
fn build_side_group_root(
    scan: QueryNode,
    side: JoinSide,
    keys: &[GroupKeyV2],
    measures: &[MeasureV2],
    alias_map: &BTreeMap<String, ExprV2>,
    surviving_aliases: Option<&BTreeSet<String>>,
    projected_fields: &BTreeSet<String>,
    budget: &mut usize,
) -> Result<QueryNode, BridgeExprBudgetExceeded> {
    let mut used_aliases = BTreeSet::new();
    let v1_keys = mirror_group_keys_for_side(
        side,
        keys,
        alias_map,
        surviving_aliases,
        projected_fields,
        &mut used_aliases,
        budget,
    )?;
    let v1_measures = mirror_measures_for_side(
        side,
        measures,
        alias_map,
        surviving_aliases,
        projected_fields,
        &mut used_aliases,
        budget,
    )?;

    if v1_keys.is_empty() && v1_measures.is_empty() {
        return Ok(QueryNode::Project {
            input: Box::new(scan),
            fields: Vec::new(),
        });
    }

    Ok(QueryNode::Group {
        input: Box::new(scan),
        keys: v1_keys,
        measures: v1_measures,
    })
}

fn mirror_group_keys_for_side(
    side: JoinSide,
    keys: &[GroupKeyV2],
    alias_map: &BTreeMap<String, ExprV2>,
    surviving_aliases: Option<&BTreeSet<String>>,
    projected_fields: &BTreeSet<String>,
    used_aliases: &mut BTreeSet<String>,
    budget: &mut usize,
) -> Result<Vec<GroupKey>, BridgeExprBudgetExceeded> {
    let mut v1_keys = Vec::new();
    for key in keys {
        if surviving_aliases.is_some_and(|set| !set.contains(&key.alias)) {
            continue;
        }
        let mut refs = Vec::new();
        let mut visited = BTreeSet::new();
        collect_expr_side_fields(&key.expr, alias_map, &mut visited, &mut refs, budget)?;
        let side_fields: Vec<(String, SemanticType)> = refs
            .iter()
            .filter(|(s, f, _)| *s == side && projected_fields.contains(f))
            .map(|(_, f, ty)| (f.clone(), *ty))
            .collect();
        if side_fields.is_empty() {
            continue;
        }
        let all_same_side = refs
            .iter()
            .all(|(s, f, _)| *s == side && projected_fields.contains(f));
        if all_same_side
            && let Some(v1_expr) =
                translate_v2_expr_for_side(&key.expr, side, alias_map, &mut visited, budget)?
        {
            let alias = alloc_unique_alias(used_aliases, &key.alias);
            v1_keys.push(GroupKey {
                alias,
                expr: v1_expr,
            });
        } else {
            for (field_id, semantic_type) in side_fields {
                let alias = alloc_unique_alias(used_aliases, &format!("{}_{field_id}", key.alias));
                v1_keys.push(GroupKey {
                    alias,
                    expr: Expr::Field {
                        field_id,
                        semantic_type,
                    },
                });
            }
        }
    }
    Ok(v1_keys)
}

fn mirror_measures_for_side(
    side: JoinSide,
    measures: &[MeasureV2],
    alias_map: &BTreeMap<String, ExprV2>,
    surviving_aliases: Option<&BTreeSet<String>>,
    projected_fields: &BTreeSet<String>,
    used_aliases: &mut BTreeSet<String>,
    budget: &mut usize,
) -> Result<Vec<Measure>, BridgeExprBudgetExceeded> {
    let mut v1_measures = Vec::new();
    for measure in measures {
        if surviving_aliases.is_some_and(|set| !set.contains(&measure.alias)) {
            continue;
        }
        let Some(expr) = &measure.expr else {
            if side == JoinSide::Left {
                let alias = alloc_unique_alias(used_aliases, &measure.alias);
                v1_measures.push(Measure {
                    alias,
                    op: measure.op,
                    expr: None,
                    semantic_type: measure.semantic_type,
                });
            }
            continue;
        };
        let mut refs = Vec::new();
        let mut visited = BTreeSet::new();
        collect_expr_side_fields(expr, alias_map, &mut visited, &mut refs, budget)?;
        if refs.is_empty() {
            if side == JoinSide::Left
                && let Some(v1_expr) =
                    translate_v2_expr_for_side(expr, side, alias_map, &mut visited, budget)?
            {
                let alias = alloc_unique_alias(used_aliases, &measure.alias);
                v1_measures.push(Measure {
                    alias,
                    op: measure.op,
                    expr: Some(v1_expr),
                    semantic_type: measure.semantic_type,
                });
            }
            continue;
        }
        let side_fields: Vec<(String, SemanticType)> = refs
            .iter()
            .filter(|(s, f, _)| *s == side && projected_fields.contains(f))
            .map(|(_, f, ty)| (f.clone(), *ty))
            .collect();
        if side_fields.is_empty() {
            continue;
        }
        let all_same_side = refs
            .iter()
            .all(|(s, f, _)| *s == side && projected_fields.contains(f));
        if all_same_side
            && let Some(v1_expr) =
                translate_v2_expr_for_side(expr, side, alias_map, &mut visited, budget)?
        {
            let alias = alloc_unique_alias(used_aliases, &measure.alias);
            v1_measures.push(Measure {
                alias,
                op: measure.op,
                expr: Some(v1_expr),
                semantic_type: measure.semantic_type,
            });
        } else {
            for (field_id, semantic_type) in side_fields {
                let alias =
                    alloc_unique_alias(used_aliases, &format!("{}_{field_id}", measure.alias));
                v1_measures.push(Measure {
                    alias,
                    op: measure.op,
                    expr: Some(Expr::Field {
                        field_id,
                        semantic_type,
                    }),
                    semantic_type: measure.semantic_type,
                });
            }
        }
    }
    Ok(v1_measures)
}

fn alloc_unique_alias(used: &mut BTreeSet<String>, base: &str) -> String {
    if used.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut idx = 0usize;
    loop {
        let candidate = format!("{base}_{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx = idx.saturating_add(1);
    }
}

fn collect_expr_side_fields(
    expr: &ExprV2,
    alias_map: &BTreeMap<String, ExprV2>,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<(JoinSide, String, SemanticType)>,
    budget: &mut usize,
) -> Result<(), BridgeExprBudgetExceeded> {
    charge_bridge_node(budget)?;
    match expr {
        ExprV2::JoinField {
            side,
            field_id,
            semantic_type,
        } => out.push((*side, field_id.clone(), *semantic_type)),
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            if visited.insert(alias.clone()) {
                let res = if let Some(mapped) = alias_map.get(alias) {
                    collect_expr_side_fields(mapped, alias_map, visited, out, budget)
                } else {
                    Ok(())
                };
                visited.remove(alias);
                res?;
            }
        }
        ExprV2::Literal { .. } => {}
        ExprV2::Compare { left, right, .. } => {
            collect_expr_side_fields(left, alias_map, visited, out, budget)?;
            collect_expr_side_fields(right, alias_map, visited, out, budget)?;
        }
        ExprV2::Boolean { args, .. } => {
            for arg in args {
                collect_expr_side_fields(arg, alias_map, visited, out, budget)?;
            }
        }
        ExprV2::IsNull { input, .. } | ExprV2::Like { input, .. } => {
            collect_expr_side_fields(input, alias_map, visited, out, budget)?;
        }
        ExprV2::In { input, values, .. } => {
            collect_expr_side_fields(input, alias_map, visited, out, budget)?;
            for v in values {
                collect_expr_side_fields(v, alias_map, visited, out, budget)?;
            }
        }
    }
    Ok(())
}

fn translate_v2_expr_slice(
    exprs: &[ExprV2],
    target_side: JoinSide,
    alias_map: &BTreeMap<String, ExprV2>,
    visited: &mut BTreeSet<String>,
    budget: &mut usize,
) -> Result<Option<Vec<Expr>>, BridgeExprBudgetExceeded> {
    let mut translated = Vec::with_capacity(exprs.len());
    for expr in exprs {
        let Some(item) = translate_v2_expr_for_side(expr, target_side, alias_map, visited, budget)?
        else {
            return Ok(None);
        };
        translated.push(item);
    }
    Ok(Some(translated))
}

fn translate_v2_expr_for_side(
    expr: &ExprV2,
    target_side: JoinSide,
    alias_map: &BTreeMap<String, ExprV2>,
    visited: &mut BTreeSet<String>,
    budget: &mut usize,
) -> Result<Option<Expr>, BridgeExprBudgetExceeded> {
    charge_bridge_node(budget)?;
    match expr {
        ExprV2::JoinField {
            side,
            field_id,
            semantic_type,
        } => Ok((*side == target_side).then(|| Expr::Field {
            field_id: field_id.clone(),
            semantic_type: *semantic_type,
        })),
        ExprV2::AliasRef { alias, .. } | ExprV2::AggregateRef { alias, .. } => {
            if !visited.insert(alias.clone()) {
                return Ok(None);
            }
            let translated = if let Some(mapped) = alias_map.get(alias) {
                translate_v2_expr_for_side(mapped, target_side, alias_map, visited, budget)
            } else {
                Ok(None)
            };
            visited.remove(alias);
            translated
        }
        ExprV2::Literal { value } => Ok(Some(Expr::Literal {
            value: value.clone(),
        })),
        ExprV2::Compare { cmp, left, right } => {
            let (Some(l), Some(r)) = (
                translate_v2_expr_for_side(left, target_side, alias_map, visited, budget)?,
                translate_v2_expr_for_side(right, target_side, alias_map, visited, budget)?,
            ) else {
                return Ok(None);
            };
            Ok(Some(Expr::Compare {
                cmp: *cmp,
                left: Box::new(l),
                right: Box::new(r),
            }))
        }
        ExprV2::Boolean { bool_op, args } => {
            Ok(
                translate_v2_expr_slice(args, target_side, alias_map, visited, budget)?.map(
                    |translated| Expr::Boolean {
                        bool_op: *bool_op,
                        args: translated,
                    },
                ),
            )
        }
        ExprV2::IsNull { input, negated } => {
            Ok(
                translate_v2_expr_for_side(input, target_side, alias_map, visited, budget)?.map(
                    |inner| Expr::IsNull {
                        input: Box::new(inner),
                        negated: *negated,
                    },
                ),
            )
        }
        ExprV2::In {
            input,
            values,
            negated,
        } => {
            let (Some(inner), Some(translated_values)) = (
                translate_v2_expr_for_side(input, target_side, alias_map, visited, budget)?,
                translate_v2_expr_slice(values, target_side, alias_map, visited, budget)?,
            ) else {
                return Ok(None);
            };
            Ok(Some(Expr::In {
                input: Box::new(inner),
                values: translated_values,
                negated: *negated,
            }))
        }
        ExprV2::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => Ok(
            translate_v2_expr_for_side(input, target_side, alias_map, visited, budget)?.map(
                |inner| Expr::Like {
                    input: Box::new(inner),
                    pattern: pattern.clone(),
                    case_insensitive: *case_insensitive,
                    negated: *negated,
                },
            ),
        ),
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

#[cfg(test)]
mod tests {
    use super::*;
    use ken_compiler::{
        AggregateOp, CompareOp, JoinDirection, JoinEqualityPair, JoinKind, JoinNode, JoinOperand,
        ProjectedFieldV2,
    };

    fn sample_join() -> QueryNodeV2 {
        QueryNodeV2::Join(JoinNode {
            kind: JoinKind::Inner,
            relationship: "purchase".to_owned(),
            direction: JoinDirection::Forward,
            left: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Order".to_owned(),
                    schema_digest: None,
                },
            },
            right: JoinOperand::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "Customer".to_owned(),
                    schema_digest: None,
                },
            },
            equality_pairs: vec![JoinEqualityPair {
                left_field: "buyer".to_owned(),
                right_field: "id".to_owned(),
            }],
        })
    }

    #[test]
    fn stacked_renaming_projects_above_group_preserve_count_measure_and_drop_unreferenced_keys() {
        let root = QueryNodeV2::Project {
            input: Box::new(QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Group {
                    input: Box::new(sample_join()),
                    keys: vec![
                        GroupKeyV2 {
                            alias: "kept_key".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "public_label".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                        GroupKeyV2 {
                            alias: "dropped_key".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                        },
                    ],
                    measures: vec![MeasureV2 {
                        alias: "cnt".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    }],
                }),
                fields: vec![
                    ProjectedFieldV2 {
                        alias: "mid_key".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "kept_key".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    },
                    ProjectedFieldV2 {
                        alias: "mid_cnt".to_owned(),
                        expr: ExprV2::AggregateRef {
                            alias: "cnt".to_owned(),
                            agg: AggregateOp::Count,
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    },
                    ProjectedFieldV2 {
                        alias: "mid_unused".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "dropped_key".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    },
                ],
            }),
            fields: vec![
                ProjectedFieldV2 {
                    alias: "out_key".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "mid_key".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedFieldV2 {
                    alias: "out_cnt".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "mid_cnt".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        };

        let projected_left = BTreeSet::from(["public_label".to_owned(), "cents".to_owned()]);
        let left_bridge = build_side_bridge_root("Order", JoinSide::Left, &root, &projected_left)
            .expect("bridge within budget");
        assert!(
            matches!(
                &left_bridge,
                QueryNode::Group { keys, measures, .. }
                    if keys.len() == 1
                        && keys[0].alias == "kept_key"
                        && measures.len() == 1
                        && measures[0].alias == "cnt"
                        && measures[0].op == AggregateOp::Count
            ),
            "expected preserved kept_key and cnt measure in left bridge, got {left_bridge:?}"
        );
    }

    #[test]
    fn cycle_guard_stops_cyclic_alias_maps_and_allows_diamond_alias_reuse() {
        let cyclic_map = BTreeMap::from([
            (
                "a".to_owned(),
                ExprV2::AliasRef {
                    alias: "b".to_owned(),
                    semantic_type: SemanticType::String,
                },
            ),
            (
                "b".to_owned(),
                ExprV2::AliasRef {
                    alias: "a".to_owned(),
                    semantic_type: SemanticType::String,
                },
            ),
        ]);
        let start = ExprV2::AliasRef {
            alias: "a".to_owned(),
            semantic_type: SemanticType::String,
        };
        let mut refs = Vec::new();
        let mut visited = BTreeSet::new();
        let mut budget = MAX_BRIDGE_EXPR_NODES;
        collect_expr_side_fields(&start, &cyclic_map, &mut visited, &mut refs, &mut budget)
            .expect("within budget");
        assert_eq!(refs, Vec::new());
        assert_eq!(visited, BTreeSet::new());
        assert_eq!(
            translate_v2_expr_for_side(
                &start,
                JoinSide::Left,
                &cyclic_map,
                &mut visited,
                &mut budget
            ),
            Ok(None)
        );
        assert_eq!(visited, BTreeSet::new());

        let diamond_map = BTreeMap::from([(
            "x".to_owned(),
            ExprV2::JoinField {
                side: JoinSide::Left,
                field_id: "public_label".to_owned(),
                semantic_type: SemanticType::String,
            },
        )]);
        let diamond_expr = ExprV2::Compare {
            cmp: CompareOp::Eq,
            left: Box::new(ExprV2::AliasRef {
                alias: "x".to_owned(),
                semantic_type: SemanticType::String,
            }),
            right: Box::new(ExprV2::AliasRef {
                alias: "x".to_owned(),
                semantic_type: SemanticType::String,
            }),
        };
        let mut diamond_refs = Vec::new();
        collect_expr_side_fields(
            &diamond_expr,
            &diamond_map,
            &mut visited,
            &mut diamond_refs,
            &mut budget,
        )
        .expect("within budget");
        assert_eq!(diamond_refs.len(), 2);
        let translated = translate_v2_expr_for_side(
            &diamond_expr,
            JoinSide::Left,
            &diamond_map,
            &mut visited,
            &mut budget,
        )
        .expect("within budget");
        assert!(
            matches!(
                translated,
                Some(Expr::Compare {
                    cmp: CompareOp::Eq,
                    ..
                })
            ),
            "diamond alias reuse must translate both operands cleanly, got {translated:?}"
        );
    }

    fn sample_inner_group() -> QueryNodeV2 {
        QueryNodeV2::Group {
            input: Box::new(sample_join()),
            keys: vec![GroupKeyV2 {
                alias: "grp_region".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Right,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![
                MeasureV2 {
                    alias: "max_order_id".to_owned(),
                    op: AggregateOp::Max,
                    expr: Some(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "id".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    semantic_type: SemanticType::String,
                },
                MeasureV2 {
                    alias: "region_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        }
    }

    #[test]
    fn stacked_group_over_group_resolves_aggregate_ref_measures() {
        let direct_root = QueryNodeV2::Group {
            input: Box::new(sample_inner_group()),
            keys: vec![GroupKeyV2 {
                alias: "order_bucket".to_owned(),
                expr: ExprV2::AggregateRef {
                    alias: "max_order_id".to_owned(),
                    agg: AggregateOp::Max,
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "grand_cents".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::AggregateRef {
                    alias: "region_cents".to_owned(),
                    agg: AggregateOp::Sum,
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let projected_left = BTreeSet::from(["id".to_owned(), "cents".to_owned()]);
        let direct_bridge =
            build_side_bridge_root("Order", JoinSide::Left, &direct_root, &projected_left)
                .expect("bridge within budget");
        assert!(
            matches!(
                &direct_bridge,
                QueryNode::Group { keys, measures, .. }
                    if keys.len() == 1
                        && keys[0].alias == "order_bucket"
                        && matches!(&keys[0].expr, Expr::Field { field_id, .. } if field_id == "id")
                        && measures.len() == 1
                        && measures[0].alias == "grand_cents"
                        && matches!(&measures[0].expr, Some(Expr::Field { field_id, .. }) if field_id == "cents")
            ),
            "expected Order.id key and Order.cents measure in stacked Group bridge, got {direct_bridge:?}"
        );
    }

    #[test]
    fn stacked_group_over_project_over_group_resolves_realiased_aggregate_refs() {
        let via_project_root = QueryNodeV2::Group {
            input: Box::new(QueryNodeV2::Project {
                input: Box::new(sample_inner_group()),
                fields: vec![
                    ProjectedFieldV2 {
                        alias: "mid_id".to_owned(),
                        expr: ExprV2::AggregateRef {
                            alias: "max_order_id".to_owned(),
                            agg: AggregateOp::Max,
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    },
                    ProjectedFieldV2 {
                        alias: "mid_cents".to_owned(),
                        expr: ExprV2::AggregateRef {
                            alias: "region_cents".to_owned(),
                            agg: AggregateOp::Sum,
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    },
                ],
            }),
            keys: vec![GroupKeyV2 {
                alias: "order_bucket".to_owned(),
                expr: ExprV2::AliasRef {
                    alias: "mid_id".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "grand_cents".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::AliasRef {
                    alias: "mid_cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let projected_left = BTreeSet::from(["id".to_owned(), "cents".to_owned()]);
        let project_bridge =
            build_side_bridge_root("Order", JoinSide::Left, &via_project_root, &projected_left)
                .expect("bridge within budget");
        assert!(
            matches!(
                &project_bridge,
                QueryNode::Group { keys, measures, .. }
                    if keys.len() == 1
                        && keys[0].alias == "order_bucket"
                        && matches!(&keys[0].expr, Expr::Field { field_id, .. } if field_id == "id")
                        && measures.len() == 1
                        && measures[0].alias == "grand_cents"
                        && matches!(&measures[0].expr, Some(Expr::Field { field_id, .. }) if field_id == "cents")
            ),
            "expected Order.id key and Order.cents measure in Group(Project(Group)) bridge, got {project_bridge:?}"
        );
    }

    #[test]
    fn cr5_keyless_stacked_group_sum_over_aggregate_ref_subtotal_preserves_cents() {
        let inner = QueryNodeV2::Group {
            input: Box::new(sample_join()),
            keys: vec![GroupKeyV2 {
                alias: "grp_region".to_owned(),
                expr: ExprV2::JoinField {
                    side: JoinSide::Right,
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![MeasureV2 {
                alias: "subtotal".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let outer = QueryNodeV2::Group {
            input: Box::new(inner),
            keys: Vec::new(),
            measures: vec![MeasureV2 {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(ExprV2::AggregateRef {
                    alias: "subtotal".to_owned(),
                    agg: AggregateOp::Sum,
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };

        let projected_left = BTreeSet::from(["cents".to_owned()]);
        let left_bridge = build_side_bridge_root("Order", JoinSide::Left, &outer, &projected_left)
            .expect("bridge within budget");
        assert!(
            matches!(
                &left_bridge,
                QueryNode::Group { keys, measures, .. }
                    if keys.is_empty()
                        && measures.len() == 1
                        && measures[0].alias == "total"
                        && measures[0].op == AggregateOp::Sum
                        && matches!(&measures[0].expr, Some(Expr::Field { field_id, .. }) if field_id == "cents")
            ),
            "expected keyless Group(total = Sum(Order.cents)) in left bridge, got {left_bridge:?}"
        );
    }

    #[test]
    fn cr4_doubling_projection_chain_respects_expr_node_budget() {
        let mut node = QueryNodeV2::Project {
            input: Box::new(sample_join()),
            fields: vec![ProjectedFieldV2 {
                alias: "x".to_owned(),
                expr: ExprV2::IsNull {
                    input: Box::new(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "public_label".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    negated: true,
                },
                semantic_type: SemanticType::Bool,
            }],
        };
        for _ in 0..20 {
            node = QueryNodeV2::Project {
                input: Box::new(node),
                fields: vec![ProjectedFieldV2 {
                    alias: "x".to_owned(),
                    expr: ExprV2::Boolean {
                        bool_op: ken_compiler::BooleanOp::And,
                        args: vec![
                            ExprV2::AliasRef {
                                alias: "x".to_owned(),
                                semantic_type: SemanticType::Bool,
                            },
                            ExprV2::AliasRef {
                                alias: "x".to_owned(),
                                semantic_type: SemanticType::Bool,
                            },
                        ],
                    },
                    semantic_type: SemanticType::Bool,
                }],
            };
        }
        let mut alias_map = BTreeMap::new();
        let mut budget = MAX_BRIDGE_EXPR_NODES;
        let res = collect_inner_project_aliases(&node, &mut alias_map, &mut budget);
        assert_eq!(
            res,
            Err(BridgeExprBudgetExceeded),
            "20-stage doubling projection chain must fail closed when node budget is exhausted"
        );
        assert_eq!(budget, 0, "budget must be exhausted cleanly at 0");
    }
}
