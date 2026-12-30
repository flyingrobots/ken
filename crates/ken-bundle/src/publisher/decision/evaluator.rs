//! Whole-candidate publisher release evaluation (`RFC 12` §2, §4–§6, `DC05`, `U08`).
//!
//! Combines fresh `U05` overlapping-audience history resolution, fresh `U01`
//! policy/grant authorization, fresh `U02` disclosure classification and
//! cross-release linkage checks, `U07` immutable staged byte binding, and
//! (for `RestrictedAggregate`) joint `U04` residual membership-class checks
//! across prior exposures, baseline, overlays, comparisons, and independent deltas.

use std::collections::{BTreeMap, BTreeSet};

use ken_catalog::CheckedCatalogPair;

use crate::v2::sha256_hex;

use super::super::authority::{
    AuthReason, HistoryAvailability, OverlapResolution, PublicReleaseStatus, QueryAccessState,
    ReleaseAuthRequest, ReleaseAuthorizer, ReleaseVerdict,
};
use super::super::classifier::{
    AuxiliaryAssociation, CandidateQuerySpec, DisclosureClassifier, DisclosureContext,
    DisclosureDecision, DisclosureReason,
};
use super::super::history::{
    DomainHeadBinding, HistoryQueryRequest, HistoryResolutionOutcome, OverlapIndex,
    ProtectedHistoryLedger, ProtectedHistorySnapshot, resolve_history_snapshot,
};
use super::super::policy::{ReleaseMode, ReleasePolicy};
use super::super::projection::StagedProjection;
use super::super::residual_classes::ResidualClassReport;
use super::super::staging::{StagedPublicationCandidate, StagingOutcome};
use super::composition::{
    CandidateCellPayload, CandidateCellRole, CrossPolicyComparisonContext, ProtectedWitnessStore,
    RestrictedCompositionInput, evaluate_restricted_composition,
};
use super::record::{
    AuthorizationSnapshotBinding, DecisionPhase, DecisionReason, DeliveryAuthorityState,
    ProjectedIdentitiesBinding, ReleaseCoverageBinding, ReleaseDecision, ReleaseDecisionParts,
    ReleaseEvaluationError, SourceIdentitiesBinding, StagedSubjectBinding, validate_decision_id,
};

/// Staged publication input passed into [`evaluate_release`].
#[derive(Debug, Clone, Copy)]
pub enum StagedCandidateInput<'a> {
    /// Immutable private candidate produced by `U07` byte accounting.
    Staged(&'a StagedPublicationCandidate),
    /// Blocking `U07` staging outcome recorded as an early refusal without fabricating a subject digest.
    Blocked(&'a StagingOutcome),
    /// Private staging was not reached (early refusal without fabricating a subject digest).
    NotReached,
}

/// Complete trusted-publisher evaluation request for `ken.release-decision/v1` (`U08`).
#[derive(Debug, Clone)]
pub struct ReleaseEvaluationRequest<'a> {
    /// Publisher-issued request identifier bound to destination and candidate bytes.
    pub request_id: String,
    /// Package identifier used when `candidate_queries.len() > 1`.
    pub package_id: Option<String>,
    /// Subject authorization coordinates re-evaluated fresh against `authorizer`.
    pub auth_request: &'a ReleaseAuthRequest,
    /// Trusted policy registry and independent `U01` authorizer.
    pub authorizer: &'a ReleaseAuthorizer,
    /// Verified base + evidence catalog pair for fresh `U02` classification and linkage recheck.
    pub catalog_pair: &'a CheckedCatalogPair,
    /// One or more logical candidate queries (single query or multi-dataset/branch package).
    pub candidate_queries: &'a [CandidateQuerySpec],
    /// Declared auxiliary associations checked alongside prior releases from history.
    pub auxiliary_associations: &'a [AuxiliaryAssociation],
    /// Trusted publisher association-label overrides from policy owner (never untrusted input).
    pub trusted_association_labels: &'a BTreeMap<String, String>,
    /// Verified query admission and coverage outcome bound into the decision.
    pub coverage: ReleaseCoverageBinding,
    /// Ordered source cut digests participating in this candidate.
    pub source_cut_digests: BTreeSet<String>,
    /// Optional parent investigation `artifactDigest` for a counterfactual child branch.
    pub parent_artifact_digest: Option<String>,
    /// Optional canonical `ken.scenario/v1` digest.
    pub scenario_digest: Option<String>,
    /// Optional canonical `ken.assertion-overlay/v1` digest.
    pub overlay_digest: Option<String>,
    /// Optional canonical `ken.branch-receipt/v1` digest.
    pub branch_receipt_digest: Option<String>,
    /// Optional bound `U06` staged projection supplying fresh-cut and private mapping identities.
    pub staged_projection: Option<&'a StagedProjection>,
    /// Versioned `U05` overlap index.
    pub history_index: &'a OverlapIndex,
    /// Protected `U05` prior-exposure ledger.
    pub history_ledger: &'a ProtectedHistoryLedger,
    /// `U05` history query coordinates (must bind the same audience, policy, and composition domain).
    pub history_request: &'a HistoryQueryRequest,
    /// Protected witness store mapping prior exposures to their private cell/known-unit witnesses.
    pub witness_store: &'a ProtectedWitnessStore,
    /// Immutable `U07` staged candidate or early refusal status.
    pub staged_candidate: StagedCandidateInput<'a>,
    /// Exact-sum candidate cells and value-basis declarations (required for `RestrictedAggregate`).
    pub restricted_composition: Option<&'a RestrictedCompositionInput>,
    /// Optional cross-policy comparison context (comparison permission never grants release).
    pub cross_policy_comparison: Option<&'a CrossPolicyComparisonContext>,
}

/// Private trusted-publisher result of `U08` whole-candidate release evaluation.
///
/// Retains the immutable [`ReleaseDecision`], the resolved [`ProtectedHistorySnapshot`]
/// (when history succeeded, for `U09` freshness verification and atomic commit), and the
/// optional [`ResidualClassReport`]. Confers **zero** delivery authority on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ReleaseEvaluationOutcome {
    decision: ReleaseDecision,
    history_snapshot: Option<Box<ProtectedHistorySnapshot>>,
    residual_report: Option<Box<ResidualClassReport>>,
    candidate_release_summary: Option<super::super::classifier::PriorReleaseSummary>,
}

impl ReleaseEvaluationOutcome {
    /// Immutable private `ken.release-decision/v1` record.
    #[must_use]
    pub const fn decision(&self) -> &ReleaseDecision {
        &self.decision
    }

    /// Final verdict (`Allow`, `Review`, or `Deny`).
    pub const fn verdict(&self) -> ReleaseVerdict {
        self.decision.verdict()
    }

    /// Uniform unprivileged external status (`RFC 12` §6, `DC08`).
    pub const fn public_status(&self) -> PublicReleaseStatus {
        self.decision.public_status()
    }

    /// Resolved `U05` protected history snapshot for downstream `U09` atomic commitment.
    #[must_use]
    pub fn history_snapshot(&self) -> Option<&ProtectedHistorySnapshot> {
        self.history_snapshot.as_deref()
    }

    /// Passing `U04` residual membership-class report when `RestrictedAggregate` passed.
    #[must_use]
    pub fn residual_report(&self) -> Option<&ResidualClassReport> {
        self.residual_report.as_deref()
    }

    /// Extracted `U02` linkage summary for the evaluated candidate, recorded onto
    /// committed exposures so future `U02` checks observe cross-release linkages.
    #[must_use]
    pub const fn candidate_release_summary(
        &self,
    ) -> Option<&super::super::classifier::PriorReleaseSummary> {
        self.candidate_release_summary.as_ref()
    }

    /// Delivery authority state (always [`DeliveryAuthorityState::Uncommitted`]).
    #[must_use]
    pub const fn delivery_authority(&self) -> DeliveryAuthorityState {
        self.decision.delivery_authority()
    }
}

/// Evaluates a complete staged candidate (public, full, or restricted) against the
/// audience's overlapping prior release history and issues an immutable private
/// `ken.release-decision/v1` record (`RFC 12` §2, §4–§6, `DC05`, `U08`).
///
/// Never mutates a `Deny` or `Review` verdict into `Allow`, never writes recipient-visible
/// bytes, never commits exposures to the ledger, and never fabricates a subject digest for
/// early refusals.
///
/// # Errors
///
/// Returns [`ReleaseEvaluationError`] when the caller's request structure itself is malformed
/// (empty identifiers, zero candidate queries, duplicate candidate cell IDs, or canonical
/// encoding failure).
pub fn evaluate_release(
    request: &ReleaseEvaluationRequest<'_>,
) -> Result<ReleaseEvaluationOutcome, ReleaseEvaluationError> {
    validate_eval_request(request)?;

    let mut state = EvalAccumulator::default();
    let resolved_policy = request.authorizer.registry().resolve(
        &request.auth_request.policy_id,
        request.auth_request.policy_revision,
    );

    check_history_query_binding(request, resolved_policy, &mut state);
    check_coverage_and_cross_policy(request, &mut state);

    let history_outcome = resolve_history_snapshot(
        request.history_index,
        request.history_ledger,
        request.history_request,
    )?;
    let (history_snapshot, history_ok) = absorb_history_outcome(history_outcome, &mut state);

    let effective_auth_req =
        build_effective_auth_request(request, history_snapshot.as_deref(), &state);
    let disclosure =
        run_disclosure_recheck(request, &effective_auth_req, history_snapshot.as_deref())?;
    absorb_disclosure_decision(&disclosure, &mut state);

    let (staged_subject, staging_ok) =
        verify_staged_candidate(request, resolved_policy, &disclosure, &mut state);

    let residual_report = evaluate_mode_composition(
        request,
        resolved_policy,
        history_snapshot.as_deref(),
        &mut state,
    )?;

    let phase = determine_phase(resolved_policy, &disclosure, history_ok, staging_ok);
    let verdict = determine_verdict(&state, phase);
    let candidate_release_summary = Some(
        super::super::classifier::PriorReleaseSummary::from_inventory(
            &request.request_id,
            disclosure.inventory(),
        ),
    );
    let decision = assemble_decision(
        request,
        resolved_policy,
        &disclosure,
        history_snapshot.as_deref(),
        staged_subject,
        residual_report.as_deref(),
        phase,
        verdict,
        state,
    )?;

    Ok(ReleaseEvaluationOutcome {
        decision,
        history_snapshot,
        residual_report,
        candidate_release_summary,
    })
}

#[derive(Default)]
struct EvalAccumulator {
    deny_reasons: BTreeSet<DecisionReason>,
    review_reasons: BTreeSet<DecisionReason>,
    history_overlap_unresolved: bool,
    history_missing: bool,
}

fn validate_eval_request(
    request: &ReleaseEvaluationRequest<'_>,
) -> Result<(), ReleaseEvaluationError> {
    validate_decision_id("requestId", &request.request_id)?;
    if request.candidate_queries.is_empty() {
        return Err(ReleaseEvaluationError::EmptyCandidateQueries);
    }
    if let Some(pkg) = &request.package_id {
        validate_decision_id("packageId", pkg)?;
    }
    Ok(())
}

fn check_history_query_binding(
    request: &ReleaseEvaluationRequest<'_>,
    resolved_policy: Option<&ReleasePolicy>,
    state: &mut EvalAccumulator,
) {
    let hreq = request.history_request;
    let areq = request.auth_request;
    if hreq.target_audience != areq.audience {
        state
            .deny_reasons
            .insert(DecisionReason::HistoryQueryBindingMismatch {
                detail: format!(
                    "history target_audience {:?} disagreed with auth audience {:?}",
                    hreq.target_audience, areq.audience
                ),
            });
    }
    if hreq.policy_id != areq.policy_id || hreq.policy_revision != areq.policy_revision {
        state
            .deny_reasons
            .insert(DecisionReason::HistoryQueryBindingMismatch {
                detail: format!(
                    "history policy ({:?}, rev {}) disagreed with auth policy ({:?}, rev {})",
                    hreq.policy_id, hreq.policy_revision, areq.policy_id, areq.policy_revision
                ),
            });
    }
    if let Some(policy) = resolved_policy
        && hreq.candidate_composition_domain != policy.composition_domain()
    {
        state
            .deny_reasons
            .insert(DecisionReason::HistoryQueryBindingMismatch {
                detail: format!(
                    "history composition domain {:?} disagreed with policy composition domain {:?}",
                    hreq.candidate_composition_domain,
                    policy.composition_domain()
                ),
            });
    }
}

fn check_coverage_and_cross_policy(
    request: &ReleaseEvaluationRequest<'_>,
    state: &mut EvalAccumulator,
) {
    if request.coverage.query_access != QueryAccessState::Established {
        state
            .deny_reasons
            .insert(DecisionReason::CoverageNotEstablished {
                state: request.coverage.query_access,
            });
    }
    if let Some(cross) = request.cross_policy_comparison
        && (cross.compared_policy_id != request.auth_request.policy_id
            || cross.compared_policy_revision != request.auth_request.policy_revision)
    {
        state
            .deny_reasons
            .insert(DecisionReason::CrossPolicyComparisonNotAuthorized {
                candidate_policy_id: request.auth_request.policy_id.clone(),
                compared_policy_id: cross.compared_policy_id.clone(),
            });
    }
}

fn absorb_history_outcome(
    outcome: HistoryResolutionOutcome,
    state: &mut EvalAccumulator,
) -> (Option<Box<ProtectedHistorySnapshot>>, bool) {
    match outcome {
        HistoryResolutionOutcome::Resolved(snap) => (Some(snap), true),
        HistoryResolutionOutcome::Blocked { reasons, .. } => {
            for reason in reasons {
                if reason.is_overlap_issue() {
                    state.history_overlap_unresolved = true;
                } else {
                    state.history_missing = true;
                }
                state.review_reasons.insert(DecisionReason::History(reason));
            }
            (None, false)
        }
    }
}

fn build_effective_auth_request(
    request: &ReleaseEvaluationRequest<'_>,
    snapshot: Option<&ProtectedHistorySnapshot>,
    state: &EvalAccumulator,
) -> ReleaseAuthRequest {
    let mut eff = request.auth_request.clone();
    eff.query_access = stricter_query_access(eff.query_access, request.coverage.query_access);
    if state.history_overlap_unresolved {
        eff.overlap_resolution = OverlapResolution::Unresolved;
    }
    if state.history_missing || snapshot.is_none() {
        eff.history_availability = HistoryAvailability::Missing;
    }
    eff
}

const fn stricter_query_access(a: QueryAccessState, b: QueryAccessState) -> QueryAccessState {
    match (a, b) {
        (QueryAccessState::Denied, _) | (_, QueryAccessState::Denied) => QueryAccessState::Denied,
        (QueryAccessState::RequiresEvidence, _) | (_, QueryAccessState::RequiresEvidence) => {
            QueryAccessState::RequiresEvidence
        }
        (QueryAccessState::Established, QueryAccessState::Established) => {
            QueryAccessState::Established
        }
    }
}

fn run_disclosure_recheck(
    request: &ReleaseEvaluationRequest<'_>,
    effective_auth_req: &ReleaseAuthRequest,
    snapshot: Option<&ProtectedHistorySnapshot>,
) -> Result<DisclosureDecision, ReleaseEvaluationError> {
    let prior_releases = snapshot
        .map(ProtectedHistorySnapshot::prior_release_summaries)
        .unwrap_or_default();
    let context = DisclosureContext {
        prior_releases,
        auxiliary_associations: request.auxiliary_associations.to_vec(),
        trusted_association_labels: request.trusted_association_labels.clone(),
    };
    let classifier = DisclosureClassifier::new();
    if request.candidate_queries.len() == 1 {
        Ok(classifier.evaluate(
            request.catalog_pair,
            request.authorizer,
            effective_auth_req,
            &request.candidate_queries[0],
            &context,
        )?)
    } else {
        let pkg_id = request
            .package_id
            .as_deref()
            .unwrap_or(&request.candidate_queries[0].dataset_id);
        Ok(classifier.evaluate_multi_dataset(
            request.catalog_pair,
            request.authorizer,
            effective_auth_req,
            pkg_id,
            request.candidate_queries,
            &context,
        )?)
    }
}

fn absorb_disclosure_decision(disclosure: &DisclosureDecision, state: &mut EvalAccumulator) {
    for reason in disclosure.deny_reasons() {
        let mapped = match reason {
            DisclosureReason::AuthorityReason(auth) => DecisionReason::Authority(auth.clone()),
            other => DecisionReason::Disclosure(other.clone()),
        };
        state.deny_reasons.insert(mapped);
    }
    for reason in disclosure.review_reasons() {
        let mapped = match reason {
            DisclosureReason::AuthorityReason(auth) => DecisionReason::Authority(auth.clone()),
            other => DecisionReason::Disclosure(other.clone()),
        };
        state.review_reasons.insert(mapped);
    }
}

fn verify_staged_candidate(
    request: &ReleaseEvaluationRequest<'_>,
    resolved_policy: Option<&ReleasePolicy>,
    disclosure: &DisclosureDecision,
    state: &mut EvalAccumulator,
) -> (Option<StagedSubjectBinding>, bool) {
    match request.staged_candidate {
        StagedCandidateInput::NotReached => {
            state
                .review_reasons
                .insert(DecisionReason::StagingNotCompleted);
            (None, false)
        }
        StagedCandidateInput::Blocked(staging_outcome) => {
            for r in staging_outcome.deny_reasons() {
                state
                    .deny_reasons
                    .insert(DecisionReason::Staging(r.clone()));
            }
            for r in staging_outcome.review_reasons() {
                state
                    .review_reasons
                    .insert(DecisionReason::Staging(r.clone()));
            }
            if staging_outcome.deny_reasons().is_empty()
                && staging_outcome.review_reasons().is_empty()
            {
                state
                    .review_reasons
                    .insert(DecisionReason::StagingNotCompleted);
            }
            (None, false)
        }
        StagedCandidateInput::Staged(candidate) => {
            let binding = verify_staged_candidate_bindings(
                candidate,
                request,
                resolved_policy,
                disclosure,
                state,
            );
            (Some(binding), true)
        }
    }
}

fn verify_staged_candidate_bindings(
    candidate: &StagedPublicationCandidate,
    request: &ReleaseEvaluationRequest<'_>,
    resolved_policy: Option<&ReleasePolicy>,
    disclosure: &DisclosureDecision,
    state: &mut EvalAccumulator,
) -> StagedSubjectBinding {
    let actual_sha = sha256_hex(candidate.staged_bytes());
    if actual_sha != candidate.final_file_sha256()
        || candidate.staged_bytes().len() != candidate.final_byte_len()
    {
        state
            .deny_reasons
            .insert(DecisionReason::StagedBytesDigestMismatch {
                expected_sha256: candidate.final_file_sha256().to_owned(),
                actual_sha256: actual_sha,
            });
    }

    if let Some(policy) = resolved_policy
        && (candidate.policy_id() != policy.policy_id()
            || candidate.policy_revision() != policy.revision()
            || candidate.policy_digest() != policy.policy_digest())
    {
        state
            .deny_reasons
            .insert(DecisionReason::StagedCandidateBindingMismatch {
                detail: "staged candidate policy binding disagreed with evaluated ReleasePolicy"
                    .to_owned(),
            });
    }

    if candidate.authority_subject_digest() != disclosure.authority_decision().subject_digest() {
        state
            .deny_reasons
            .insert(DecisionReason::StagedCandidateBindingMismatch {
                detail:
                    "staged candidate authority subject digest disagreed with evaluated request"
                        .to_owned(),
            });
    }

    if candidate.disclosure_inventory_digest() != disclosure.inventory().inventory_digest() {
        state
            .deny_reasons
            .insert(DecisionReason::StagedCandidateBindingMismatch {
            detail:
                "staged candidate disclosure inventory digest disagreed with evaluated disclosure"
                    .to_owned(),
        });
    }

    if candidate.query_ir_digest() != disclosure.query_ir_digest() {
        state
            .deny_reasons
            .insert(DecisionReason::StagedCandidateBindingMismatch {
                detail: "staged candidate query IR digest disagreed with evaluated disclosure"
                    .to_owned(),
            });
    }

    let inv = candidate.inventory();
    if inv.template_id() != request.auth_request.template
        || inv.output_shape() != request.auth_request.output_shape
    {
        state
            .deny_reasons
            .insert(DecisionReason::StagedCandidateBindingMismatch {
                detail: "staged candidate template or output shape disagreed with auth request"
                    .to_owned(),
            });
    }

    verify_staged_projection_binding(candidate, request.staged_projection, disclosure, state);

    StagedSubjectBinding {
        staged_candidate_digest: candidate.candidate_digest().to_owned(),
        staged_inventory_digest: inv.inventory_digest().to_owned(),
        final_byte_digest: inv.final_file_sha256().to_owned(),
        final_byte_len: inv.final_byte_len(),
        artifact_digest: inv.artifact_digest().to_owned(),
        distribution_digest: inv.distribution_digest().to_owned(),
        carrier_sha256: inv.carrier_sha256().to_owned(),
        renderer_binding_digest: inv.renderer_binding_digest().to_owned(),
        carrier_kind: inv.carrier_kind(),
    }
}

fn verify_staged_projection_binding(
    candidate: &StagedPublicationCandidate,
    staged_projection: Option<&StagedProjection>,
    disclosure: &DisclosureDecision,
    state: &mut EvalAccumulator,
) {
    let inv = candidate.inventory();
    match staged_projection {
        Some(proj) => {
            let claim_matches =
                inv.projected_claim_digest() == Some(proj.projected_claim().claim_digest.as_str());
            let mapping_matches = candidate.private_derivation_mapping_digest()
                == Some(proj.private_mapping().mapping_digest());
            if !claim_matches || !mapping_matches {
                state
                    .deny_reasons
                    .insert(DecisionReason::StagedCandidateBindingMismatch {
                        detail: "staged candidate did not bind the supplied StagedProjection"
                            .to_owned(),
                    });
            }
            let receipt_query_digest = &proj
                .private_mapping()
                .original_checked_receipt()
                .derivation_receipt
                .query_ir_digest;
            if receipt_query_digest != disclosure.query_ir_digest() {
                state
                    .deny_reasons
                    .insert(DecisionReason::StagedCandidateBindingMismatch {
                        detail: "staged projection original checked receipt query IR digest disagreed with evaluated disclosure"
                            .to_owned(),
                    });
            }
        }
        None => {
            if inv.projected_claim_digest().is_some()
                || candidate.private_derivation_mapping_digest().is_some()
            {
                state
                    .deny_reasons
                    .insert(DecisionReason::StagedCandidateBindingMismatch {
                        detail:
                            "staged candidate bound a StagedProjection but request.staged_projection was None"
                                .to_owned(),
                    });
            }
        }
    }
}

fn evaluate_mode_composition(
    request: &ReleaseEvaluationRequest<'_>,
    resolved_policy: Option<&ReleasePolicy>,
    snapshot: Option<&ProtectedHistorySnapshot>,
    state: &mut EvalAccumulator,
) -> Result<Option<Box<ResidualClassReport>>, ReleaseEvaluationError> {
    if request.auth_request.mode != ReleaseMode::RestrictedAggregate {
        return Ok(None);
    }
    let Some(policy) = resolved_policy else {
        return Ok(None);
    };
    let Some(comp_input) = request.restricted_composition else {
        state
            .review_reasons
            .insert(DecisionReason::RestrictedCompositionMissing);
        return Ok(None);
    };
    if let Some(proj) = request.staged_projection
        && !verify_staged_projection_composition_binding(proj, comp_input, state)
    {
        return Ok(None);
    }
    let comp_out = evaluate_restricted_composition(
        policy,
        request.authorizer,
        snapshot,
        request.witness_store,
        comp_input,
    )?;
    state.deny_reasons.extend(comp_out.deny_reasons);
    state.review_reasons.extend(comp_out.review_reasons);
    Ok(comp_out.report)
}

fn verify_staged_projection_composition_binding(
    proj: &StagedProjection,
    comp_input: &RestrictedCompositionInput,
    state: &mut EvalAccumulator,
) -> bool {
    let mapping = proj.private_mapping();
    let projected_cells = &proj.projected_claim().projected_cut.cells;
    let cell_mappings = mapping.cell_mappings();

    if mapping.original_cut_digest() != comp_input.cut_digest {
        state
            .deny_reasons
            .insert(DecisionReason::StagedCandidateBindingMismatch {
                detail:
                    "staged projection original cut digest disagreed with restricted composition cut_digest"
                        .to_owned(),
            });
        return false;
    }

    if cell_mappings.is_empty() || cell_mappings.len() != projected_cells.len() {
        state
            .deny_reasons
            .insert(DecisionReason::StagedCandidateBindingMismatch {
                detail: format!(
                    "staged projection cell mappings ({}) disagreed with projected cut cell count ({})",
                    cell_mappings.len(),
                    projected_cells.len()
                ),
            });
        return false;
    }

    let mut staged_commitments = BTreeSet::new();
    for cell_map in cell_mappings {
        let Some(commitment) = cell_map.checked_cell_commitment_digest() else {
            state
                .deny_reasons
                .insert(DecisionReason::StagedCandidateBindingMismatch {
                    detail: format!(
                        "staged projection cell {:?} lacked a U03 CheckedCellAnchor commitment digest",
                        cell_map.public_cell_ref()
                    ),
                });
            return false;
        };
        if !staged_commitments.insert(commitment) {
            state
                .deny_reasons
                .insert(DecisionReason::StagedCandidateBindingMismatch {
                    detail: format!(
                        "staged projection contained duplicate U03 cell commitment digest {commitment:?}"
                    ),
                });
            return false;
        }
    }

    let mut composed_commitments = BTreeSet::new();
    for component in &comp_input.candidate_cells {
        if component.role == CandidateCellRole::AuxiliaryTotal {
            continue;
        }
        match &component.payload {
            CandidateCellPayload::Checked(cell) => {
                let digest = cell.map_digest();
                if !composed_commitments.insert(digest) {
                    state
                        .deny_reasons
                        .insert(DecisionReason::StagedCandidateBindingMismatch {
                            detail: format!(
                                "restricted composition contained duplicate checked cell commitment {digest:?}"
                            ),
                        });
                    return false;
                }
            }
            CandidateCellPayload::BlockedResolution { cell_id, .. } => {
                state
                    .deny_reasons
                    .insert(DecisionReason::StagedCandidateBindingMismatch {
                        detail: format!(
                            "restricted composition component {:?} ({cell_id:?}) failed U03 resolution and cannot bind staged projection cells",
                            component.component_id
                        ),
                    });
                return false;
            }
        }
    }

    if staged_commitments != composed_commitments {
        let missing = staged_commitments.difference(&composed_commitments).count();
        let extra = composed_commitments.difference(&staged_commitments).count();
        state
            .deny_reasons
            .insert(DecisionReason::StagedCandidateBindingMismatch {
                detail: format!(
                    "staged projection output cell commitments disagreed with restricted composition checked maps (missing={missing}, extra={extra})"
                ),
            });
        return false;
    }

    true
}

fn determine_phase(
    resolved_policy: Option<&ReleasePolicy>,
    disclosure: &DisclosureDecision,
    history_ok: bool,
    staging_ok: bool,
) -> DecisionPhase {
    if staging_ok && history_ok {
        return DecisionPhase::FullyStagedEvaluation;
    }
    let auth = disclosure.authority_decision();
    let has_non_history_auth_block = !auth.deny_reasons().is_empty()
        || auth.review_reasons().iter().any(|r| {
            !matches!(
                r,
                AuthReason::MissingHistory | AuthReason::UnresolvedAudienceOverlap
            )
        });
    if resolved_policy.is_none() || has_non_history_auth_block {
        return DecisionPhase::PreStagingAuthorization;
    }
    if !history_ok {
        return DecisionPhase::HistoryResolution;
    }
    if disclosure.verdict().blocks_release() {
        return DecisionPhase::DisclosureClassification;
    }
    DecisionPhase::PrivateStaging
}

fn determine_verdict(state: &EvalAccumulator, phase: DecisionPhase) -> ReleaseVerdict {
    if !state.deny_reasons.is_empty() {
        ReleaseVerdict::Deny
    } else if !state.review_reasons.is_empty() || phase != DecisionPhase::FullyStagedEvaluation {
        ReleaseVerdict::Review
    } else {
        ReleaseVerdict::Allow
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "assembles the complete private ReleaseDecision record from all verified stage outputs"
)]
fn assemble_decision(
    request: &ReleaseEvaluationRequest<'_>,
    resolved_policy: Option<&ReleasePolicy>,
    disclosure: &DisclosureDecision,
    snapshot: Option<&ProtectedHistorySnapshot>,
    staged_subject: Option<StagedSubjectBinding>,
    residual_report: Option<&ResidualClassReport>,
    phase: DecisionPhase,
    verdict: ReleaseVerdict,
    state: EvalAccumulator,
) -> Result<ReleaseDecision, ReleaseEvaluationError> {
    let auth = disclosure.authority_decision();
    let authorization_snapshot = Some(AuthorizationSnapshotBinding {
        authority_subject_digest: auth.subject_digest().to_owned(),
        verdict: auth.verdict(),
        evaluated_at_epoch_secs: auth.evaluated_at_epoch_secs(),
        matched_grant_ids: auth.matched_grant_ids().to_vec(),
    });
    let source_identities = Some(SourceIdentitiesBinding {
        base_catalog_digest: request.catalog_pair.base_digest().to_owned(),
        sidecar_digest: request.catalog_pair.companion_digest().to_owned(),
        query_ir_digest: disclosure.query_ir_digest().to_owned(),
        source_cut_digests: request.source_cut_digests.clone(),
        parent_artifact_digest: request.parent_artifact_digest.clone(),
        scenario_digest: request.scenario_digest.clone(),
        overlay_digest: request.overlay_digest.clone(),
        branch_receipt_digest: request.branch_receipt_digest.clone(),
    });
    let projected_identities = request
        .staged_projection
        .map(|proj| ProjectedIdentitiesBinding {
            projected_claim_digest: proj.projected_claim().claim_digest.clone(),
            projected_bytes_digest: proj.projected_bytes_digest().to_owned(),
            projection_inventory_digest: proj.byte_inventory().inventory_digest.clone(),
            private_derivation_mapping_digest: proj.private_mapping().mapping_digest().to_owned(),
        });

    let ordered_domain_heads_read: Option<Vec<DomainHeadBinding>> = snapshot.map(|s| {
        s.descriptor()
            .applicable_domain_heads()
            .values()
            .cloned()
            .collect()
    });

    let bound_staged_subject = if phase == DecisionPhase::FullyStagedEvaluation {
        staged_subject
    } else {
        None
    };

    ReleaseDecision::build(ReleaseDecisionParts {
        phase,
        verdict,
        request_id: request.request_id.clone(),
        principal: request.auth_request.principal.clone(),
        destination: request.auth_request.destination.clone(),
        audience: request.auth_request.audience.clone(),
        purpose: request.auth_request.purpose.clone(),
        release_mode: request.auth_request.mode,
        policy_id: request.auth_request.policy_id.clone(),
        policy_revision: request.auth_request.policy_revision,
        policy_digest: resolved_policy.map(|p| p.policy_digest().to_owned()),
        authorization_snapshot,
        source_identities,
        projected_identities,
        coverage_outcome: Some(request.coverage.clone()),
        disclosure_inventory_digest: Some(disclosure.inventory().inventory_digest().to_owned()),
        staged_subject: bound_staged_subject,
        overlap_index_generation: snapshot.map(|s| s.descriptor().overlap_index_generation()),
        overlap_index_digest: snapshot.map(|s| s.descriptor().overlap_index_digest().to_owned()),
        history_snapshot_digest: snapshot.map(|s| s.descriptor().snapshot_digest().to_owned()),
        ordered_domain_heads_read,
        residual_partition_digest: residual_report.map(|r| r.partition_digest().to_owned()),
        deny_reasons: state.deny_reasons.into_iter().collect(),
        review_reasons: state.review_reasons.into_iter().collect(),
    })
}
