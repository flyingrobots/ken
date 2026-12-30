//! Gated v2 joined counterfactual branch orchestration over immutable Parley-vous history
//! (`RFC-11` §J07; `RFC-13` §2–§3; `V07`).
//!
//! Enforces fail-closed validation, dual-operand scenario resolution from one committed
//! Parley-vous cut, independent left-key demand reconstruction (`K`), branch-scoped
//! coverage regeneration or offline witness verification, pre-scan dispatch revalidation,
//! fresh branch-local execution (never reusing a cut-only index), and hypothetical
//! `ken.join-receipt/v1` sealing without mutating baseline bytes.

use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::containment::{SegmentRow, canonical_segment_rows_digest_hex};
use ken_compiler::evidence::{AuthorityRef, EvidenceLimits};
use ken_compiler::join_coverage::{
    CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
    CheckedJoinExecutionContext, JoinCoverageError, JoinCoverageGapReason, JoinKeyDomainBinding,
    JoinKeyMultiplicity, JoinKeyTuple, JoinMatchCoverageMode, JoinMatchWitness,
    JoinProducerRequest, JoinSubjectBinding, JoinWitnessVerifier, LeftInputEvidence,
    ProducedJoinEvidence, ReconstructedLeftDemand, RightMatchEvidence, admit_join_checked,
    compute_local_predicates_digest, eval_local_operand_filters, extract_key_tuple,
    produce_join_evidence, reconstruct_left_key_demand,
};
use ken_compiler::operations::{
    OperationAdmissionToken, SourceHistoryInventory, SourceHistoryRole, SourceRoleCoverageState,
};
use ken_compiler::trust::{
    EvidenceVerifier, PinnedCatalogPair, UtcTimestamp, trust_snapshot_digest_hex,
    validate_trust_snapshot,
};
use ken_compiler::{
    DiagnosticDisclosurePolicy, Expr, JOIN_EXECUTION_PROFILE_V2, JoinKind, JoinSide,
    JoinTypeCheckContext, Layer, QueryIrV2, SemanticType, TypedJoinPlan, query_ir_v2_digest_hex,
    typecheck_query_ir_v2,
};
use ken_history::{
    Assertion, AssertionKind, AuthoritativeInventory, BranchResolutionTrace, CoverageError,
    CutManifest, CutManifestError, PARLEY_PROVIDER_KIND, ScanError, ScenarioRefusalReason,
    ScenarioResolutionBudget, ScenarioResolutionOutcome, ScenarioResolutionRequest, SilverRow,
    build_source_history_inventory_from_assertions, compute_assertion_overlay_digest,
    parse_assertion, resolve_assertions, resolve_parley_scenario_cancellable,
    validate_authoritative_inventory, verify_and_scan_cut_with_limit_cancellable,
    verify_cut_against_inventory,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex,
};
use parley_vous_core::port::Filesystem;

use crate::anti_join::{AntiJoinDispatchRequest, AntiJoinError, execute_anti_join};
use crate::branch::BranchRelationSchema;
use crate::exec::{ExecContext, Row};
use crate::forward_join::{ForwardJoinDispatchRequest, ForwardJoinError, execute_forward_join};
use crate::join_branch::provider::{
    JoinBranchProvider, JoinBranchWitnessStore, decode_join_operand_rows,
};
use crate::join_branch::types::{
    ExecutedJoinBaseline, ExecutedJoinBranch, JoinBranchBudgets, JoinBranchCoverageSource,
    JoinBranchExecError, JoinBranchExecutionCounts, JoinBranchExecutionOutput, JoinBranchOutcome,
    JoinBranchPolicyInputs, JoinBranchRefusalReason, JoinBranchWitnessLookupKey,
    OBSERVED_JOIN_BRANCH_ID, ParleyJoinBaselineRequest, ParleyJoinBranchRequest,
    branch_id_for_scenario, compute_join_scenario_digest,
};
use crate::join_receipt::{
    HypotheticalJoinReceiptBinding, JoinReceipt, JoinReceiptSubjectKind, compare_join_receipts,
    emit_anti_join_receipt, emit_forward_join_receipt, emit_hypothetical_anti_join_receipt,
    emit_hypothetical_forward_join_receipt, encode_join_receipt_json, verify_join_receipt,
    verify_join_receipt_against_anti_outcome, verify_join_receipt_against_forward_result,
};

/// Executes and seals an observed v2 join baseline directly from an immutable
/// multi-relation Parley-vous cut (`RFC-11` §J07).
///
/// Resolves both join Silver operands from the verified cut under
/// [`OBSERVED_JOIN_BRANCH_ID`], produces and admits observed v2 join coverage,
/// executes the bounded forward or anti join, and emits a verified observed
/// `ken.join-receipt/v1` receipt alongside its canonical JCS bytes.
///
/// # Errors
///
/// Returns [`JoinBranchExecError`] if cancellation, cut verification, schema decoding,
/// static typing, coverage production, offline admission, join execution, or receipt
/// sealing fails.
pub fn execute_parley_join_baseline(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyJoinBaselineRequest<'_>,
    evidence_verifier: &dyn EvidenceVerifier,
    match_verifier: &dyn JoinWitnessVerifier,
) -> Result<ExecutedJoinBaseline, JoinBranchExecError> {
    if request.exec_ctx.is_cancelled() {
        return Err(JoinBranchExecError::Cancelled);
    }
    ensure_v2_profile(request.policy.ir)?;
    validate_pair_schemas(request.left_schema, request.right_schema)?;

    let (left_rel, right_rel) = extract_join_relations(request.policy.ir);
    check_schema_relations(
        request.left_schema,
        request.right_schema,
        left_rel,
        right_rel,
    )?;

    let resolved_cut = resolve_verified_dual_cut(
        fs,
        root,
        request.inventory,
        request.manifest,
        left_rel,
        right_rel,
        request.budgets.scenario,
        request.exec_ctx,
    )?;
    let left_subject = build_subject_binding(
        left_rel,
        &request.inventory.namespace,
        &resolved_cut.cut_id,
        OBSERVED_JOIN_BRANCH_ID,
        &request.policy,
    );
    let right_subject = build_subject_binding(
        right_rel,
        &request.inventory.namespace,
        &resolved_cut.cut_id,
        OBSERVED_JOIN_BRANCH_ID,
        &request.policy,
    );
    let typed_plan = run_static_v2_typecheck(&request.policy, &left_subject, &right_subject)?;

    let decoded = decode_dual_cut_operands(request, &resolved_cut)?;
    let provider = JoinBranchProvider::for_observed_baseline(
        left_subject.clone(),
        right_subject.clone(),
        decoded.left_rows.clone(),
        decoded.right_rows.clone(),
        decoded.left_segments.clone(),
        decoded.right_segments,
    )?;
    let produced = produce_baseline_evidence(request, &left_subject, &right_subject, &provider)?;
    let checked = admit_produced_evidence(
        &request.policy,
        &left_subject,
        &right_subject,
        &decoded.left_segments,
        &produced,
        request.budgets.coverage,
        evidence_verifier,
        match_verifier,
    )?;

    let (execution_output, receipt) = dispatch_and_seal_observed(
        &request.policy,
        &left_subject,
        &right_subject,
        &checked,
        &produced.match_witness,
        &provider,
        request.exec_ctx,
        &request.budgets,
        request.metadata.clone(),
    )?;
    let canonical_receipt_json = encode_join_receipt_json(&receipt)?;
    let witness_lookup_key = build_witness_lookup_key(
        &resolved_cut.cut_id,
        OBSERVED_JOIN_BRANCH_ID,
        &typed_plan,
        checked.demanded_keys_digest(),
        Some(checked.coverage_mode()),
        &request.policy,
        checked.scope_digest(),
    );

    Ok(ExecutedJoinBaseline {
        base_cut_id: resolved_cut.cut_id,
        inventory_digest: request.inventory.digest.clone(),
        branch_id: OBSERVED_JOIN_BRANCH_ID.to_owned(),
        left_subject,
        right_subject,
        demanded_keys: checked.demanded_keys().to_vec(),
        demanded_keys_digest: checked.demanded_keys_digest().to_owned(),
        key_multiplicities: produced.match_witness.key_multiplicities.clone(),
        produced_evidence: produced,
        checked_context: checked,
        left_rows: decoded.left_rows,
        right_rows: decoded.right_rows,
        execution_output,
        receipt,
        canonical_receipt_json,
        witness_lookup_key,
    })
}

struct DecodedDualCutBags {
    left_rows: Vec<Row>,
    left_segments: Vec<SegmentRow>,
    right_rows: Vec<Row>,
    right_segments: Vec<SegmentRow>,
}

fn decode_dual_cut_operands(
    request: &ParleyJoinBaselineRequest<'_>,
    resolved_cut: &ResolvedDualCut,
) -> Result<DecodedDualCutBags, JoinBranchExecError> {
    let mut tracker = ExactTracker::new(request.budgets.exact);
    let (left_rows, left_segments) = decode_join_operand_rows(
        &resolved_cut.left_silver,
        request.left_schema,
        &mut tracker,
        request.exec_ctx,
    )?;
    let (right_rows, right_segments) = decode_join_operand_rows(
        &resolved_cut.right_silver,
        request.right_schema,
        &mut tracker,
        request.exec_ctx,
    )?;
    Ok(DecodedDualCutBags {
        left_rows,
        left_segments,
        right_rows,
        right_segments,
    })
}

fn produce_baseline_evidence(
    request: &ParleyJoinBaselineRequest<'_>,
    left_subject: &JoinSubjectBinding,
    right_subject: &JoinSubjectBinding,
    provider: &JoinBranchProvider,
) -> Result<ProducedJoinEvidence, JoinBranchExecError> {
    Ok(produce_join_evidence(
        &JoinProducerRequest {
            ir: request.policy.ir,
            catalog_pair: request.policy.catalog_pair,
            left_subject,
            right_subject,
            join_authorization: request.policy.join_authorization,
            checked_authorization: request.policy.checked_authorization,
            desired_mode: request.desired_mode,
            budget: request.budgets.coverage,
            producer_auth: request.producer_auth,
            cancelled: request.exec_ctx.cancelled.as_ref(),
        },
        provider,
    )?)
}

/// Orchestrates gated v2 joined counterfactual branch re-admission and execution over
/// immutable Parley-vous history without an external witness store (`RFC-11` §J07; `V07`).
pub fn orchestrate_parley_join_branch(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyJoinBranchRequest<'_>,
    evidence_verifier: &dyn EvidenceVerifier,
    match_verifier: &dyn JoinWitnessVerifier,
) -> JoinBranchOutcome {
    orchestrate_parley_join_branch_with_store(
        fs,
        root,
        request,
        evidence_verifier,
        match_verifier,
        None,
    )
}

/// Orchestrates gated v2 joined counterfactual branch re-admission and execution over
/// immutable Parley-vous history, optionally consulting and recording lookups in a
/// branch-keyed [`JoinBranchWitnessStore`] (`RFC-11` §J07; `V07`).
///
/// Strictly enforces fail-closed gating in order:
/// 1. Cancellation, `ken.exec/v2` profile gate, observed baseline receipt verification,
///    overlay/schema/catalog bindings, scenario identity derivation (`ken.scenario/v1`),
///    and static V02 relationship typecheck (zero history or execution scans on failure).
/// 2. Dual-operand resolution from the single verified Parley-vous cut under the pinned
///    scenario (`ken_history::resolve_parley_scenario_cancellable` for the targeted operand plus
///    aligned resolution of the sibling operand from the exact same verified cut).
/// 3. Baseline content cross-check against `baseline_receipt` and independent
///    reconstruction of baseline and branch demanded key sets `K`.
/// 4. Branch-scoped coverage regeneration (or offline verification of supplied witnesses)
///    followed by offline v2 join admission (`admit_join_checked`). Any missing key
///    (such as newly required buyer `B`) or stale branch/sibling witness stops before
///    join execution with `counts.branch_join_executions == 0`.
/// 5. Bounded forward or anti join execution over a fresh branch-local
///    [`JoinBranchProvider`] and sealing of a verified hypothetical `ken.join-receipt/v1`
///    receipt preserving the observed baseline bytes unchanged.
pub fn orchestrate_parley_join_branch_with_store(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyJoinBranchRequest<'_>,
    evidence_verifier: &dyn EvidenceVerifier,
    match_verifier: &dyn JoinWitnessVerifier,
    witness_store: Option<&mut JoinBranchWitnessStore>,
) -> JoinBranchOutcome {
    let policy = request.policy.checked_authorization.disclosure_policy;
    let mut counts = JoinBranchExecutionCounts::default();

    if request.exec_ctx.is_cancelled() {
        return failed(JoinBranchExecError::Cancelled, policy, counts);
    }

    let prep = match prepare_branch_bindings(request, policy, counts) {
        Ok(p) => p,
        Err(outcome) => return *outcome,
    };

    let resolved_both =
        match resolve_both_operands_for_branch(fs, root, request, &prep, policy, counts) {
            Ok(r) => r,
            Err(outcome) => return *outcome,
        };

    let decoded = match decode_and_verify_operand_bags(request, &resolved_both, policy, &mut counts)
    {
        Ok(d) => d,
        Err(outcome) => return *outcome,
    };

    let (baseline_demand, branch_demand) = match reconstruct_and_verify_demands(
        request,
        &prep.typed_plan,
        &decoded.baseline_left_segments,
        &decoded.baseline_right_segments,
        &decoded.branch_left_segments,
        policy,
        counts,
    ) {
        Ok(pair) => pair,
        Err(outcome) => return *outcome,
    };

    let requested_coverage_mode = requested_branch_coverage_mode(request, &branch_demand);
    let lookup_key = build_witness_lookup_key(
        &prep.base_cut_id,
        &prep.branch_id,
        &prep.typed_plan,
        &branch_demand.demanded_keys_digest,
        requested_coverage_mode,
        &request.policy,
        &prep.scope_digest,
    );

    let branch_provider = match JoinBranchProvider::for_counterfactual_branch(
        prep.left_subject.clone(),
        prep.right_subject.clone(),
        request.parley.overlay.scenario_id(),
        &prep.scenario_digest,
        &prep.overlay_digest,
        decoded.branch_left_rows.clone(),
        decoded.branch_right_rows.clone(),
        decoded.branch_left_segments.clone(),
        decoded.branch_right_segments.clone(),
    ) {
        Ok(provider) => provider,
        Err(err) => return failed(err, policy, counts),
    };

    let (checked, match_witness) = match admit_branch_coverage(
        request,
        &prep,
        &decoded.branch_left_segments,
        &baseline_demand,
        &branch_demand,
        &lookup_key,
        &branch_provider,
        evidence_verifier,
        match_verifier,
        witness_store,
        policy,
        &mut counts,
    ) {
        Ok(pair) => pair,
        Err(outcome) => return *outcome,
    };

    execute_and_seal_branch(
        request,
        prep,
        resolved_both,
        decoded,
        baseline_demand,
        branch_demand,
        lookup_key,
        &branch_provider,
        &checked,
        &match_witness,
        policy,
        counts,
    )
}

// ---------------------------------------------------------------------------
// Internal staging structs and validation helpers
// ---------------------------------------------------------------------------

struct ResolvedDualCut {
    cut_id: String,
    left_silver: Vec<SilverRow>,
    right_silver: Vec<SilverRow>,
}

struct PreparedBranchBindings<'a> {
    left_rel: &'a str,
    right_rel: &'a str,
    target_is_left: bool,
    base_cut_id: String,
    overlay_digest: String,
    scenario_digest: String,
    branch_id: String,
    scope_digest: String,
    left_subject: JoinSubjectBinding,
    right_subject: JoinSubjectBinding,
    typed_plan: TypedJoinPlan,
}

struct ResolvedBranchOperands {
    inventory_digest: String,
    baseline_left_silver: Vec<SilverRow>,
    baseline_right_silver: Vec<SilverRow>,
    branch_left_silver: Vec<SilverRow>,
    branch_right_silver: Vec<SilverRow>,
    targeted_trace: BranchResolutionTrace,
}

struct DecodedBranchBags {
    baseline_left_rows: Vec<Row>,
    baseline_right_rows: Vec<Row>,
    baseline_left_segments: Vec<SegmentRow>,
    baseline_right_segments: Vec<SegmentRow>,
    branch_left_rows: Vec<Row>,
    branch_right_rows: Vec<Row>,
    branch_left_segments: Vec<SegmentRow>,
    branch_right_segments: Vec<SegmentRow>,
}

fn ensure_v2_profile(ir: &QueryIrV2) -> Result<(), JoinBranchRefusalReason> {
    if ir.execution_profile != JOIN_EXECUTION_PROFILE_V2 {
        return Err(JoinBranchRefusalReason::UnsupportedProfile {
            found: ir.execution_profile.clone(),
        });
    }
    Ok(())
}

fn validate_pair_schemas(
    left: &BranchRelationSchema,
    right: &BranchRelationSchema,
) -> Result<(), JoinBranchExecError> {
    left.validate()
        .map_err(|err| JoinBranchExecError::InvalidSchema {
            detail: format!("left schema invalid: {err}"),
        })?;
    right
        .validate()
        .map_err(|err| JoinBranchExecError::InvalidSchema {
            detail: format!("right schema invalid: {err}"),
        })?;
    Ok(())
}

fn extract_join_relations(ir: &QueryIrV2) -> (&str, &str) {
    let join = ir.join_node();
    (
        join.left.scan_relation().name.as_str(),
        join.right.scan_relation().name.as_str(),
    )
}

fn check_schema_relations(
    left_schema: &BranchRelationSchema,
    right_schema: &BranchRelationSchema,
    left_rel: &str,
    right_rel: &str,
) -> Result<(), JoinBranchRefusalReason> {
    if left_schema.relation != left_rel {
        return Err(JoinBranchRefusalReason::ScopeBindingMismatch {
            field: "leftSchema.relation",
            detail: format!(
                "left schema relation `{}` disagreed with join left operand `{left_rel}`",
                left_schema.relation
            ),
        });
    }
    if right_schema.relation != right_rel {
        return Err(JoinBranchRefusalReason::ScopeBindingMismatch {
            field: "rightSchema.relation",
            detail: format!(
                "right schema relation `{}` disagreed with join right operand `{right_rel}`",
                right_schema.relation
            ),
        });
    }
    Ok(())
}

fn build_subject_binding(
    relation: &str,
    namespace: &str,
    cut_id: &str,
    branch_id: &str,
    policy: &JoinBranchPolicyInputs<'_>,
) -> JoinSubjectBinding {
    JoinSubjectBinding {
        relation: relation.to_owned(),
        layer: Layer::Silver,
        provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
        namespace: namespace.to_owned(),
        native_cut_digest: cut_id.to_owned(),
        cut_timestamp: policy.cut_timestamp,
        resolver_version: policy.resolver_version.to_owned(),
        branch_id: branch_id.to_owned(),
    }
}

fn run_static_v2_typecheck(
    policy: &JoinBranchPolicyInputs<'_>,
    left_subject: &JoinSubjectBinding,
    right_subject: &JoinSubjectBinding,
) -> Result<TypedJoinPlan, JoinBranchRefusalReason> {
    let left_v2 = left_subject.to_join_input_subject();
    let right_v2 = right_subject.to_join_input_subject();
    let tc_ctx = JoinTypeCheckContext::new(
        policy.catalog_pair,
        &left_v2,
        &right_v2,
        policy.join_authorization,
    );
    typecheck_query_ir_v2(policy.ir, &tc_ctx).map_err(|err| {
        JoinBranchRefusalReason::StaticTypeCheckFailed {
            detail: err.to_string(),
        }
    })
}

fn build_witness_lookup_key(
    cut_id: &str,
    branch_id: &str,
    typed_plan: &TypedJoinPlan,
    demanded_keys_digest: &str,
    coverage_mode: Option<JoinMatchCoverageMode>,
    policy: &JoinBranchPolicyInputs<'_>,
    scope_digest: &str,
) -> JoinBranchWitnessLookupKey {
    JoinBranchWitnessLookupKey {
        native_cut_digest: cut_id.to_owned(),
        branch_id: branch_id.to_owned(),
        query_ir_digest: typed_plan.query_ir_digest().to_owned(),
        relationship: typed_plan.relationship().to_owned(),
        join_kind: typed_plan.kind(),
        direction: typed_plan.direction(),
        demanded_keys_digest: demanded_keys_digest.to_owned(),
        coverage_mode,
        base_catalog_digest: policy.catalog_pair.base_digest().to_owned(),
        evidence_catalog_digest: policy.catalog_pair.companion_digest().to_owned(),
        audience: policy.checked_authorization.audience.clone(),
        scope_digest: scope_digest.to_owned(),
        resolver_version: policy.resolver_version.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Step 1: Branch pre-scan bindings, baseline receipt checks, and scenario ID
// ---------------------------------------------------------------------------

fn derive_scenario_branch_identity(
    request: &ParleyJoinBranchRequest<'_>,
    base_cut_id: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(String, String, String), Box<JoinBranchOutcome>> {
    let overlay_digest =
        compute_assertion_overlay_digest(request.parley.overlay).map_err(|err| {
            Box::new(rejected_empty(
                JoinBranchRefusalReason::ScopeBindingMismatch {
                    field: "overlay",
                    detail: err.to_string(),
                },
                policy,
                counts,
            ))
        })?;
    let scenario_digest = compute_join_scenario_digest(
        base_cut_id,
        &overlay_digest,
        request.policy.resolver_version,
    )
    .map_err(|err| Box::new(failed(err, policy, counts)))?;
    let branch_id = branch_id_for_scenario(&scenario_digest)
        .map_err(|err| Box::new(failed(err, policy, counts)))?;

    if branch_id == request.baseline_receipt.ordered_subjects[0].branch_id {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::InvalidBaselineReceipt {
                detail: "hypothetical branch_id collided with observed baseline branch_id"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    }
    Ok((overlay_digest, scenario_digest, branch_id))
}

fn prepare_branch_bindings<'a>(
    request: &'a ParleyJoinBranchRequest<'a>,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<PreparedBranchBindings<'a>, Box<JoinBranchOutcome>> {
    if let Err(reason) = ensure_v2_profile(request.policy.ir) {
        return Err(Box::new(rejected_empty(reason, policy, counts)));
    }
    if let Err(err) = validate_pair_schemas(request.parley.left_schema, request.parley.right_schema)
    {
        return Err(Box::new(failed(err, policy, counts)));
    }
    validate_baseline_receipt_shape(request, policy, counts)?;

    let (left_rel, right_rel) = extract_join_relations(request.policy.ir);
    if let Err(reason) = check_schema_relations(
        request.parley.left_schema,
        request.parley.right_schema,
        left_rel,
        right_rel,
    ) {
        return Err(Box::new(rejected_empty(reason, policy, counts)));
    }

    let overlay = request.parley.overlay;
    if overlay.targets().len() > request.budgets.scenario.max_targets {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::BudgetExceeded {
                limit: "maxTargets",
                observed: overlay.targets().len(),
                max: request.budgets.scenario.max_targets,
            }),
            policy,
            counts,
        )));
    }

    validate_parley_authority_and_overlay(request, left_rel, right_rel, policy, counts)?;
    let target_is_left = overlay.relation() == left_rel;

    let base_cut_id = overlay.base_cut_digest().to_owned();
    let (overlay_digest, scenario_digest, branch_id) =
        derive_scenario_branch_identity(request, &base_cut_id, policy, counts)?;

    let left_subject = build_subject_binding(
        left_rel,
        &request.parley.inventory.namespace,
        &base_cut_id,
        &branch_id,
        &request.policy,
    );
    let right_subject = build_subject_binding(
        right_rel,
        &request.parley.inventory.namespace,
        &base_cut_id,
        &branch_id,
        &request.policy,
    );
    let typed_plan = run_static_v2_typecheck(&request.policy, &left_subject, &right_subject)
        .map_err(|reason| Box::new(rejected_empty(reason, policy, counts)))?;

    let scope_digest =
        verify_baseline_receipt_contracts(request, &typed_plan, &base_cut_id, policy, counts)?;

    if let Some(token) = request.parley.admission_token {
        validate_admission_token_bindings(
            request,
            token,
            &overlay_digest,
            &base_cut_id,
            &scope_digest,
            policy,
            counts,
        )?;
    }

    Ok(PreparedBranchBindings {
        left_rel,
        right_rel,
        target_is_left,
        base_cut_id,
        overlay_digest,
        scenario_digest,
        branch_id,
        scope_digest,
        left_subject,
        right_subject,
        typed_plan,
    })
}

fn validate_baseline_receipt_shape(
    request: &ParleyJoinBranchRequest<'_>,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(), Box<JoinBranchOutcome>> {
    verify_join_receipt(request.baseline_receipt).map_err(|err| {
        Box::new(rejected_empty(
            JoinBranchRefusalReason::InvalidBaselineReceipt {
                detail: err.to_string(),
            },
            policy,
            counts,
        ))
    })?;
    if request.baseline_receipt.subject_kind != JoinReceiptSubjectKind::Observed {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::InvalidBaselineReceipt {
                detail:
                    "nested hypothetical join branching is forbidden; baseline must be Observed"
                        .to_owned(),
            },
            policy,
            counts,
        )));
    }
    Ok(())
}

fn validate_parley_authority_and_overlay(
    request: &ParleyJoinBranchRequest<'_>,
    left_rel: &str,
    right_rel: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(), Box<JoinBranchOutcome>> {
    validate_authoritative_inventory(request.parley.inventory).map_err(|err| {
        Box::new(rejected_empty(
            JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidAuthorityOrManifest {
                    detail: err.to_string(),
                },
            ),
            policy,
            counts,
        ))
    })?;
    if request.parley.manifest.entries.is_empty()
        || request.parley.manifest.digest.trim().is_empty()
    {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidAuthorityOrManifest {
                    detail: "cut manifest must have non-empty entries and digest".to_owned(),
                },
            ),
            policy,
            counts,
        )));
    }

    let overlay = request.parley.overlay;
    if overlay.provider() != PARLEY_PROVIDER_KIND {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::ScopeBindingMismatch {
                field: "overlay.provider",
                detail: format!(
                    "expected `{PARLEY_PROVIDER_KIND}`, found `{}`",
                    overlay.provider()
                ),
            },
            policy,
            counts,
        )));
    }
    if overlay.namespace() != request.parley.inventory.namespace {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::ScopeBindingMismatch {
                field: "overlay.namespace",
                detail: "overlay namespace disagreed with authoritative inventory".to_owned(),
            },
            policy,
            counts,
        )));
    }
    if overlay.relation() != left_rel && overlay.relation() != right_rel {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::ScopeBindingMismatch {
                field: "overlay.relation",
                detail: format!(
                    "overlay relation `{}` does not match join operands (`{left_rel}`, `{right_rel}`)",
                    overlay.relation()
                ),
            },
            policy,
            counts,
        )));
    }
    if overlay.base_cut_digest() != request.baseline_receipt.ordered_subjects[0].native_cut_digest {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::InvalidBaselineReceipt {
                detail: "overlay baseCutDigest disagreed with observed baseline receipt cut"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    }
    Ok(())
}

fn verify_baseline_receipt_contracts(
    request: &ParleyJoinBranchRequest<'_>,
    typed_plan: &TypedJoinPlan,
    base_cut_id: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<String, Box<JoinBranchOutcome>> {
    let base = request.baseline_receipt;
    let ir_digest = query_ir_v2_digest_hex(request.policy.ir).map_err(|err| {
        Box::new(rejected_empty(
            JoinBranchRefusalReason::StaticTypeCheckFailed {
                detail: err.to_string(),
            },
            policy,
            counts,
        ))
    })?;
    let scope_binding = request
        .policy
        .checked_authorization
        .scope_binding()
        .map_err(|err| {
            Box::new(rejected_empty(
                JoinBranchRefusalReason::ScopeBindingMismatch {
                    field: "scopeBinding",
                    detail: err.to_string(),
                },
                policy,
                counts,
            ))
        })?;

    let expected_auth_scope: Vec<String> = request
        .policy
        .checked_authorization
        .authorized_relations
        .iter()
        .cloned()
        .collect();
    if request.exec_ctx.authorized_scopes
        != request.policy.checked_authorization.authorized_relations
    {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::ScopeBindingMismatch {
                field: "authorizedScopes",
                detail:
                    "ExecContext authorized scopes disagreed with CheckedAuthorization relations"
                        .to_owned(),
            },
            policy,
            counts,
        )));
    }
    if request.parley.authorization_scope != request.policy.checked_authorization.population_scope {
        return Err(reject_scope_mismatch(
            "authorizationScope",
            "parley authorization_scope disagreed with CheckedAuthorization population_scope",
            policy,
            counts,
        ));
    }

    if base.query_ir_digest != ir_digest
        || base.base_catalog_digest != request.policy.catalog_pair.base_digest()
        || base.evidence_catalog_digest != request.policy.catalog_pair.companion_digest()
        || base.relationship != typed_plan.relationship()
        || base.join_kind != typed_plan.kind()
        || base.direction != typed_plan.direction()
        || base.numeric_profile_id != request.policy.ir.numeric_profile
        || base.execution_profile != JOIN_EXECUTION_PROFILE_V2
        || base.audience != request.policy.checked_authorization.audience
        || base.population_scope != request.policy.checked_authorization.population_scope
        || base.scope_digest != scope_binding.scope_digest()
        || base.authorized_scope != expected_auth_scope
        || base.ordered_subjects[0].relation != typed_plan.left_relation()
        || base.ordered_subjects[1].relation != typed_plan.right_relation()
        || base.ordered_subjects[0].provider_kind != PARLEY_PROVIDER_KIND
        || base.ordered_subjects[0].namespace != request.parley.inventory.namespace
        || base.ordered_subjects[0].native_cut_digest != base_cut_id
        || base.ordered_subjects[1].native_cut_digest != base_cut_id
        || base.ordered_subjects[0].cut_timestamp != request.policy.cut_timestamp
        || base.ordered_subjects[0].resolver_version != request.policy.resolver_version
    {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::InvalidBaselineReceipt {
                detail:
                    "observed baseline JoinReceipt disagreed with query, catalog, scope, or cut"
                        .to_owned(),
            },
            policy,
            counts,
        )));
    }
    Ok(scope_binding.scope_digest().to_owned())
}

fn resolve_expected_numeric_profile_digest(
    numeric_profile: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<String, Box<JoinBranchOutcome>> {
    let profile = match numeric_profile {
        EXACT_PROFILE_ID => NumericProfile::ExactV1,
        KEN_BINARY64_PROFILE_ID => NumericProfile::Binary64FiniteV1,
        other => {
            return Err(Box::new(rejected_empty(
                JoinBranchRefusalReason::ScopeBindingMismatch {
                    field: "numericProfile",
                    detail: format!("unsupported numeric profile `{other}`"),
                },
                policy,
                counts,
            )));
        }
    };
    profile_digest_hex(profile).map_err(|err| {
        Box::new(failed(
            JoinBranchExecError::InvalidIdentity {
                detail: format!("failed to compute numeric profile digest: {err}"),
            },
            policy,
            counts,
        ))
    })
}

fn reject_scope_mismatch(
    field: &'static str,
    detail: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Box<JoinBranchOutcome> {
    Box::new(rejected_empty(
        JoinBranchRefusalReason::ScopeBindingMismatch {
            field,
            detail: detail.to_owned(),
        },
        policy,
        counts,
    ))
}

fn validate_admission_token_bindings(
    request: &ParleyJoinBranchRequest<'_>,
    token: &OperationAdmissionToken,
    overlay_digest: &str,
    base_cut_id: &str,
    scope_digest: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(), Box<JoinBranchOutcome>> {
    let reject_token = |detail: String| {
        Box::new(rejected_empty(
            JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::OperationTokenRejected { detail },
            ),
            policy,
            counts,
        ))
    };

    if let Err(err) = token.verify_for_source_rehearsal(overlay_digest) {
        return Err(reject_token(format!("{} ({err:?})", err.code())));
    }
    let [subject] = token.ordered_subjects() else {
        return Err(reject_token(
            "source rehearsal admission token must bind exactly one subject".to_owned(),
        ));
    };
    if token.source_history_digest().is_none() || request.parley.targeted_source_history.is_none() {
        return Err(reject_token(
            "source rehearsal admission token requires a bound targeted source_history inventory"
                .to_owned(),
        ));
    }

    let expected_numeric_digest = resolve_expected_numeric_profile_digest(
        &request.policy.ir.numeric_profile,
        policy,
        counts,
    )?;
    let (trust_digest, _) = build_dispatch_identities(&request.policy)
        .map_err(|err| Box::new(failed(err, policy, counts)))?;

    if subject.provider_kind != PARLEY_PROVIDER_KIND
        || subject.namespace != request.parley.inventory.namespace
        || subject.native_cut_digest != base_cut_id
    {
        return Err(reject_token(
            "admission token subject disagreed with Parley-vous provider, namespace, or base cut"
                .to_owned(),
        ));
    }
    if subject.catalog_digest != request.policy.catalog_pair.base_digest() {
        return Err(reject_scope_mismatch(
            "admissionToken.catalogDigest",
            "admission token base catalog digest disagreed with request catalog pair",
            policy,
            counts,
        ));
    }
    if subject.evidence_catalog_digest.as_deref()
        != Some(request.policy.catalog_pair.companion_digest())
    {
        return Err(reject_scope_mismatch(
            "admissionToken.evidenceCatalogDigest",
            "admission token companion catalog digest disagreed with request catalog pair",
            policy,
            counts,
        ));
    }
    if subject.numeric_profile_id != request.policy.ir.numeric_profile
        || subject.numeric_profile_digest != expected_numeric_digest
    {
        return Err(reject_scope_mismatch(
            "admissionToken.numericProfile",
            "admission token numeric profile disagreed with request QueryIrV2",
            policy,
            counts,
        ));
    }
    if subject.resolver_version != request.policy.resolver_version {
        return Err(reject_scope_mismatch(
            "admissionToken.resolverVersion",
            "admission token resolverVersion disagreed with request policy",
            policy,
            counts,
        ));
    }
    if token.audience() != request.policy.checked_authorization.audience
        || token.scope_digest() != scope_digest
        || subject.scope_digest != scope_digest
        || token.admission_policy_digest() != request.policy.admission_policy_digest
        || token.trust_snapshot_digest() != trust_digest
    {
        return Err(reject_scope_mismatch(
            "admissionToken.policy",
            "admission token audience, scope, admission policy, or trust snapshot disagreed with request policy",
            policy,
            counts,
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 2: Resolve BOTH operands from one committed Parley-vous cut
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn resolve_verified_dual_cut(
    fs: &impl Filesystem,
    root: &str,
    inventory: &AuthoritativeInventory,
    manifest: &CutManifest,
    left_rel: &str,
    right_rel: &str,
    budget: ScenarioResolutionBudget,
    ctx: &ExecContext,
) -> Result<ResolvedDualCut, JoinBranchExecError> {
    if ctx.is_cancelled() {
        return Err(JoinBranchExecError::Cancelled);
    }
    validate_authoritative_inventory(inventory).map_err(|err| {
        JoinBranchExecError::BaselineRefused(JoinBranchRefusalReason::ScenarioResolution(
            ScenarioRefusalReason::InvalidAuthorityOrManifest {
                detail: err.to_string(),
            },
        ))
    })?;
    verify_cut_against_inventory(inventory, manifest)
        .map_err(|err| JoinBranchExecError::BaselineRefused(classify_coverage_reason(err)))?;

    let (_verified_cut, scanned) = verify_and_scan_cut_with_limit_cancellable(
        fs,
        root,
        manifest,
        budget.max_assertions,
        || ctx.is_cancelled(),
    )
    .map_err(|err| match err {
        ScanError::Cancelled => JoinBranchExecError::Cancelled,
        ScanError::RecordLimitExceeded { observed, max } => JoinBranchExecError::BaselineRefused(
            JoinBranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::BudgetExceeded {
                limit: "maxAssertions",
                observed,
                max,
            }),
        ),
        ScanError::Manifest(manifest_err) => {
            JoinBranchExecError::BaselineRefused(classify_manifest_reason(manifest_err))
        }
        other => JoinBranchExecError::BaselineRefused(JoinBranchRefusalReason::ScenarioResolution(
            ScenarioRefusalReason::InvalidAuthorityOrManifest {
                detail: other.to_string(),
            },
        )),
    })?;
    if ctx.is_cancelled() {
        return Err(JoinBranchExecError::Cancelled);
    }

    let mut assertions = Vec::with_capacity(scanned.records.len());
    for rec in &scanned.records {
        if ctx.is_cancelled() {
            return Err(JoinBranchExecError::Cancelled);
        }
        let parsed = parse_assertion(rec).map_err(|err| {
            JoinBranchExecError::BaselineRefused(JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidNativeHistory {
                    detail: err.to_string(),
                },
            ))
        })?;
        assertions.push(parsed);
    }

    let resolved = resolve_assertions(&scanned.cut_id, &assertions).map_err(|err| {
        JoinBranchExecError::BaselineRefused(JoinBranchRefusalReason::ScenarioResolution(
            ScenarioRefusalReason::InvalidNativeHistory {
                detail: err.to_string(),
            },
        ))
    })?;
    if resolved.evidence.len() > budget.max_facts {
        return Err(JoinBranchExecError::BaselineRefused(
            JoinBranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::BudgetExceeded {
                limit: "maxFacts",
                observed: resolved.evidence.len(),
                max: budget.max_facts,
            }),
        ));
    }

    let fact_relations = extract_required_join_fact_relations(&assertions)
        .map_err(JoinBranchExecError::BaselineRefused)?;

    let left_silver: Vec<SilverRow> = resolved
        .rows
        .iter()
        .filter(|row| fact_relations.get(&row.fact_id).map(String::as_str) == Some(left_rel))
        .cloned()
        .collect();
    let right_silver: Vec<SilverRow> = resolved
        .rows
        .into_iter()
        .filter(|row| fact_relations.get(&row.fact_id).map(String::as_str) == Some(right_rel))
        .collect();

    Ok(ResolvedDualCut {
        cut_id: scanned.cut_id,
        left_silver,
        right_silver,
    })
}

fn resolve_targeted_operand_for_branch(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyJoinBranchRequest<'_>,
    prep: &PreparedBranchBindings<'_>,
    targeted_rel: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<ken_history::ResolvedScenario, Box<JoinBranchOutcome>> {
    let scenario_req = ScenarioResolutionRequest {
        inventory: request.parley.inventory,
        manifest: request.parley.manifest,
        overlay: request.parley.overlay,
        relation: targeted_rel,
        authorization_scope: request.parley.authorization_scope,
        source_history: request.parley.targeted_source_history,
        admission_token: request.parley.admission_token,
        disclosure_policy: policy,
        budget: request.budgets.scenario,
    };

    let scenario_outcome = resolve_parley_scenario_cancellable(fs, root, &scenario_req, || {
        request.exec_ctx.is_cancelled()
    })
    .map_err(|_| Box::new(failed(JoinBranchExecError::Cancelled, policy, counts)))?;

    let resolved = match scenario_outcome {
        ScenarioResolutionOutcome::Resolved(r) => *r,
        ScenarioResolutionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
        } => {
            return Err(Box::new(requires_evidence_empty(
                JoinBranchRefusalReason::ScenarioResolution(reason),
                disclosure_policy,
                counts,
            )));
        }
        ScenarioResolutionOutcome::Rejected {
            reason,
            disclosure_policy,
        } => {
            return Err(Box::new(rejected_empty(
                JoinBranchRefusalReason::ScenarioResolution(reason),
                disclosure_policy,
                counts,
            )));
        }
    };

    if !resolved.is_counterfactual
        || resolved.base_cut_id != prep.base_cut_id
        || resolved.overlay_digest != prep.overlay_digest
    {
        return Err(reject_scope_mismatch(
            "resolvedScenario",
            "resolved scenario bindings disagreed with pinned join branch",
            policy,
            counts,
        ));
    }
    Ok(resolved)
}

fn resolve_both_operands_for_branch(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyJoinBranchRequest<'_>,
    prep: &PreparedBranchBindings<'_>,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<ResolvedBranchOperands, Box<JoinBranchOutcome>> {
    if request.exec_ctx.is_cancelled() {
        return Err(Box::new(failed(
            JoinBranchExecError::Cancelled,
            policy,
            counts,
        )));
    }

    let targeted_rel = request.parley.overlay.relation();
    let sibling_rel = if prep.target_is_left {
        prep.right_rel
    } else {
        prep.left_rel
    };

    // I-10: Validate sibling_source_history structural canonicalization and (relation, cut_digest)
    // binding BEFORE resolve_parley_scenario_cancellable can return RequiresEvidence on an incomplete target.
    if let Some(sibling_hist) = request.parley.sibling_source_history {
        let _ = validate_sibling_source_history_header(
            sibling_hist,
            sibling_rel,
            &prep.base_cut_id,
            policy,
            counts,
        )?;
    }

    let resolved_targeted = match resolve_targeted_operand_for_branch(
        fs,
        root,
        request,
        prep,
        targeted_rel,
        policy,
        counts,
    ) {
        Ok(resolved) => resolved,
        Err(targeted_outcome)
            if matches!(
                *targeted_outcome,
                JoinBranchOutcome::RequiresEvidence { .. }
            ) =>
        {
            // IB-5: Preserve Rejected-over-RequiresEvidence (and cancellation Failed) precedence
            // across operands by still verifying the sibling operand and sibling_source_history
            // whenever targeted resolution stops with RequiresEvidence.
            match resolve_aligned_sibling_operand(
                fs,
                root,
                request,
                sibling_rel,
                &prep.base_cut_id,
                policy,
                counts,
            ) {
                Err(sibling_outcome)
                    if matches!(
                        *sibling_outcome,
                        JoinBranchOutcome::Rejected { .. } | JoinBranchOutcome::Failed { .. }
                    ) =>
                {
                    return Err(sibling_outcome);
                }
                Ok(_) | Err(_) => return Err(targeted_outcome),
            }
        }
        Err(targeted_outcome) => return Err(targeted_outcome),
    };

    let sibling_rows = resolve_aligned_sibling_operand(
        fs,
        root,
        request,
        sibling_rel,
        &resolved_targeted.base_cut_id,
        policy,
        counts,
    )?;

    let (baseline_left_silver, branch_left_silver, baseline_right_silver, branch_right_silver) =
        if prep.target_is_left {
            (
                resolved_targeted.baseline_rows,
                resolved_targeted.branch_rows,
                sibling_rows.clone(),
                sibling_rows,
            )
        } else {
            (
                sibling_rows.clone(),
                sibling_rows,
                resolved_targeted.baseline_rows,
                resolved_targeted.branch_rows,
            )
        };

    Ok(ResolvedBranchOperands {
        inventory_digest: resolved_targeted.inventory_digest,
        baseline_left_silver,
        baseline_right_silver,
        branch_left_silver,
        branch_right_silver,
        targeted_trace: resolved_targeted.trace,
    })
}

fn scan_aligned_sibling_cut_cancellable(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyJoinBranchRequest<'_>,
    expected_cut_id: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<ken_history::ScannedCut, Box<JoinBranchOutcome>> {
    if request.exec_ctx.is_cancelled() {
        return Err(Box::new(failed(
            JoinBranchExecError::Cancelled,
            policy,
            counts,
        )));
    }
    if let Err(err) =
        verify_cut_against_inventory(request.parley.inventory, request.parley.manifest)
    {
        return Err(Box::new(classify_coverage_outcome(err, policy, counts)));
    }

    let (_verified_cut, scanned) = match verify_and_scan_cut_with_limit_cancellable(
        fs,
        root,
        request.parley.manifest,
        request.budgets.scenario.max_assertions,
        || request.exec_ctx.is_cancelled(),
    ) {
        Ok(pair) => pair,
        Err(ScanError::Cancelled) => {
            return Err(Box::new(failed(
                JoinBranchExecError::Cancelled,
                policy,
                counts,
            )));
        }
        Err(ScanError::RecordLimitExceeded { observed, max }) => {
            return Err(Box::new(rejected_empty(
                JoinBranchRefusalReason::ScenarioResolution(
                    ScenarioRefusalReason::BudgetExceeded {
                        limit: "maxAssertions",
                        observed,
                        max,
                    },
                ),
                policy,
                counts,
            )));
        }
        Err(ScanError::Manifest(err)) => {
            return Err(Box::new(classify_manifest_outcome(err, policy, counts)));
        }
        Err(err) => {
            return Err(Box::new(rejected_empty(
                JoinBranchRefusalReason::ScenarioResolution(
                    ScenarioRefusalReason::InvalidAuthorityOrManifest {
                        detail: err.to_string(),
                    },
                ),
                policy,
                counts,
            )));
        }
    };
    if request.exec_ctx.is_cancelled() {
        return Err(Box::new(failed(
            JoinBranchExecError::Cancelled,
            policy,
            counts,
        )));
    }
    if scanned.cut_id != expected_cut_id {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::CutDigestMismatch {
                expected: expected_cut_id.to_owned(),
                actual: scanned.cut_id,
            }),
            policy,
            counts,
        )));
    }
    Ok(scanned)
}

fn resolve_aligned_sibling_operand(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyJoinBranchRequest<'_>,
    sibling_rel: &str,
    expected_cut_id: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<Vec<SilverRow>, Box<JoinBranchOutcome>> {
    let scanned =
        scan_aligned_sibling_cut_cancellable(fs, root, request, expected_cut_id, policy, counts)?;

    let mut assertions = Vec::with_capacity(scanned.records.len());
    for rec in &scanned.records {
        if request.exec_ctx.is_cancelled() {
            return Err(Box::new(failed(
                JoinBranchExecError::Cancelled,
                policy,
                counts,
            )));
        }
        let parsed = parse_assertion(rec).map_err(|err| {
            Box::new(rejected_empty(
                JoinBranchRefusalReason::ScenarioResolution(
                    ScenarioRefusalReason::InvalidNativeHistory {
                        detail: err.to_string(),
                    },
                ),
                policy,
                counts,
            ))
        })?;
        assertions.push(parsed);
    }

    let fact_relations = extract_required_join_fact_relations(&assertions)
        .map_err(|reason| Box::new(rejected_empty(reason, policy, counts)))?;

    if let Some(sibling_hist) = request.parley.sibling_source_history {
        verify_sibling_source_history(
            sibling_hist,
            sibling_rel,
            expected_cut_id,
            &assertions,
            policy,
            counts,
        )?;
    }

    let resolved = resolve_assertions(&scanned.cut_id, &assertions).map_err(|err| {
        Box::new(rejected_empty(
            JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidNativeHistory {
                    detail: err.to_string(),
                },
            ),
            policy,
            counts,
        ))
    })?;

    Ok(resolved
        .rows
        .into_iter()
        .filter(|row| fact_relations.get(&row.fact_id).map(String::as_str) == Some(sibling_rel))
        .collect())
}

fn validate_sibling_source_history_header(
    supplied: &SourceHistoryInventory,
    sibling_rel: &str,
    cut_id: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<SourceHistoryInventory, Box<JoinBranchOutcome>> {
    let invalid_inv = |detail: String| {
        Box::new(rejected_empty(
            JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidSourceHistoryInventory { detail },
            ),
            policy,
            counts,
        ))
    };
    let canonical = supplied
        .canonicalize()
        .map_err(|err| invalid_inv(err.to_string()))?;
    if canonical.relation != sibling_rel || canonical.cut_digest != cut_id {
        return Err(invalid_inv(format!(
            "sibling source history ({}, {}) disagreed with ({sibling_rel}, {cut_id})",
            canonical.relation, canonical.cut_digest
        )));
    }
    Ok(canonical)
}

fn verify_sibling_source_history(
    supplied: &SourceHistoryInventory,
    sibling_rel: &str,
    cut_id: &str,
    assertions: &[Assertion],
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(), Box<JoinBranchOutcome>> {
    let invalid_inv = |detail: String| {
        Box::new(rejected_empty(
            JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidSourceHistoryInventory { detail },
            ),
            policy,
            counts,
        ))
    };

    let canonical =
        validate_sibling_source_history_header(supplied, sibling_rel, cut_id, policy, counts)?;
    let expected = build_source_history_inventory_from_assertions(sibling_rel, cut_id, assertions)
        .map_err(|err| {
            Box::new(rejected_empty(
                JoinBranchRefusalReason::ScenarioResolution(
                    ScenarioRefusalReason::InvalidNativeHistory {
                        detail: err.to_string(),
                    },
                ),
                policy,
                counts,
            ))
        })?;
    let expected_canonical = expected
        .canonicalize()
        .map_err(|err| invalid_inv(err.to_string()))?;

    // I-10: Enforce Rejected-over-RequiresEvidence precedence by rejecting any extra/unexpected
    // fact or any Complete role entry disagreeing with expected_canonical BEFORE reporting
    // missing or redacted roles as RequiresEvidence.
    for entry in &canonical.entries {
        let Some(expected_entry) = expected_canonical.role_entry(&entry.fact_id, entry.role) else {
            return Err(invalid_inv(format!(
                "sibling source history contains unexpected entry ({}, {:?}) absent from verified Bronze cut",
                entry.fact_id, entry.role
            )));
        };
        if entry.state == SourceRoleCoverageState::Complete && entry != expected_entry {
            return Err(invalid_inv(format!(
                "sibling source history Complete entry ({}, {:?}) disagreed with verified Bronze cut",
                entry.fact_id, entry.role
            )));
        }
    }

    check_sibling_role_completeness(&canonical, &expected_canonical, sibling_rel, policy, counts)?;
    if canonical != expected_canonical {
        return Err(invalid_inv(
            "sibling source history disagreed with verified Bronze cut".to_owned(),
        ));
    }
    Ok(())
}

fn check_sibling_role_completeness(
    canonical: &SourceHistoryInventory,
    expected_canonical: &SourceHistoryInventory,
    sibling_rel: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(), Box<JoinBranchOutcome>> {
    let facts: BTreeSet<&str> = expected_canonical
        .entries
        .iter()
        .map(|e| e.fact_id.as_str())
        .collect();
    for fact_id in facts {
        for role in SourceHistoryRole::ALL {
            match canonical.role_entry(fact_id, role).map(|e| e.state) {
                Some(SourceRoleCoverageState::Complete) => {}
                Some(SourceRoleCoverageState::Redacted) => {
                    return Err(Box::new(requires_evidence_empty(
                        JoinBranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::RedactedSourceHistory {
                                fact_id: fact_id.to_owned(),
                                role,
                                detail: format!(
                                    "sibling relation `{sibling_rel}` role {role:?} for `{fact_id}` is redacted"
                                ),
                            },
                        ),
                        policy,
                        counts,
                    )));
                }
                None | Some(SourceRoleCoverageState::Missing) => {
                    return Err(Box::new(requires_evidence_empty(
                        JoinBranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::IncompleteSourceHistory {
                                fact_id: fact_id.to_owned(),
                                role,
                                detail: format!(
                                    "sibling relation `{sibling_rel}` role {role:?} for `{fact_id}` is missing"
                                ),
                            },
                        ),
                        policy,
                        counts,
                    )));
                }
            }
        }
    }
    Ok(())
}

fn extract_required_join_fact_relations(
    assertions: &[Assertion],
) -> Result<BTreeMap<String, String>, JoinBranchRefusalReason> {
    let mut relations: BTreeMap<String, String> = BTreeMap::new();
    let mut fact_ids: BTreeSet<&str> = BTreeSet::new();
    for assertion in assertions {
        fact_ids.insert(assertion.fact_id.as_str());
        let AssertionKind::Assert { payload } = &assertion.kind else {
            continue;
        };
        let Some(rel_name) = payload
            .as_object()
            .and_then(|o| o.get("relation"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty() && !s.as_bytes().contains(&0))
        else {
            return Err(JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidNativeHistory {
                    detail: format!(
                        "multi-relation join cut assertion ({}, {}) for fact `{}` must carry a valid `relation` string",
                        assertion.id.run, assertion.id.seq, assertion.fact_id
                    ),
                },
            ));
        };
        if let Some(prev) = relations.get(&assertion.fact_id) {
            if prev != rel_name {
                return Err(JoinBranchRefusalReason::ScenarioResolution(
                    ScenarioRefusalReason::InvalidNativeHistory {
                        detail: format!(
                            "fact `{}` declares conflicting relations `{prev}` and `{rel_name}`",
                            assertion.fact_id
                        ),
                    },
                ));
            }
        } else {
            relations.insert(assertion.fact_id.clone(), rel_name.to_owned());
        }
    }
    for fid in fact_ids {
        if !relations.contains_key(fid) {
            return Err(JoinBranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidNativeHistory {
                    detail: format!(
                        "fact `{fid}` in multi-relation join cut has no asserted `relation` discriminator"
                    ),
                },
            ));
        }
    }
    Ok(relations)
}

// ---------------------------------------------------------------------------
// Step 3 & 4: Decode bags, rebuild K, regenerate or admit branch coverage
// ---------------------------------------------------------------------------

fn decode_and_verify_operand_bags(
    request: &ParleyJoinBranchRequest<'_>,
    resolved: &ResolvedBranchOperands,
    policy: DiagnosticDisclosurePolicy,
    counts: &mut JoinBranchExecutionCounts,
) -> Result<DecodedBranchBags, Box<JoinBranchOutcome>> {
    let mut tracker = ExactTracker::new(request.budgets.exact);
    let (baseline_left_rows, baseline_left_segments) = decode_join_operand_rows(
        &resolved.baseline_left_silver,
        request.parley.left_schema,
        &mut tracker,
        request.exec_ctx,
    )
    .map_err(|err| Box::new(failed(err, policy, *counts)))?;
    let (baseline_right_rows, baseline_right_segments) = decode_join_operand_rows(
        &resolved.baseline_right_silver,
        request.parley.right_schema,
        &mut tracker,
        request.exec_ctx,
    )
    .map_err(|err| Box::new(failed(err, policy, *counts)))?;
    let (branch_left_rows, branch_left_segments) = decode_join_operand_rows(
        &resolved.branch_left_silver,
        request.parley.left_schema,
        &mut tracker,
        request.exec_ctx,
    )
    .map_err(|err| Box::new(failed(err, policy, *counts)))?;
    let (branch_right_rows, branch_right_segments) = decode_join_operand_rows(
        &resolved.branch_right_silver,
        request.parley.right_schema,
        &mut tracker,
        request.exec_ctx,
    )
    .map_err(|err| Box::new(failed(err, policy, *counts)))?;

    counts.baseline_left_rows = baseline_left_rows.len();
    counts.baseline_right_rows = baseline_right_rows.len();
    counts.branch_left_rows = branch_left_rows.len();
    counts.branch_right_rows = branch_right_rows.len();

    let (base_left_digest, _) = canonical_segment_rows_digest_hex(&baseline_left_segments)
        .map_err(|err| {
            Box::new(failed(
                JoinBranchExecError::EvidenceProduction(err.into()),
                policy,
                *counts,
            ))
        })?;
    if base_left_digest
        != request
            .baseline_receipt
            .match_evidence
            .left_input_content_digest
    {
        return Err(Box::new(rejected_empty(
            JoinBranchRefusalReason::InvalidBaselineReceipt {
                detail: "verified baseline left Silver rows disagreed with baseline JoinReceipt leftInputContentDigest"
                    .to_owned(),
            },
            policy,
            *counts,
        )));
    }
    if request.baseline_receipt.coverage.coverage_mode == JoinMatchCoverageMode::FullRightRelation {
        let (base_right_digest, _) = canonical_segment_rows_digest_hex(&baseline_right_segments)
            .map_err(|err| {
                Box::new(failed(
                    JoinBranchExecError::EvidenceProduction(err.into()),
                    policy,
                    *counts,
                ))
            })?;
        if request
            .baseline_receipt
            .match_evidence
            .right_full_content_digest
            .as_deref()
            != Some(base_right_digest.as_str())
        {
            return Err(Box::new(rejected_empty(
                JoinBranchRefusalReason::InvalidBaselineReceipt {
                    detail: "verified baseline right Silver rows disagreed with baseline JoinReceipt rightFullContentDigest"
                        .to_owned(),
                },
                policy,
                *counts,
            )));
        }
    }

    Ok(DecodedBranchBags {
        baseline_left_rows,
        baseline_right_rows,
        baseline_left_segments,
        baseline_right_segments,
        branch_left_rows,
        branch_right_rows,
        branch_left_segments,
        branch_right_segments,
    })
}

fn verify_baseline_receipt_against_rows(
    request: &ParleyJoinBranchRequest<'_>,
    typed_plan: &TypedJoinPlan,
    baseline_demand: &ReconstructedLeftDemand,
    baseline_right_segments: &[SegmentRow],
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(), Box<JoinBranchOutcome>> {
    let base = request.baseline_receipt;
    let reject_baseline = |detail: String| {
        Box::new(rejected_empty(
            JoinBranchRefusalReason::InvalidBaselineReceipt { detail },
            policy,
            counts,
        ))
    };

    if baseline_demand.left_predicates_digest != base.coverage.left_predicates_digest {
        return Err(reject_baseline(
            "verified baseline left predicates disagreed with baseline JoinReceipt leftPredicatesDigest"
                .to_owned(),
        ));
    }
    if baseline_demand.demanded_keys_digest != base.coverage.demanded_keys_digest {
        return Err(reject_baseline(
            "verified baseline demanded keys disagreed with baseline JoinReceipt demandedKeysDigest"
                .to_owned(),
        ));
    }
    if baseline_demand.left_filtered_row_count != base.coverage.left_filtered_row_count {
        return Err(reject_baseline(format!(
            "verified baseline left filtered row count ({}) disagreed with baseline JoinReceipt leftFilteredRowCount ({})",
            baseline_demand.left_filtered_row_count, base.coverage.left_filtered_row_count
        )));
    }

    let right_filters = request.policy.ir.join_node().right.local_filters();
    let expected_right_predicates_digest = compute_local_predicates_digest(
        typed_plan.right_relation(),
        &right_filters,
        &request.policy.ir.parameters,
    )
    .map_err(|err| {
        Box::new(failed(
            JoinBranchExecError::EvidenceProduction(err),
            policy,
            counts,
        ))
    })?;
    if expected_right_predicates_digest != base.coverage.right_predicates_digest {
        return Err(reject_baseline(
            "verified baseline right predicates disagreed with baseline JoinReceipt rightPredicatesDigest"
                .to_owned(),
        ));
    }

    let expected_key_domains: Vec<JoinKeyDomainBinding> = typed_plan
        .resolved_key_pairs()
        .iter()
        .map(JoinKeyDomainBinding::from)
        .collect();
    if expected_key_domains != base.coverage.key_domains {
        return Err(reject_baseline(
            "verified baseline key domains disagreed with baseline JoinReceipt keyDomains"
                .to_owned(),
        ));
    }

    if base.coverage.coverage_mode == JoinMatchCoverageMode::FullRightRelation {
        let expected_right_total = u64::try_from(baseline_right_segments.len()).map_err(|_| {
            Box::new(failed(
                JoinBranchExecError::EvidenceProduction(JoinCoverageError::InvalidShape(
                    "baseline right row count exceeded u64".to_owned(),
                )),
                policy,
                counts,
            ))
        })?;
        if base.match_evidence.right_total_row_count != Some(expected_right_total) {
            return Err(reject_baseline(format!(
                "verified baseline right total row count ({expected_right_total}) disagreed with baseline JoinReceipt rightTotalRowCount ({:?})",
                base.match_evidence.right_total_row_count
            )));
        }
    }

    let right_key_specs: Vec<(String, SemanticType)> = typed_plan
        .resolved_key_pairs()
        .iter()
        .map(|p| (p.right_field.clone(), p.semantic_type))
        .collect();
    let recomputed_multiplicities = recompute_baseline_right_multiplicities(
        baseline_right_segments,
        &right_filters,
        &right_key_specs,
        typed_plan.right_relation(),
        &baseline_demand.demanded_keys,
    )
    .map_err(|err| {
        Box::new(failed(
            JoinBranchExecError::EvidenceProduction(err),
            policy,
            counts,
        ))
    })?;
    if recomputed_multiplicities != base.match_evidence.key_multiplicities {
        return Err(reject_baseline(
            "verified baseline right multiplicities disagreed with baseline JoinReceipt keyMultiplicities"
                .to_owned(),
        ));
    }

    Ok(())
}

fn recompute_baseline_right_multiplicities(
    right_rows: &[SegmentRow],
    right_filters: &[&Expr],
    right_key_specs: &[(String, SemanticType)],
    right_relation: &str,
    demanded_keys: &[JoinKeyTuple],
) -> Result<Vec<JoinKeyMultiplicity>, JoinCoverageError> {
    if demanded_keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut grouped: BTreeMap<JoinKeyTuple, Vec<SegmentRow>> = demanded_keys
        .iter()
        .map(|k| (k.clone(), Vec::new()))
        .collect();

    for (row_index, row) in right_rows.iter().enumerate() {
        if !eval_local_operand_filters(row, right_filters, right_relation, row_index)? {
            continue;
        }
        let Some(key_tuple) = extract_key_tuple(
            row,
            right_key_specs,
            JoinSide::Right,
            right_relation,
            row_index,
        )?
        else {
            continue;
        };
        if let Some(bucket) = grouped.get_mut(&key_tuple) {
            bucket.push(row.clone());
        }
    }

    let mut key_multiplicities = Vec::with_capacity(grouped.len());
    for (key, bag) in grouped {
        let (bag_digest, _) = canonical_segment_rows_digest_hex(&bag)?;
        let count = u64::try_from(bag.len()).map_err(|_| {
            JoinCoverageError::InvalidShape("baseline right bag count exceeded u64".to_owned())
        })?;
        key_multiplicities.push(JoinKeyMultiplicity {
            key,
            right_match_count: count,
            right_bag_digest: bag_digest,
        });
    }
    Ok(key_multiplicities)
}

fn requested_branch_coverage_mode(
    request: &ParleyJoinBranchRequest<'_>,
    branch_demand: &ReconstructedLeftDemand,
) -> Option<JoinMatchCoverageMode> {
    match request.coverage_source {
        JoinBranchCoverageSource::Regenerate { desired_mode, .. } => {
            if branch_demand.left_filtered_row_count == 0 {
                Some(JoinMatchCoverageMode::EmptyLeftNoScan)
            } else {
                Some(desired_mode)
            }
        }
        JoinBranchCoverageSource::Supplied(supplied) => match supplied.right_evidence {
            RightMatchEvidence::Witnessed { witness, .. } => Some(witness.coverage_mode),
            RightMatchEvidence::Missing => None,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_and_verify_demands(
    request: &ParleyJoinBranchRequest<'_>,
    typed_plan: &TypedJoinPlan,
    baseline_left_segments: &[SegmentRow],
    baseline_right_segments: &[SegmentRow],
    branch_left_segments: &[SegmentRow],
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(ReconstructedLeftDemand, ReconstructedLeftDemand), Box<JoinBranchOutcome>> {
    let (baseline_demand, branch_demand) = reconstruct_before_and_after_demands(
        request,
        typed_plan,
        baseline_left_segments,
        branch_left_segments,
        policy,
        counts,
    )?;
    verify_baseline_receipt_against_rows(
        request,
        typed_plan,
        &baseline_demand,
        baseline_right_segments,
        policy,
        counts,
    )?;
    Ok((baseline_demand, branch_demand))
}

fn reconstruct_before_and_after_demands(
    request: &ParleyJoinBranchRequest<'_>,
    typed_plan: &TypedJoinPlan,
    baseline_left_segments: &[SegmentRow],
    branch_left_segments: &[SegmentRow],
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<(ReconstructedLeftDemand, ReconstructedLeftDemand), Box<JoinBranchOutcome>> {
    let baseline_demand = reconstruct_left_key_demand(
        request.policy.ir,
        typed_plan,
        baseline_left_segments,
        &request.budgets.coverage,
    )
    .map_err(|err| {
        Box::new(failed(
            JoinBranchExecError::EvidenceProduction(err),
            policy,
            counts,
        ))
    })?;
    let branch_demand = reconstruct_left_key_demand(
        request.policy.ir,
        typed_plan,
        branch_left_segments,
        &request.budgets.coverage,
    )
    .map_err(|err| {
        Box::new(failed(
            JoinBranchExecError::EvidenceProduction(err),
            policy,
            counts,
        ))
    })?;
    Ok((baseline_demand, branch_demand))
}

#[allow(clippy::too_many_arguments)]
fn admit_branch_coverage(
    request: &ParleyJoinBranchRequest<'_>,
    prep: &PreparedBranchBindings<'_>,
    branch_left_segments: &[SegmentRow],
    baseline_demand: &ReconstructedLeftDemand,
    branch_demand: &ReconstructedLeftDemand,
    lookup_key: &JoinBranchWitnessLookupKey,
    branch_provider: &JoinBranchProvider,
    evidence_verifier: &dyn EvidenceVerifier,
    match_verifier: &dyn JoinWitnessVerifier,
    witness_store: Option<&mut JoinBranchWitnessStore>,
    policy: DiagnosticDisclosurePolicy,
    counts: &mut JoinBranchExecutionCounts,
) -> Result<(CheckedJoinExecutionContext, JoinMatchWitness), Box<JoinBranchOutcome>> {
    match request.coverage_source {
        JoinBranchCoverageSource::Regenerate {
            desired_mode,
            producer_auth,
        } => {
            let produced = resolve_or_produce_branch_evidence(
                request,
                prep,
                branch_demand,
                desired_mode,
                producer_auth,
                lookup_key,
                branch_provider,
                witness_store,
                policy,
                counts,
            )?;
            let right_evidence = RightMatchEvidence::Witnessed {
                witness: &produced.match_witness,
                proof: &produced.match_proof,
                full_right_coverage: produced.right_full_witness.as_ref().map(|(w, p)| (w, p)),
            };
            let checked = run_offline_branch_admission(
                &request.policy,
                &prep.left_subject,
                &prep.right_subject,
                LeftInputEvidence {
                    witness: &produced.left_witness,
                    proof: &produced.left_proof,
                    rows: branch_left_segments,
                },
                right_evidence,
                request.budgets.coverage,
                evidence_verifier,
                match_verifier,
                baseline_demand,
                branch_demand,
                lookup_key,
                policy,
                *counts,
            )?;
            Ok((checked, produced.match_witness))
        }
        JoinBranchCoverageSource::Supplied(supplied) => {
            if let Some(store) = witness_store {
                store.record_supplied_lookup(lookup_key.clone());
            }
            let checked = run_offline_branch_admission(
                &request.policy,
                &prep.left_subject,
                &prep.right_subject,
                LeftInputEvidence {
                    witness: supplied.left_witness,
                    proof: supplied.left_proof,
                    rows: branch_left_segments,
                },
                supplied.right_evidence,
                request.budgets.coverage,
                evidence_verifier,
                match_verifier,
                baseline_demand,
                branch_demand,
                lookup_key,
                policy,
                *counts,
            )?;
            let match_witness = match supplied.right_evidence {
                RightMatchEvidence::Witnessed { witness, .. } => witness.clone(),
                RightMatchEvidence::Missing => {
                    return Err(Box::new(requires_evidence_with_keys(
                        JoinBranchRefusalReason::CoverageGap {
                            decision_digest: checked.decision_digest().to_owned(),
                            gaps: vec![JoinCoverageGapReason::MissingMatchWitness],
                            missing_demanded_keys: branch_demand.demanded_keys.clone(),
                        },
                        policy,
                        baseline_demand.demanded_keys.clone(),
                        branch_demand.demanded_keys.clone(),
                        Some(lookup_key.clone()),
                        *counts,
                    )));
                }
            };
            Ok((checked, match_witness))
        }
    }
}

fn authority_ref_matches_and_active(
    auth_ref: &AuthorityRef,
    producer_auth: &ken_compiler::JoinEvidenceProducerAuth,
    evaluation_time: UtcTimestamp,
) -> bool {
    if auth_ref.issuer_id != producer_auth.issuer_id
        || auth_ref.verifier_profile_id != producer_auth.verifier_profile_id
        || auth_ref.trust_snapshot_digest.as_deref()
            != Some(producer_auth.trust_snapshot_digest.as_str())
    {
        return false;
    }
    let (Some(valid_from_raw), Some(valid_until_raw)) = (
        auth_ref.valid_from.as_deref(),
        auth_ref.valid_until.as_deref(),
    ) else {
        return false;
    };
    let (Ok(valid_from), Ok(valid_until)) = (
        UtcTimestamp::parse(valid_from_raw),
        UtcTimestamp::parse(valid_until_raw),
    ) else {
        return false;
    };
    valid_from <= evaluation_time && evaluation_time < valid_until
}

fn cached_evidence_is_compatible(
    cached: &ProducedJoinEvidence,
    request: &ParleyJoinBranchRequest<'_>,
    prep: &PreparedBranchBindings<'_>,
    branch_demand: &ReconstructedLeftDemand,
    desired_mode: JoinMatchCoverageMode,
    producer_auth: &ken_compiler::JoinEvidenceProducerAuth,
    scope_digest: &str,
) -> bool {
    let mode_ok = if branch_demand.left_filtered_row_count == 0 {
        cached.match_witness.coverage_mode == JoinMatchCoverageMode::EmptyLeftNoScan
    } else {
        cached.match_witness.coverage_mode == desired_mode
            && (desired_mode != JoinMatchCoverageMode::FullRightRelation
                || cached.right_full_witness.is_some())
    };
    if !mode_ok {
        return false;
    }
    let mw = &cached.match_witness;
    if mw.base_catalog_digest != request.policy.catalog_pair.base_digest()
        || mw.evidence_catalog_digest != request.policy.catalog_pair.companion_digest()
        || mw.audience != request.policy.checked_authorization.audience
        || mw.scope_digest != scope_digest
        || mw.ordered_subjects[0] != prep.left_subject
        || mw.ordered_subjects[1] != prep.right_subject
    {
        return false;
    }
    let left_subj = &cached.left_witness.subject;
    if left_subj.catalog_digest != request.policy.catalog_pair.base_digest()
        || left_subj.evidence_catalog_digest.as_deref()
            != Some(request.policy.catalog_pair.companion_digest())
        || left_subj.scope_digest != scope_digest
        || left_subj.resolver_version != request.policy.resolver_version
        || left_subj.native_cut_digest != prep.left_subject.native_cut_digest
    {
        return false;
    }
    let eval_time = request.policy.evaluation_time;
    if !(mw.effective_valid_from <= eval_time && eval_time < mw.effective_valid_until) {
        return false;
    }
    if !authority_ref_matches_and_active(
        &cached.left_witness.authority_ref,
        producer_auth,
        eval_time,
    ) || !authority_ref_matches_and_active(&mw.authority_ref, producer_auth, eval_time)
    {
        return false;
    }
    if let Some((right_w, _)) = &cached.right_full_witness
        && !authority_ref_matches_and_active(&right_w.authority_ref, producer_auth, eval_time)
    {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn resolve_or_produce_branch_evidence(
    request: &ParleyJoinBranchRequest<'_>,
    prep: &PreparedBranchBindings<'_>,
    branch_demand: &ReconstructedLeftDemand,
    desired_mode: JoinMatchCoverageMode,
    producer_auth: &ken_compiler::JoinEvidenceProducerAuth,
    lookup_key: &JoinBranchWitnessLookupKey,
    branch_provider: &JoinBranchProvider,
    mut witness_store: Option<&mut JoinBranchWitnessStore>,
    policy: DiagnosticDisclosurePolicy,
    counts: &mut JoinBranchExecutionCounts,
) -> Result<ProducedJoinEvidence, Box<JoinBranchOutcome>> {
    let cached = witness_store
        .as_deref_mut()
        .and_then(|store| store.lookup(lookup_key).cloned())
        .filter(|ev| {
            cached_evidence_is_compatible(
                ev,
                request,
                prep,
                branch_demand,
                desired_mode,
                producer_auth,
                &lookup_key.scope_digest,
            )
        });
    if let Some(ev) = cached {
        return Ok(ev);
    }
    let fresh = produce_join_evidence(
        &JoinProducerRequest {
            ir: request.policy.ir,
            catalog_pair: request.policy.catalog_pair,
            left_subject: &prep.left_subject,
            right_subject: &prep.right_subject,
            join_authorization: request.policy.join_authorization,
            checked_authorization: request.policy.checked_authorization,
            desired_mode,
            budget: request.budgets.coverage,
            producer_auth,
            cancelled: request.exec_ctx.cancelled.as_ref(),
        },
        branch_provider,
    )
    .map_err(|err| {
        Box::new(failed(
            JoinBranchExecError::EvidenceProduction(err),
            policy,
            *counts,
        ))
    })?;
    counts.evidence_left_scans = branch_provider.evidence_left_scans();
    counts.evidence_right_scans = branch_provider.evidence_right_scans();
    if let Some(store) = witness_store {
        store.insert(lookup_key.clone(), fresh.clone(), "regenerated");
    }
    Ok(fresh)
}

#[allow(clippy::too_many_arguments)]
fn run_offline_branch_admission(
    policy_inputs: &JoinBranchPolicyInputs<'_>,
    left_subject: &JoinSubjectBinding,
    right_subject: &JoinSubjectBinding,
    left_evidence: LeftInputEvidence<'_>,
    right_evidence: RightMatchEvidence<'_>,
    budget: ken_compiler::JoinCoverageBudget,
    evidence_verifier: &dyn EvidenceVerifier,
    match_verifier: &dyn JoinWitnessVerifier,
    baseline_demand: &ReconstructedLeftDemand,
    branch_demand: &ReconstructedLeftDemand,
    lookup_key: &JoinBranchWitnessLookupKey,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> Result<CheckedJoinExecutionContext, Box<JoinBranchOutcome>> {
    let outcome = admit_join_checked(
        &CheckedJoinAdmissionRequest {
            ir: policy_inputs.ir,
            catalog_pair: policy_inputs.catalog_pair,
            left_subject,
            right_subject,
            join_authorization: policy_inputs.join_authorization,
            checked_authorization: policy_inputs.checked_authorization,
            trust_snapshot: policy_inputs.trust_snapshot,
            admission_policy_digest: policy_inputs.admission_policy_digest,
            evaluation_time: policy_inputs.evaluation_time,
            live_revocation_verified: policy_inputs.live_revocation_verified,
            left_evidence: Some(left_evidence),
            right_evidence,
            budget,
        },
        evidence_verifier,
        match_verifier,
    );

    match outcome {
        CheckedJoinAdmissionOutcome::Admitted(checked) => Ok(*checked),
        CheckedJoinAdmissionOutcome::RequiresEvidence {
            decision_digest,
            reasons,
            ..
        } => {
            let missing_demanded_keys = collect_missing_keys(&reasons);
            Err(Box::new(requires_evidence_with_keys(
                JoinBranchRefusalReason::CoverageGap {
                    decision_digest,
                    gaps: reasons,
                    missing_demanded_keys,
                },
                policy,
                baseline_demand.demanded_keys.clone(),
                branch_demand.demanded_keys.clone(),
                Some(lookup_key.clone()),
                counts,
            )))
        }
        CheckedJoinAdmissionOutcome::Rejected {
            decision_digest,
            reasons,
            ..
        } => {
            let missing_gaps = compute_uncovered_branch_key_gaps(branch_demand, right_evidence);
            Err(Box::new(rejected_with_keys(
                JoinBranchRefusalReason::CoverageRejected {
                    decision_digest,
                    rejections: reasons,
                    gaps: missing_gaps,
                },
                policy,
                baseline_demand.demanded_keys.clone(),
                branch_demand.demanded_keys.clone(),
                Some(lookup_key.clone()),
                counts,
            )))
        }
    }
}

fn compute_uncovered_branch_key_gaps(
    branch_demand: &ReconstructedLeftDemand,
    right_evidence: RightMatchEvidence<'_>,
) -> Vec<JoinCoverageGapReason> {
    match right_evidence {
        RightMatchEvidence::Missing => vec![JoinCoverageGapReason::MissingMatchWitness],
        RightMatchEvidence::Witnessed { witness, .. } => {
            let covered: BTreeSet<&JoinKeyTuple> =
                witness.key_multiplicities.iter().map(|m| &m.key).collect();
            let missing_keys: Vec<JoinKeyTuple> = branch_demand
                .demanded_keys
                .iter()
                .filter(|k| !covered.contains(k))
                .cloned()
                .collect();
            if missing_keys.is_empty() {
                Vec::new()
            } else {
                vec![JoinCoverageGapReason::MissingDemandedKeys { missing_keys }]
            }
        }
    }
}

fn collect_missing_keys(gaps: &[JoinCoverageGapReason]) -> Vec<JoinKeyTuple> {
    let mut keys = Vec::new();
    for gap in gaps {
        if let JoinCoverageGapReason::MissingDemandedKeys { missing_keys } = gap {
            for k in missing_keys {
                if !keys.contains(k) {
                    keys.push(k.clone());
                }
            }
        }
    }
    keys
}

#[allow(clippy::too_many_arguments)]
fn admit_produced_evidence(
    policy_inputs: &JoinBranchPolicyInputs<'_>,
    left_subject: &JoinSubjectBinding,
    right_subject: &JoinSubjectBinding,
    left_segments: &[SegmentRow],
    produced: &ProducedJoinEvidence,
    budget: ken_compiler::JoinCoverageBudget,
    evidence_verifier: &dyn EvidenceVerifier,
    match_verifier: &dyn JoinWitnessVerifier,
) -> Result<CheckedJoinExecutionContext, JoinBranchExecError> {
    let outcome = admit_join_checked(
        &CheckedJoinAdmissionRequest {
            ir: policy_inputs.ir,
            catalog_pair: policy_inputs.catalog_pair,
            left_subject,
            right_subject,
            join_authorization: policy_inputs.join_authorization,
            checked_authorization: policy_inputs.checked_authorization,
            trust_snapshot: policy_inputs.trust_snapshot,
            admission_policy_digest: policy_inputs.admission_policy_digest,
            evaluation_time: policy_inputs.evaluation_time,
            live_revocation_verified: policy_inputs.live_revocation_verified,
            left_evidence: Some(LeftInputEvidence {
                witness: &produced.left_witness,
                proof: &produced.left_proof,
                rows: left_segments,
            }),
            right_evidence: RightMatchEvidence::Witnessed {
                witness: &produced.match_witness,
                proof: &produced.match_proof,
                full_right_coverage: produced.right_full_witness.as_ref().map(|(w, p)| (w, p)),
            },
            budget,
        },
        evidence_verifier,
        match_verifier,
    );
    match outcome {
        CheckedJoinAdmissionOutcome::Admitted(checked) => Ok(*checked),
        CheckedJoinAdmissionOutcome::RequiresEvidence {
            decision_digest,
            reasons,
            ..
        } => {
            let missing_demanded_keys = collect_missing_keys(&reasons);
            Err(JoinBranchExecError::BaselineRefused(
                JoinBranchRefusalReason::CoverageGap {
                    decision_digest,
                    gaps: reasons,
                    missing_demanded_keys,
                },
            ))
        }
        CheckedJoinAdmissionOutcome::Rejected {
            decision_digest,
            reasons,
            ..
        } => Err(JoinBranchExecError::BaselineRefused(
            JoinBranchRefusalReason::CoverageRejected {
                decision_digest,
                rejections: reasons,
                gaps: Vec::new(),
            },
        )),
    }
}

// ---------------------------------------------------------------------------
// Step 5: Execute admitted v2 join and seal observed or hypothetical receipt
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn dispatch_and_seal_observed(
    policy_inputs: &JoinBranchPolicyInputs<'_>,
    left_subject: &JoinSubjectBinding,
    right_subject: &JoinSubjectBinding,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    provider: &JoinBranchProvider,
    exec_ctx: &ExecContext,
    budgets: &JoinBranchBudgets,
    metadata: crate::receipt::ExecutionMetadata,
) -> Result<(JoinBranchExecutionOutput, JoinReceipt), JoinBranchExecError> {
    let (trust_digest, pinned_pair) = build_dispatch_identities(policy_inputs)?;
    let contracts = CheckedJoinDispatchContracts {
        left_subject,
        right_subject,
        catalog_pair: &pinned_pair,
        join_authorization: policy_inputs.join_authorization,
        checked_authorization: policy_inputs.checked_authorization,
        trust_snapshot_digest: &trust_digest,
        admission_policy_digest: policy_inputs.admission_policy_digest,
        dispatch_time: policy_inputs.dispatch_time,
        cancelled: exec_ctx.cancelled.as_ref(),
    };

    match checked.typed_plan().kind() {
        JoinKind::Inner | JoinKind::Left => {
            let result = execute_forward_join(
                &ForwardJoinDispatchRequest {
                    checked,
                    match_witness,
                    catalog_pair: policy_inputs.catalog_pair,
                    ir: policy_inputs.ir,
                    contracts: &contracts,
                    exec_ctx,
                    budget: budgets.forward,
                },
                provider,
            )?;
            let receipt = emit_forward_join_receipt(
                checked,
                match_witness,
                policy_inputs.ir,
                exec_ctx,
                &result,
                metadata,
            )?;
            verify_join_receipt_against_forward_result(&receipt, checked, match_witness, &result)?;
            Ok((
                JoinBranchExecutionOutput::Forward(Box::new(result)),
                receipt,
            ))
        }
        JoinKind::Anti => {
            let outcome = execute_anti_join(
                &AntiJoinDispatchRequest {
                    checked,
                    match_witness,
                    ir: policy_inputs.ir,
                    contracts: &contracts,
                    exec_ctx,
                    budget: budgets.anti,
                },
                provider,
            )?;
            let receipt = emit_anti_join_receipt(
                checked,
                match_witness,
                policy_inputs.ir,
                exec_ctx,
                &outcome,
                metadata,
            )?;
            verify_join_receipt_against_anti_outcome(&receipt, checked, match_witness, &outcome)?;
            Ok((JoinBranchExecutionOutput::Anti(Box::new(outcome)), receipt))
        }
    }
}

fn build_dispatch_identities(
    policy_inputs: &JoinBranchPolicyInputs<'_>,
) -> Result<(String, PinnedCatalogPair), JoinBranchExecError> {
    let validated_trust =
        validate_trust_snapshot(policy_inputs.trust_snapshot, &EvidenceLimits::DEFAULT).map_err(
            |err| JoinBranchExecError::InvalidIdentity {
                detail: format!("invalid trust snapshot: {err}"),
            },
        )?;
    let trust_digest = trust_snapshot_digest_hex(&validated_trust).map_err(|err| {
        JoinBranchExecError::InvalidIdentity {
            detail: format!("failed to digest trust snapshot: {err}"),
        }
    })?;
    let pinned_pair = PinnedCatalogPair::new(
        policy_inputs.catalog_pair.base_digest(),
        policy_inputs.catalog_pair.companion_digest(),
    )
    .map_err(|err| JoinBranchExecError::InvalidIdentity {
        detail: err.to_string(),
    })?;
    Ok((trust_digest, pinned_pair))
}

#[allow(clippy::too_many_arguments)]
fn dispatch_and_seal_hypothetical(
    request: &ParleyJoinBranchRequest<'_>,
    prep: &PreparedBranchBindings<'_>,
    contracts: &CheckedJoinDispatchContracts<'_>,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    branch_provider: &JoinBranchProvider,
    counts: &mut JoinBranchExecutionCounts,
) -> Result<(JoinBranchExecutionOutput, JoinReceipt), JoinBranchExecError> {
    let expected_subject_kind = JoinReceiptSubjectKind::Hypothetical {
        scenario_id: request.parley.overlay.scenario_id().to_owned(),
        scenario_digest: prep.scenario_digest.clone(),
        baseline_receipt_digest: request.baseline_receipt.receipt_digest.clone(),
    };
    let binding = HypotheticalJoinReceiptBinding {
        scenario_id: request.parley.overlay.scenario_id(),
        scenario_digest: &prep.scenario_digest,
        baseline_receipt: request.baseline_receipt,
    };

    match checked.typed_plan().kind() {
        JoinKind::Inner | JoinKind::Left => {
            let result = execute_forward_join(
                &ForwardJoinDispatchRequest {
                    checked,
                    match_witness,
                    catalog_pair: request.policy.catalog_pair,
                    ir: request.policy.ir,
                    contracts,
                    exec_ctx: request.exec_ctx,
                    budget: request.budgets.forward,
                },
                branch_provider,
            )
            .inspect_err(|_| {
                counts.branch_left_exec_scans = branch_provider.exec_left_scans();
                counts.branch_right_exec_scans = branch_provider.exec_right_scans();
                if counts.branch_left_exec_scans > 0 {
                    counts.branch_join_executions = counts.branch_join_executions.saturating_add(1);
                }
            })?;
            counts.branch_join_executions = counts.branch_join_executions.saturating_add(1);
            counts.branch_left_exec_scans = branch_provider.exec_left_scans();
            counts.branch_right_exec_scans = branch_provider.exec_right_scans();
            counts.branch_output_rows = result.rows.len();

            let receipt = emit_hypothetical_forward_join_receipt(
                checked,
                match_witness,
                request.policy.ir,
                request.exec_ctx,
                &result,
                binding,
                request.metadata.clone(),
            )?;
            crate::join_receipt::verify::verify_hypothetical_join_receipt_against_forward_result(
                &receipt,
                checked,
                match_witness,
                &result,
                &expected_subject_kind,
            )?;
            Ok((
                JoinBranchExecutionOutput::Forward(Box::new(result)),
                receipt,
            ))
        }
        JoinKind::Anti => {
            let outcome = execute_anti_join(
                &AntiJoinDispatchRequest {
                    checked,
                    match_witness,
                    ir: request.policy.ir,
                    contracts,
                    exec_ctx: request.exec_ctx,
                    budget: request.budgets.anti,
                },
                branch_provider,
            )
            .inspect_err(|_| {
                counts.branch_left_exec_scans = branch_provider.exec_left_scans();
                counts.branch_right_exec_scans = branch_provider.exec_right_scans();
                if counts.branch_left_exec_scans > 0 {
                    counts.branch_join_executions = counts.branch_join_executions.saturating_add(1);
                }
            })?;
            counts.branch_join_executions = counts.branch_join_executions.saturating_add(1);
            counts.branch_left_exec_scans = branch_provider.exec_left_scans();
            counts.branch_right_exec_scans = branch_provider.exec_right_scans();
            counts.branch_output_rows = outcome.rows.len();

            let receipt = emit_hypothetical_anti_join_receipt(
                checked,
                match_witness,
                request.policy.ir,
                request.exec_ctx,
                &outcome,
                binding,
                request.metadata.clone(),
            )?;
            crate::join_receipt::verify::verify_hypothetical_join_receipt_against_anti_outcome(
                &receipt,
                checked,
                match_witness,
                &outcome,
                &expected_subject_kind,
            )?;
            Ok((JoinBranchExecutionOutput::Anti(Box::new(outcome)), receipt))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_and_seal_branch(
    request: &ParleyJoinBranchRequest<'_>,
    prep: PreparedBranchBindings<'_>,
    resolved_both: ResolvedBranchOperands,
    decoded: DecodedBranchBags,
    baseline_demand: ReconstructedLeftDemand,
    branch_demand: ReconstructedLeftDemand,
    lookup_key: JoinBranchWitnessLookupKey,
    branch_provider: &JoinBranchProvider,
    checked: &CheckedJoinExecutionContext,
    match_witness: &JoinMatchWitness,
    policy: DiagnosticDisclosurePolicy,
    mut counts: JoinBranchExecutionCounts,
) -> JoinBranchOutcome {
    if request.exec_ctx.is_cancelled() {
        return failed(JoinBranchExecError::Cancelled, policy, counts);
    }

    let (trust_digest, pinned_pair) = match build_dispatch_identities(&request.policy) {
        Ok(pair) => pair,
        Err(err) => return failed(err, policy, counts),
    };
    let contracts = CheckedJoinDispatchContracts {
        left_subject: &prep.left_subject,
        right_subject: &prep.right_subject,
        catalog_pair: &pinned_pair,
        join_authorization: request.policy.join_authorization,
        checked_authorization: request.policy.checked_authorization,
        trust_snapshot_digest: &trust_digest,
        admission_policy_digest: request.policy.admission_policy_digest,
        dispatch_time: request.policy.dispatch_time,
        cancelled: request.exec_ctx.cancelled.as_ref(),
    };

    let (execution_output, branch_receipt) = match dispatch_and_seal_hypothetical(
        request,
        &prep,
        &contracts,
        checked,
        match_witness,
        branch_provider,
        &mut counts,
    ) {
        Ok(pair) => pair,
        Err(
            JoinBranchExecError::ForwardJoin(ForwardJoinError::Dispatch(dispatch_err))
            | JoinBranchExecError::AntiJoin(AntiJoinError::Dispatch(dispatch_err)),
        ) => {
            return rejected_with_keys(
                JoinBranchRefusalReason::DispatchRejected(dispatch_err),
                policy,
                baseline_demand.demanded_keys,
                branch_demand.demanded_keys,
                Some(lookup_key),
                counts,
            );
        }
        Err(err) => return failed(err, policy, counts),
    };

    let canonical_branch_receipt_json = match encode_join_receipt_json(&branch_receipt) {
        Ok(b) => b,
        Err(err) => return failed(JoinBranchExecError::Receipt(err), policy, counts),
    };
    let receipt_comparison = match compare_join_receipts(request.baseline_receipt, &branch_receipt)
    {
        Ok(c) => c,
        Err(err) => return failed(JoinBranchExecError::Receipt(err), policy, counts),
    };

    JoinBranchOutcome::Executed(Box::new(ExecutedJoinBranch {
        is_counterfactual: true,
        scenario_id: request.parley.overlay.scenario_id().to_owned(),
        scenario_digest: prep.scenario_digest,
        overlay_digest: prep.overlay_digest,
        branch_id: prep.branch_id,
        base_cut_id: prep.base_cut_id,
        inventory_digest: resolved_both.inventory_digest,
        left_subject: prep.left_subject,
        right_subject: prep.right_subject,
        baseline_receipt: request.baseline_receipt.clone(),
        baseline_receipt_digest: request.baseline_receipt.receipt_digest.clone(),
        branch_receipt,
        canonical_branch_receipt_json,
        receipt_comparison,
        baseline_demanded_keys: baseline_demand.demanded_keys,
        branch_demanded_keys: branch_demand.demanded_keys,
        branch_demanded_keys_digest: branch_demand.demanded_keys_digest,
        branch_key_multiplicities: match_witness.key_multiplicities.clone(),
        coverage_decision_digest: checked.decision_digest().to_owned(),
        left_witness_digest: checked.left_witness_digest().to_owned(),
        match_witness_digest: checked.match_witness_digest().to_owned(),
        witness_lookup_key: lookup_key,
        targeted_resolution_trace: resolved_both.targeted_trace,
        baseline_left_rows: decoded.baseline_left_rows,
        baseline_right_rows: decoded.baseline_right_rows,
        branch_left_rows: decoded.branch_left_rows,
        branch_right_rows: decoded.branch_right_rows,
        execution_output,
        counts,
    }))
}

// ---------------------------------------------------------------------------
// Classification and outcome constructors
// ---------------------------------------------------------------------------

fn classify_coverage_reason(err: CoverageError) -> JoinBranchRefusalReason {
    match err {
        CoverageError::OmittedInventoryEntry { logical_name } => {
            JoinBranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::IncompletePrefix {
                detail: format!("required inventory entry `{logical_name}` is omitted from cut"),
                logical_name,
            })
        }
        CoverageError::PartialPrefix {
            logical_name,
            expected_bytes,
            actual_bytes,
        } => JoinBranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::IncompletePrefix {
            detail: format!(
                "partial prefix `{logical_name}` committed {actual_bytes} of {expected_bytes} required bytes"
            ),
            logical_name,
        }),
        other => JoinBranchRefusalReason::ScenarioResolution(
            ScenarioRefusalReason::InvalidAuthorityOrManifest {
                detail: other.to_string(),
            },
        ),
    }
}

fn classify_coverage_outcome(
    err: CoverageError,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> JoinBranchOutcome {
    match err {
        CoverageError::OmittedInventoryEntry { .. } | CoverageError::PartialPrefix { .. } => {
            requires_evidence_empty(classify_coverage_reason(err), policy, counts)
        }
        other => rejected_empty(classify_coverage_reason(other), policy, counts),
    }
}

fn classify_manifest_outcome(
    err: CutManifestError,
    policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> JoinBranchOutcome {
    match err {
        CutManifestError::MissingPrefix { .. } | CutManifestError::TruncatedPrefix { .. } => {
            requires_evidence_empty(classify_manifest_reason(err), policy, counts)
        }
        other => rejected_empty(classify_manifest_reason(other), policy, counts),
    }
}

fn classify_manifest_reason(err: CutManifestError) -> JoinBranchRefusalReason {
    match err {
        CutManifestError::MissingPrefix { logical_name } => {
            JoinBranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::IncompletePrefix {
                detail: format!("committed prefix `{logical_name}` is missing from source storage"),
                logical_name,
            })
        }
        CutManifestError::TruncatedPrefix {
            logical_name,
            expected_bytes,
            actual_bytes,
        } => JoinBranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::IncompletePrefix {
            detail: format!(
                "committed prefix `{logical_name}` is truncated ({actual_bytes} < {expected_bytes} bytes)"
            ),
            logical_name,
        }),
        other => JoinBranchRefusalReason::ScenarioResolution(
            ScenarioRefusalReason::InvalidAuthorityOrManifest {
                detail: other.to_string(),
            },
        ),
    }
}

const fn requires_evidence_empty(
    reason: JoinBranchRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> JoinBranchOutcome {
    JoinBranchOutcome::RequiresEvidence {
        reason,
        disclosure_policy,
        baseline_demanded_keys: Vec::new(),
        branch_demanded_keys: Vec::new(),
        witness_lookup_key: None,
        counts,
    }
}

const fn requires_evidence_with_keys(
    reason: JoinBranchRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
    baseline_demanded_keys: Vec<JoinKeyTuple>,
    branch_demanded_keys: Vec<JoinKeyTuple>,
    witness_lookup_key: Option<JoinBranchWitnessLookupKey>,
    counts: JoinBranchExecutionCounts,
) -> JoinBranchOutcome {
    JoinBranchOutcome::RequiresEvidence {
        reason,
        disclosure_policy,
        baseline_demanded_keys,
        branch_demanded_keys,
        witness_lookup_key,
        counts,
    }
}

const fn rejected_empty(
    reason: JoinBranchRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> JoinBranchOutcome {
    JoinBranchOutcome::Rejected {
        reason,
        disclosure_policy,
        baseline_demanded_keys: Vec::new(),
        branch_demanded_keys: Vec::new(),
        witness_lookup_key: None,
        counts,
    }
}

const fn rejected_with_keys(
    reason: JoinBranchRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
    baseline_demanded_keys: Vec<JoinKeyTuple>,
    branch_demanded_keys: Vec<JoinKeyTuple>,
    witness_lookup_key: Option<JoinBranchWitnessLookupKey>,
    counts: JoinBranchExecutionCounts,
) -> JoinBranchOutcome {
    JoinBranchOutcome::Rejected {
        reason,
        disclosure_policy,
        baseline_demanded_keys,
        branch_demanded_keys,
        witness_lookup_key,
        counts,
    }
}

const fn failed(
    error: JoinBranchExecError,
    disclosure_policy: DiagnosticDisclosurePolicy,
    counts: JoinBranchExecutionCounts,
) -> JoinBranchOutcome {
    JoinBranchOutcome::Failed {
        error,
        disclosure_policy,
        counts,
    }
}
