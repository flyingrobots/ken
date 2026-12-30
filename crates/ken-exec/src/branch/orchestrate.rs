//! Counterfactual branch orchestration enforcing authority-first verification,
//! baseline replay with expected outputs withheld, independent baseline comparison,
//! and gated full-query branch recomputation (`RFC 13`, `PR03`, `T03`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use ken_compiler::operations::{
    OperationAdmissionToken, SourceHistoryInventory, SourceHistoryRole, SourceRoleCoverageState,
};
use ken_compiler::trust::ScopeBinding;
use ken_compiler::{
    AdmittedPlan, DiagnosticDisclosurePolicy, Expr, Layer, LiteralValue, QueryIr, QueryNode,
    RelationRef, SemanticType, query_ir_digest_hex,
};
use ken_history::{
    Assertion, AssertionKind, AssertionOverlay, AuthoritativeInventory, CoverageError, CutManifest,
    CutManifestError, PARLEY_PROVIDER_KIND, ScanError, ScenarioCancelled, ScenarioRefusalReason,
    ScenarioResolutionOutcome, ScenarioResolutionRequest, SilverRow,
    compute_assertion_overlay_digest, parse_assertion, resolve_assertions,
    resolve_parley_scenario_cancellable, validate_authoritative_inventory,
    validate_manifest_integrity, verify_and_scan_cut_with_limit_cancellable,
    verify_cut_against_inventory,
};
use ken_numeric::{
    EXACT_PROFILE_ID, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile,
    profile_digest_hex,
};
use parley_vous_core::port::Filesystem;
use serde_json::json;

use crate::aggregate::execute_with_budget;
use crate::branch::provider::{BranchCutProvider, BranchRelationSchema, decode_silver_rows};
use crate::branch::types::{
    BranchExecError, BranchExecutionCounts, BranchExecutionOutcome, BranchRefusalReason,
    ExecutedBranch, ParleyBranchRequest, ResolvedBranchRequest, trace_query_plan,
};
use crate::exec::{CutProvider, ExecContext, ExecError, Row};
use crate::receipt::{
    DERIVATION_RECEIPT_DOMAIN, DERIVATION_RECEIPT_VERSION, DerivationReceipt,
    canonical_result_digest_hex, emit_derivation_receipt, verify_derivation_receipt,
};

/// Replays an admitted baseline query via [`execute_with_budget`] with expected outputs
/// and baseline receipts structurally withheld (`RFC 13 §2.3`, `T03`).
///
/// # Errors
///
/// Returns [`ExecError`] on cooperative cancellation, budget exhaustion, scope denial,
/// unavailable history, or runtime evaluation error.
pub fn replay_baseline_with_withheld_expected(
    plan: &AdmittedPlan,
    ir: &QueryIr,
    provider: &dyn CutProvider,
    ctx: &ExecContext,
    budget: ExactBudget,
) -> Result<Vec<Row>, ExecError> {
    execute_with_budget(plan, ir, provider, ctx, budget)
}

/// Independently compares `replayed_rows` against `expected_receipt`, checking both
/// `verify_derivation_receipt` and every semantic binding recomputed from `(plan, ir, ctx)`
/// (`RFC 13 §2.3`, `T03`).
///
/// # Errors
///
/// Returns [`ExecError::ReceiptMismatch`] (or encoding/profile errors) if any semantic
/// field, row count, lineage set, result digest, or derivation digest disagrees.
pub fn verify_replayed_baseline(
    expected_receipt: &DerivationReceipt,
    plan: &AdmittedPlan,
    ir: &QueryIr,
    ctx: &ExecContext,
    replayed_rows: &[Row],
) -> Result<DerivationReceipt, ExecError> {
    let computed_ir_digest = query_ir_digest_hex(ir).map_err(|err| ExecError::ReceiptMismatch {
        reason: format!("query IR digest computation failed: {err}"),
    })?;
    if computed_ir_digest != plan.query_ir_digest {
        return Err(ExecError::ReceiptMismatch {
            reason: "query IR digest disagreed with admitted plan".to_owned(),
        });
    }
    verify_derivation_receipt(expected_receipt, replayed_rows)?;
    let recomputed = emit_derivation_receipt(
        plan,
        ir,
        ctx,
        replayed_rows,
        expected_receipt.metadata.clone(),
    )?;
    if recomputed.derivation_digest != expected_receipt.derivation_digest
        || recomputed.result_digest != expected_receipt.result_digest
        || recomputed.query_ir_digest != expected_receipt.query_ir_digest
        || recomputed.cut_digest != expected_receipt.cut_digest
        || recomputed.catalog_digest != expected_receipt.catalog_digest
        || recomputed.numeric_profile_id != expected_receipt.numeric_profile_id
        || recomputed.numeric_profile_digest != expected_receipt.numeric_profile_digest
        || recomputed.execution_profile != expected_receipt.execution_profile
        || recomputed.authorized_scope != expected_receipt.authorized_scope
        || recomputed.lineage_refs != expected_receipt.lineage_refs
        || recomputed.row_count != expected_receipt.row_count
    {
        return Err(ExecError::ReceiptMismatch {
            reason: "independently replayed baseline disagreed with expected derivation receipt"
                .to_owned(),
        });
    }
    Ok(recomputed)
}

/// Orchestrates full counterfactual scenario execution over verified Parley-vous history
/// (`RFC 13 §2–§3`, `PR03`, `T03`).
///
/// Execution strictly obeys fail-closed gating in order:
/// 1. Cooperative cancellation and F08 `SourceRehearsal` authority + contract bindings
///    (before touching source storage or looking up any overlay target).
/// 2. Complete prefix verification against [`AuthoritativeInventory`] and `fs`
///    (`RequiresEvidence` on omitted, partial, missing, or truncated prefixes).
/// 3. Baseline Silver resolution and baseline query replay via [`execute_with_budget`]
///    with expected outputs withheld.
/// 4. Independent baseline receipt verification — any mismatch stops immediately with
///    `branch_executions == 0`.
/// 5. Target validation and branch Silver resolution via [`resolve_parley_scenario_cancellable`].
/// 6. Gated second [`execute_with_budget`] invocation over a branch-local
///    [`BranchCutProvider`] rebuilding every operator in IR order without minting an
///    observed provider cut or observed branch receipt.
pub fn orchestrate_parley_scenario_branch(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyBranchRequest<'_>,
) -> BranchExecutionOutcome {
    let policy = request.disclosure_policy;
    let mut counts = BranchExecutionCounts::default();

    if request.exec_ctx.is_cancelled() {
        return failed(BranchExecError::Cancelled, policy, counts);
    }

    let (bound, canonical_source_history) =
        match check_parley_authority_and_bindings(request, policy, counts) {
            Ok(v) => v,
            Err(outcome) => return *outcome,
        };

    if let Err(err) = request.schema.validate() {
        return failed(err, policy, counts);
    }

    if let Err(outcome) =
        verify_schema_matches_ir_input_fields(request.ir, request.schema, policy, counts)
    {
        return *outcome;
    }

    if let Err(outcome) =
        check_source_history_role_completeness(&canonical_source_history, policy, counts)
    {
        return *outcome;
    }

    let baseline_silver = match resolve_baseline_prefix_before_targets(
        fs,
        root,
        request,
        &bound.scanned_relation.name,
        policy,
        counts,
    ) {
        Ok(rows) => rows,
        Err(outcome) => return *outcome,
    };

    let (baseline_silver_rows, baseline_rows, verified_baseline) = match replay_and_verify_baseline(
        &baseline_silver,
        &bound.scanned_relation.name,
        request.plan,
        request.ir,
        request.schema,
        request.expected_baseline_receipt,
        request.exec_ctx,
        request.exec_budget,
        policy,
        &mut counts,
    ) {
        Ok(v) => v,
        Err(outcome) => return *outcome,
    };

    if request.exec_ctx.is_cancelled() {
        return failed(BranchExecError::Cancelled, policy, counts);
    }

    let resolved = match resolve_counterfactual_targets_via_t02(
        fs,
        root,
        request,
        &bound.overlay_digest,
        &baseline_silver,
        policy,
        counts,
    ) {
        Ok(r) => r,
        Err(outcome) => return *outcome,
    };

    execute_gated_branch(
        GatedBranchInputs {
            overlay_digest: bound.overlay_digest,
            scenario_id: resolved.scenario_id,
            base_cut_id: resolved.base_cut_id,
            inventory_digest: resolved.inventory_digest,
            relation: &bound.scanned_relation.name,
            verified_baseline,
            baseline_silver_rows,
            baseline_rows,
            branch_silver: &resolved.branch_rows,
            resolution_trace: resolved.trace,
            plan: request.plan,
            ir: request.ir,
            schema: request.schema,
            exec_ctx: request.exec_ctx,
            exec_budget: request.exec_budget,
            policy,
        },
        counts,
    )
}

/// Executes a counterfactual branch over a pre-resolved [`ken_history::ResolvedScenario`]
/// supplied by `T02` (`RFC 13 §3`, `PR03`, `T03`).
///
/// Enforces F08 `SourceRehearsal` authority, replays the baseline with expected outputs
/// withheld, compares the baseline receipt independently, and gates the second
/// [`execute_with_budget`] invocation strictly on baseline verification success.
pub fn execute_resolved_scenario_branch(
    request: &ResolvedBranchRequest<'_>,
) -> BranchExecutionOutcome {
    let policy = request.disclosure_policy;
    let mut counts = BranchExecutionCounts::default();

    if request.exec_ctx.is_cancelled() {
        return failed(BranchExecError::Cancelled, policy, counts);
    }

    let bound = match check_common_authority_and_bindings(
        CommonBindingInputs {
            overlay: request.overlay,
            relation: &request.resolved.trace.relation,
            admission_token: request.admission_token,
            plan: request.plan,
            ir: request.ir,
            schema: request.schema,
            expected_baseline_receipt: request.expected_baseline_receipt,
            exec_ctx: request.exec_ctx,
            expected_namespace: Some(&request.resolved.trace.namespace),
        },
        policy,
        counts,
    ) {
        Ok(v) => v,
        Err(outcome) => return *outcome,
    };

    if let Err(err) = request.schema.validate() {
        return failed(err, policy, counts);
    }

    if let Err(outcome) =
        verify_schema_matches_ir_input_fields(request.ir, request.schema, policy, counts)
    {
        return *outcome;
    }

    if let Err(outcome) =
        check_pre_resolved_bindings(request, &bound.overlay_digest, policy, counts)
    {
        return *outcome;
    }

    let (baseline_silver_rows, baseline_rows, verified_baseline) = match replay_and_verify_baseline(
        &request.resolved.baseline_rows,
        &bound.scanned_relation.name,
        request.plan,
        request.ir,
        request.schema,
        request.expected_baseline_receipt,
        request.exec_ctx,
        request.exec_budget,
        policy,
        &mut counts,
    ) {
        Ok(v) => v,
        Err(outcome) => return *outcome,
    };

    execute_gated_branch(
        GatedBranchInputs {
            overlay_digest: bound.overlay_digest,
            scenario_id: request.resolved.scenario_id.clone(),
            base_cut_id: request.resolved.base_cut_id.clone(),
            inventory_digest: request.resolved.inventory_digest.clone(),
            relation: &bound.scanned_relation.name,
            verified_baseline,
            baseline_silver_rows,
            baseline_rows,
            branch_silver: &request.resolved.branch_rows,
            resolution_trace: request.resolved.trace.clone(),
            plan: request.plan,
            ir: request.ir,
            schema: request.schema,
            exec_ctx: request.exec_ctx,
            exec_budget: request.exec_budget,
            policy,
        },
        counts,
    )
}

// ---------------------------------------------------------------------------
// Internal validation and staged execution helpers
// ---------------------------------------------------------------------------

struct VerifiedBindings<'a> {
    overlay_digest: String,
    scanned_relation: &'a RelationRef,
}

#[derive(Clone, Copy)]
struct CommonBindingInputs<'a> {
    overlay: &'a AssertionOverlay,
    relation: &'a str,
    admission_token: &'a OperationAdmissionToken,
    plan: &'a AdmittedPlan,
    ir: &'a QueryIr,
    schema: &'a BranchRelationSchema,
    expected_baseline_receipt: &'a DerivationReceipt,
    exec_ctx: &'a ExecContext,
    expected_namespace: Option<&'a str>,
}

struct GatedBranchInputs<'a> {
    overlay_digest: String,
    scenario_id: String,
    base_cut_id: String,
    inventory_digest: String,
    relation: &'a str,
    verified_baseline: DerivationReceipt,
    baseline_silver_rows: Vec<Row>,
    baseline_rows: Vec<Row>,
    branch_silver: &'a [SilverRow],
    resolution_trace: ken_history::BranchResolutionTrace,
    plan: &'a AdmittedPlan,
    ir: &'a QueryIr,
    schema: &'a BranchRelationSchema,
    exec_ctx: &'a ExecContext,
    exec_budget: ExactBudget,
    policy: DiagnosticDisclosurePolicy,
}

fn check_parley_authority_and_bindings<'a>(
    request: &'a ParleyBranchRequest<'a>,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(VerifiedBindings<'a>, SourceHistoryInventory), Box<BranchExecutionOutcome>> {
    if request.overlay.targets().len() > request.scenario_budget.max_targets {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::BudgetExceeded {
                limit: "maxTargets",
                observed: request.overlay.targets().len(),
                max: request.scenario_budget.max_targets,
            }),
            policy,
            counts,
        )));
    }

    if request.authorization_scope.trim().is_empty()
        || request.authorization_scope.as_bytes().contains(&0)
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "authorizationScope",
                detail: "authorization_scope must be non-empty and NUL-free".to_owned(),
            },
            policy,
            counts,
        )));
    }

    validate_inventory_and_manifest_integrity(request.inventory, request.manifest, policy, counts)?;

    let bound = check_common_authority_and_bindings(
        CommonBindingInputs {
            overlay: request.overlay,
            relation: request.relation,
            admission_token: request.admission_token,
            plan: request.plan,
            ir: request.ir,
            schema: request.schema,
            expected_baseline_receipt: request.expected_baseline_receipt,
            exec_ctx: request.exec_ctx,
            expected_namespace: Some(&request.inventory.namespace),
        },
        policy,
        counts,
    )?;

    verify_parley_authorization_scope_binding(request, policy, counts)?;
    let canonical_source_history = verify_parley_source_history_binding(request, policy, counts)?;

    Ok((bound, canonical_source_history))
}

fn verify_parley_authorization_scope_binding(
    request: &ParleyBranchRequest<'_>,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    let scope_binding = ScopeBinding::new(
        request.admission_token.audience(),
        request.authorization_scope,
    )
    .map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: format!("failed to derive admission token scope binding: {err}"),
            },
            policy,
            counts,
        ))
    })?;
    if scope_binding.scope_digest() != request.admission_token.scope_digest() {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: "request authorization_scope disagreed with admission token scope binding"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    }
    Ok(())
}

fn verify_parley_source_history_binding(
    request: &ParleyBranchRequest<'_>,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<SourceHistoryInventory, Box<BranchExecutionOutcome>> {
    let Some(token_hist_digest) = request.admission_token.source_history_digest() else {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: "source rehearsal admission token is missing source_history_digest binding"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    };
    let Some(history_inv) = request.source_history else {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail:
                    "source rehearsal admission token requires a bound source_history inventory"
                        .to_owned(),
            },
            policy,
            counts,
        )));
    };
    let canonical = history_inv.canonicalize().map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidSourceHistoryInventory {
                    detail: err.to_string(),
                },
            ),
            policy,
            counts,
        ))
    })?;
    if canonical.relation != request.relation
        || canonical.cut_digest != request.overlay.base_cut_digest()
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidSourceHistoryInventory {
                    detail: format!(
                        "source history inventory ({}, {}) disagreed with request/overlay ({}, {})",
                        canonical.relation,
                        canonical.cut_digest,
                        request.relation,
                        request.overlay.base_cut_digest()
                    ),
                },
            ),
            policy,
            counts,
        )));
    }
    let actual_digest = canonical.canonical_digest_hex().map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidSourceHistoryInventory {
                    detail: err.to_string(),
                },
            ),
            policy,
            counts,
        ))
    })?;
    if actual_digest != token_hist_digest {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: "source history inventory digest disagreed with admission token".to_owned(),
            },
            policy,
            counts,
        )));
    }
    Ok(canonical)
}

fn check_source_history_role_completeness(
    canonical: &SourceHistoryInventory,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    let role_states: BTreeMap<(&str, SourceHistoryRole), SourceRoleCoverageState> = canonical
        .entries
        .iter()
        .map(|entry| ((entry.fact_id.as_str(), entry.role), entry.state))
        .collect();
    let present_facts: BTreeSet<&str> = canonical
        .entries
        .iter()
        .map(|entry| entry.fact_id.as_str())
        .collect();

    for fact_id in present_facts {
        for role in SourceHistoryRole::ALL {
            match role_states.get(&(fact_id, role)).copied() {
                None | Some(SourceRoleCoverageState::Missing) => {
                    return Err(Box::new(requires_evidence(
                        BranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::IncompleteSourceHistory {
                                fact_id: fact_id.to_owned(),
                                role,
                                detail: format!(
                                    "source history role {role:?} is missing for fact `{fact_id}`"
                                ),
                            },
                        ),
                        policy,
                        counts,
                    )));
                }
                Some(SourceRoleCoverageState::Redacted) => {
                    return Err(Box::new(requires_evidence(
                        BranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::RedactedSourceHistory {
                                fact_id: fact_id.to_owned(),
                                role,
                                detail: format!(
                                    "source history role {role:?} for fact `{fact_id}` is redacted and cannot establish absence"
                                ),
                            },
                        ),
                        policy,
                        counts,
                    )));
                }
                Some(SourceRoleCoverageState::Complete) => {}
            }
        }
    }
    Ok(())
}

fn validate_inventory_and_manifest_integrity(
    inventory: &AuthoritativeInventory,
    manifest: &CutManifest,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    validate_authoritative_inventory(inventory).map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidAuthorityOrManifest {
                    detail: err.to_string(),
                },
            ),
            policy,
            counts,
        ))
    })?;
    validate_manifest_integrity(manifest).map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidAuthorityOrManifest {
                    detail: err.to_string(),
                },
            ),
            policy,
            counts,
        ))
    })?;
    Ok(())
}

fn check_common_authority_and_bindings(
    inputs: CommonBindingInputs<'_>,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<VerifiedBindings<'_>, Box<BranchExecutionOutcome>> {
    let overlay_digest = compute_assertion_overlay_digest(inputs.overlay).map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "overlay",
                detail: err.to_string(),
            },
            policy,
            counts,
        ))
    })?;

    if let Err(err) = inputs
        .admission_token
        .verify_for_source_rehearsal(&overlay_digest)
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: format!("{} ({err:?})", err.code()),
            },
            policy,
            counts,
        )));
    }

    let [subject] = inputs.admission_token.ordered_subjects() else {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: "source rehearsal admission token must bind exactly one subject".to_owned(),
            },
            policy,
            counts,
        )));
    };

    if inputs.admission_token.source_history_digest().is_none() {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: "source rehearsal admission token is missing source_history_digest binding"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    }

    let ir_digest = query_ir_digest_hex(inputs.ir).map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::InvalidIr(err),
            policy,
            counts,
        ))
    })?;

    verify_token_subject_and_plan(&inputs, subject, &ir_digest, policy, counts)?;

    let scanned_relation = extract_scan_relation(&inputs.ir.root);
    verify_relation_and_scopes(&inputs, scanned_relation, policy, counts)?;
    verify_baseline_receipt_contract_headers(&inputs, &ir_digest, policy, counts)?;

    Ok(VerifiedBindings {
        overlay_digest,
        scanned_relation,
    })
}

fn verify_token_subject_and_plan(
    inputs: &CommonBindingInputs<'_>,
    subject: &ken_compiler::evidence::EvidenceSubject,
    ir_digest: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    if inputs.admission_token.query_ir_digest() != ir_digest
        || inputs.plan.query_ir_digest != ir_digest
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: "query IR digest disagreed across token, plan, and IR".to_owned(),
            },
            policy,
            counts,
        )));
    }

    if inputs.overlay.provider() != PARLEY_PROVIDER_KIND
        || subject.provider_kind != PARLEY_PROVIDER_KIND
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "provider",
                detail: format!(
                    "expected `{PARLEY_PROVIDER_KIND}`, got overlay `{}` / subject `{}`",
                    inputs.overlay.provider(),
                    subject.provider_kind
                ),
            },
            policy,
            counts,
        )));
    }

    if let Some(expected_ns) = inputs.expected_namespace
        && (inputs.overlay.namespace() != expected_ns || subject.namespace != expected_ns)
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "namespace",
                detail: "overlay or token subject namespace disagreed with authority".to_owned(),
            },
            policy,
            counts,
        )));
    }

    if subject.native_cut_digest != inputs.overlay.base_cut_digest()
        || subject.native_cut_digest != inputs.plan.cut_digest
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "baseCutDigest",
                detail: "cut digest disagreed across token subject, overlay, and plan".to_owned(),
            },
            policy,
            counts,
        )));
    }

    if subject.catalog_digest != inputs.plan.catalog_digest {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "catalogDigest",
                detail: "catalog digest disagreed between token subject and plan".to_owned(),
            },
            policy,
            counts,
        )));
    }

    if subject.scope_digest != inputs.overlay.scope_digest() {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "scopeDigest",
                detail: "overlay scopeDigest disagreed with admission token subject".to_owned(),
            },
            policy,
            counts,
        )));
    }

    if inputs.admission_token.scope_digest() != inputs.overlay.scope_digest() {
        return Err(Box::new(rejected(
            BranchRefusalReason::OperationTokenRejected {
                detail: "admission token scope_digest disagreed with overlay binding".to_owned(),
            },
            policy,
            counts,
        )));
    }

    verify_subject_profiles(inputs, subject, policy, counts)
}

fn verify_subject_profiles(
    inputs: &CommonBindingInputs<'_>,
    subject: &ken_compiler::evidence::EvidenceSubject,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    let profile = parse_numeric_profile(&inputs.ir.numeric_profile, policy, counts)?;
    let computed_profile_digest = profile_digest_hex(profile).map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "numericProfileDigest",
                detail: err.to_string(),
            },
            policy,
            counts,
        ))
    })?;
    if subject.numeric_profile_id != inputs.ir.numeric_profile
        || subject.numeric_profile_digest != computed_profile_digest
        || subject.execution_profile != inputs.ir.execution_profile
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "profiles",
                detail: "numeric or execution profile disagreed between token subject and query IR"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    }

    Ok(())
}

fn verify_relation_and_scopes(
    inputs: &CommonBindingInputs<'_>,
    scanned: &RelationRef,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    if inputs.relation != inputs.overlay.relation()
        || inputs.relation != scanned.name
        || inputs.relation != inputs.schema.relation
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "relation",
                detail: format!(
                    "relation mismatch across request `{}` / overlay `{}` / scan `{}` / schema `{}`",
                    inputs.relation,
                    inputs.overlay.relation(),
                    scanned.name,
                    inputs.schema.relation
                ),
            },
            policy,
            counts,
        )));
    }

    if scanned.layer != Layer::Silver {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "layer",
                detail: format!(
                    "counterfactual Parley-vous branch execution requires Layer::Silver scan, found {:?}",
                    scanned.layer
                ),
            },
            policy,
            counts,
        )));
    }

    if !inputs.exec_ctx.authorized_scopes.contains(&scanned.name) {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "authorizedScopes",
                detail: format!("ExecContext lacks authorized scope for `{}`", scanned.name),
            },
            policy,
            counts,
        )));
    }

    Ok(())
}

fn verify_baseline_receipt_contract_headers(
    inputs: &CommonBindingInputs<'_>,
    ir_digest: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    let receipt = inputs.expected_baseline_receipt;
    if receipt.version != DERIVATION_RECEIPT_VERSION {
        return Err(Box::new(rejected(
            BranchRefusalReason::BaselineVerificationFailed {
                detail: format!(
                    "unsupported baseline receipt version {:?}; expected {:?}",
                    receipt.version, DERIVATION_RECEIPT_VERSION
                ),
            },
            policy,
            counts,
        )));
    }
    let profile = parse_numeric_profile(&inputs.ir.numeric_profile, policy, counts)?;
    let expected_profile_digest = profile_digest_hex(profile).map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::BaselineVerificationFailed {
                detail: err.to_string(),
            },
            policy,
            counts,
        ))
    })?;
    let ctx_scopes: Vec<String> = inputs.exec_ctx.authorized_scopes.iter().cloned().collect();

    if receipt.query_ir_digest != ir_digest
        || receipt.cut_digest != inputs.plan.cut_digest
        || receipt.catalog_digest != inputs.plan.catalog_digest
        || receipt.numeric_profile_id != inputs.ir.numeric_profile
        || receipt.numeric_profile_digest != expected_profile_digest
        || receipt.execution_profile != inputs.ir.execution_profile
        || receipt.authorized_scope != ctx_scopes
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::BaselineVerificationFailed {
                detail:
                    "baseline receipt contract headers disagreed with admitted plan, IR, or scope"
                        .to_owned(),
            },
            policy,
            counts,
        )));
    }

    if !is_lower_hex_64(&receipt.result_digest) || !is_lower_hex_64(&receipt.derivation_digest) {
        return Err(Box::new(rejected(
            BranchRefusalReason::BaselineVerificationFailed {
                detail: "baseline receipt digests must be lowercase 64-character hex".to_owned(),
            },
            policy,
            counts,
        )));
    }

    if !receipt
        .lineage_refs
        .windows(2)
        .all(|pair| pair[0] < pair[1])
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::BaselineVerificationFailed {
                detail: "baseline receipt lineage_refs must be strictly sorted and unique"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    }

    let expected_derivation_digest =
        recompute_receipt_derivation_digest(receipt).map_err(|err| {
            Box::new(rejected(
                BranchRefusalReason::BaselineVerificationFailed {
                    detail: err.to_string(),
                },
                policy,
                counts,
            ))
        })?;
    if receipt.derivation_digest != expected_derivation_digest {
        return Err(Box::new(rejected(
            BranchRefusalReason::BaselineVerificationFailed {
                detail: "baseline receipt derivation_digest is not self-consistent".to_owned(),
            },
            policy,
            counts,
        )));
    }

    Ok(())
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn recompute_receipt_derivation_digest(receipt: &DerivationReceipt) -> Result<String, ExecError> {
    let payload = json!({
        "authorizedScope": receipt.authorized_scope,
        "catalogDigest": receipt.catalog_digest,
        "cutDigest": receipt.cut_digest,
        "executionProfile": receipt.execution_profile,
        "lineageRefs": receipt.lineage_refs,
        "numericProfileDigest": receipt.numeric_profile_digest,
        "numericProfileId": receipt.numeric_profile_id,
        "queryIrDigest": receipt.query_ir_digest,
        "resultDigest": receipt.result_digest,
        "version": DERIVATION_RECEIPT_VERSION,
    });
    Ok(domain_digest_hex(DERIVATION_RECEIPT_DOMAIN, &payload)?)
}

fn verify_schema_matches_ir_input_fields(
    ir: &QueryIr,
    schema: &BranchRelationSchema,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    let scan_fields: BTreeMap<&str, SemanticType> = schema
        .fields
        .iter()
        .map(|f| (f.field_id.as_str(), f.semantic_type))
        .collect();
    let _ = check_node_field_types(&ir.root, &scan_fields, policy, counts)?;
    Ok(())
}

fn check_node_field_types<'a>(
    node: &'a QueryNode,
    scan_fields: &BTreeMap<&'a str, SemanticType>,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<BTreeMap<&'a str, SemanticType>, Box<BranchExecutionOutcome>> {
    match node {
        QueryNode::Scan { .. } => Ok(scan_fields.clone()),
        QueryNode::Filter { input, predicate } => {
            let env = check_node_field_types(input, scan_fields, policy, counts)?;
            let _ = check_expr_field_types(predicate, &env, policy, counts)?;
            Ok(env)
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let env = check_node_field_types(input, scan_fields, policy, counts)?;
            let mut out_env = BTreeMap::new();
            for key in keys {
                let key_ty = check_expr_field_types(&key.expr, &env, policy, counts)?;
                out_env.insert(key.alias.as_str(), key_ty);
            }
            for measure in measures {
                if let Some(expr) = &measure.expr {
                    let _ = check_expr_field_types(expr, &env, policy, counts)?;
                }
                out_env.insert(measure.alias.as_str(), measure.semantic_type);
            }
            Ok(out_env)
        }
        QueryNode::Project { input, fields } => {
            let env = check_node_field_types(input, scan_fields, policy, counts)?;
            let mut out_env = BTreeMap::new();
            for field in fields {
                let _ = check_expr_field_types(&field.expr, &env, policy, counts)?;
                out_env.insert(field.alias.as_str(), field.semantic_type);
            }
            Ok(out_env)
        }
        QueryNode::Sort { input, keys } => {
            let env = check_node_field_types(input, scan_fields, policy, counts)?;
            for key in keys {
                let _ = check_expr_field_types(&key.expr, &env, policy, counts)?;
            }
            Ok(env)
        }
        QueryNode::Limit { input, .. } => {
            check_node_field_types(input, scan_fields, policy, counts)
        }
    }
}

fn check_expr_field_types(
    expr: &Expr,
    env: &BTreeMap<&str, SemanticType>,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<SemanticType, Box<BranchExecutionOutcome>> {
    match expr {
        Expr::Field {
            field_id,
            semantic_type,
        } => {
            let Some(&actual_ty) = env.get(field_id.as_str()) else {
                return Err(Box::new(rejected(
                    BranchRefusalReason::ScopeBindingMismatch {
                        field: "schema",
                        detail: format!(
                            "query IR references field `{field_id}` not declared in branch schema"
                        ),
                    },
                    policy,
                    counts,
                )));
            };
            if actual_ty != *semantic_type {
                return Err(Box::new(rejected(
                    BranchRefusalReason::ScopeBindingMismatch {
                        field: "schema",
                        detail: format!(
                            "branch schema field `{field_id}` type {actual_ty:?} disagreed with admitted query IR type {semantic_type:?}"
                        ),
                    },
                    policy,
                    counts,
                )));
            }
            Ok(*semantic_type)
        }
        Expr::AggregateRef {
            alias,
            semantic_type,
            ..
        } => {
            let Some(&actual_ty) = env.get(alias.as_str()) else {
                return Err(Box::new(rejected(
                    BranchRefusalReason::ScopeBindingMismatch {
                        field: "schema",
                        detail: format!(
                            "query IR references aggregate `{alias}` not produced by input operator"
                        ),
                    },
                    policy,
                    counts,
                )));
            };
            if actual_ty != *semantic_type {
                return Err(Box::new(rejected(
                    BranchRefusalReason::ScopeBindingMismatch {
                        field: "schema",
                        detail: format!(
                            "aggregate `{alias}` type {actual_ty:?} disagreed with admitted query IR type {semantic_type:?}"
                        ),
                    },
                    policy,
                    counts,
                )));
            }
            Ok(*semantic_type)
        }
        Expr::Literal { value } => Ok(literal_semantic_type(value)),
        Expr::Compare { left, right, .. } => {
            let _ = check_expr_field_types(left, env, policy, counts)?;
            let _ = check_expr_field_types(right, env, policy, counts)?;
            Ok(SemanticType::Bool)
        }
        Expr::Boolean { args, .. } => {
            for arg in args {
                let _ = check_expr_field_types(arg, env, policy, counts)?;
            }
            Ok(SemanticType::Bool)
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => {
            let _ = check_expr_field_types(input, env, policy, counts)?;
            Ok(SemanticType::Bool)
        }
        Expr::In { input, values, .. } => {
            let _ = check_expr_field_types(input, env, policy, counts)?;
            for value in values {
                let _ = check_expr_field_types(value, env, policy, counts)?;
            }
            Ok(SemanticType::Bool)
        }
    }
}

const fn literal_semantic_type(value: &LiteralValue) -> SemanticType {
    match value {
        LiteralValue::Null => SemanticType::Null,
        LiteralValue::Bool(_) => SemanticType::Bool,
        LiteralValue::String(_) => SemanticType::String,
        LiteralValue::ExactInt(_) => SemanticType::ExactInt,
        LiteralValue::ExactRational(_) => SemanticType::ExactRational,
        LiteralValue::Binary64Finite(_) => SemanticType::Binary64Finite,
    }
}

fn check_pre_resolved_bindings(
    request: &ResolvedBranchRequest<'_>,
    overlay_digest: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<(), Box<BranchExecutionOutcome>> {
    let r = request.resolved;
    if !r.verify_provenance() {
        return Err(Box::new(rejected(
            BranchRefusalReason::ResolvedScenarioMismatch {
                field: "provenance",
                detail: "pre-resolved scenario failed immutable resolver provenance verification"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    }
    if r.source_history_digest() != request.admission_token.source_history_digest() {
        return Err(Box::new(rejected(
            BranchRefusalReason::ResolvedScenarioMismatch {
                field: "sourceHistoryDigest",
                detail:
                    "pre-resolved scenario source_history_digest disagreed with admission token"
                        .to_owned(),
            },
            policy,
            counts,
        )));
    }
    if !r.is_counterfactual {
        return Err(Box::new(rejected(
            BranchRefusalReason::ResolvedScenarioMismatch {
                field: "isCounterfactual",
                detail: "resolved scenario must carry is_counterfactual = true".to_owned(),
            },
            policy,
            counts,
        )));
    }
    if r.scenario_id != request.overlay.scenario_id()
        || r.trace.scenario_id != request.overlay.scenario_id()
        || r.overlay_digest != overlay_digest
        || r.base_cut_id != request.plan.cut_digest
        || r.trace.base_cut_id != request.plan.cut_digest
        || r.trace.overlay_digest != overlay_digest
        || r.trace.scope_digest != request.overlay.scope_digest()
        || r.trace.provider != request.overlay.provider()
        || r.trace.namespace != request.overlay.namespace()
        || r.verified_cut.namespace != request.overlay.namespace()
        || r.trace.relation != request.overlay.relation()
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ResolvedScenarioMismatch {
                field: "bindings",
                detail: "pre-resolved scenario bindings disagreed with overlay or plan".to_owned(),
            },
            policy,
            counts,
        )));
    }
    if r.inventory_digest.trim().is_empty() || r.inventory_digest.as_bytes().contains(&0) {
        return Err(Box::new(rejected(
            BranchRefusalReason::ResolvedScenarioMismatch {
                field: "inventoryDigest",
                detail: "pre-resolved scenario inventory_digest must be non-empty and NUL-free"
                    .to_owned(),
            },
            policy,
            counts,
        )));
    }
    Ok(())
}

fn scan_baseline_prefix_cancellable(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyBranchRequest<'_>,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<ken_history::ScannedCut, Box<BranchExecutionOutcome>> {
    if let Err(err) = verify_cut_against_inventory(request.inventory, request.manifest) {
        return Err(Box::new(classify_coverage_error(err, policy, counts)));
    }

    let (_verified_cut, scanned) = match verify_and_scan_cut_with_limit_cancellable(
        fs,
        root,
        request.manifest,
        request.scenario_budget.max_assertions,
        || request.exec_ctx.is_cancelled(),
    ) {
        Ok(pair) => pair,
        Err(ScanError::Cancelled) => {
            return Err(Box::new(failed(BranchExecError::Cancelled, policy, counts)));
        }
        Err(ScanError::RecordLimitExceeded { observed, max }) => {
            return Err(Box::new(rejected(
                BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::BudgetExceeded {
                    limit: "maxAssertions",
                    observed,
                    max,
                }),
                policy,
                counts,
            )));
        }
        Err(ScanError::Manifest(err)) => {
            return Err(Box::new(classify_manifest_error(err, policy, counts)));
        }
        Err(err) => {
            return Err(Box::new(rejected(
                BranchRefusalReason::ScenarioResolution(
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
        return Err(Box::new(failed(BranchExecError::Cancelled, policy, counts)));
    }

    if scanned.cut_id != request.overlay.base_cut_digest() {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::CutDigestMismatch {
                expected: request.overlay.base_cut_digest().to_owned(),
                actual: scanned.cut_id,
            }),
            policy,
            counts,
        )));
    }

    Ok(scanned)
}

fn resolve_baseline_prefix_before_targets(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyBranchRequest<'_>,
    relation: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<Vec<SilverRow>, Box<BranchExecutionOutcome>> {
    if request.exec_ctx.is_cancelled() {
        return Err(Box::new(failed(BranchExecError::Cancelled, policy, counts)));
    }

    let scanned = scan_baseline_prefix_cancellable(fs, root, request, policy, counts)?;

    let mut assertions: Vec<Assertion> = Vec::with_capacity(scanned.records.len());
    for record in &scanned.records {
        if request.exec_ctx.is_cancelled() {
            return Err(Box::new(failed(BranchExecError::Cancelled, policy, counts)));
        }
        let parsed = parse_assertion(record).map_err(|err| {
            Box::new(rejected(
                BranchRefusalReason::ScenarioResolution(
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

    let resolved_cut = resolve_assertions(&scanned.cut_id, &assertions).map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::InvalidNativeHistory {
                detail: err.to_string(),
            }),
            policy,
            counts,
        ))
    })?;

    if resolved_cut.evidence.len() > request.scenario_budget.max_facts {
        return Err(Box::new(rejected(
            BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::BudgetExceeded {
                limit: "maxFacts",
                observed: resolved_cut.evidence.len(),
                max: request.scenario_budget.max_facts,
            }),
            policy,
            counts,
        )));
    }

    let fact_relations = extract_fact_relations(&assertions, policy, counts)?;

    let filtered = resolved_cut
        .rows
        .into_iter()
        .filter(|row| {
            fact_relations
                .get(&row.fact_id)
                .is_none_or(|rel| rel == relation)
        })
        .collect();
    Ok(filtered)
}

fn resolve_counterfactual_targets_via_t02(
    fs: &impl Filesystem,
    root: &str,
    request: &ParleyBranchRequest<'_>,
    overlay_digest: &str,
    baseline_silver: &[SilverRow],
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<Box<ken_history::ResolvedScenario>, Box<BranchExecutionOutcome>> {
    let scenario_req = ScenarioResolutionRequest {
        inventory: request.inventory,
        manifest: request.manifest,
        overlay: request.overlay,
        relation: request.relation,
        authorization_scope: request.authorization_scope,
        source_history: request.source_history,
        admission_token: Some(request.admission_token),
        disclosure_policy: policy,
        budget: request.scenario_budget,
    };
    let resolved = match resolve_parley_scenario_cancellable(fs, root, &scenario_req, || {
        request.exec_ctx.is_cancelled()
    }) {
        Ok(ScenarioResolutionOutcome::Resolved(r)) => r,
        Ok(ScenarioResolutionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
        }) => {
            return Err(Box::new(requires_evidence(
                BranchRefusalReason::ScenarioResolution(reason),
                disclosure_policy,
                counts,
            )));
        }
        Ok(ScenarioResolutionOutcome::Rejected {
            reason,
            disclosure_policy,
        }) => {
            return Err(Box::new(rejected(
                BranchRefusalReason::ScenarioResolution(reason),
                disclosure_policy,
                counts,
            )));
        }
        Err(ScenarioCancelled) => {
            return Err(Box::new(failed(BranchExecError::Cancelled, policy, counts)));
        }
    };

    if !resolved.is_counterfactual
        || resolved.base_cut_id != request.plan.cut_digest
        || resolved.overlay_digest != overlay_digest
        || resolved.baseline_rows != baseline_silver
    {
        return Err(Box::new(rejected(
            BranchRefusalReason::ResolvedScenarioMismatch {
                field: "resolvedScenario",
                detail: "resolved scenario diverged from verified baseline history".to_owned(),
            },
            policy,
            counts,
        )));
    }

    Ok(resolved)
}

fn extract_fact_relations(
    assertions: &[Assertion],
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<BTreeMap<String, String>, Box<BranchExecutionOutcome>> {
    let mut relations: BTreeMap<String, String> = BTreeMap::new();
    for assertion in assertions {
        let AssertionKind::Assert { payload } = &assertion.kind else {
            continue;
        };
        let Some(rel_val) = payload.as_object().and_then(|o| o.get("relation")) else {
            continue;
        };
        let Some(rel_name) = rel_val
            .as_str()
            .filter(|s| !s.trim().is_empty() && !s.as_bytes().contains(&0))
        else {
            return Err(Box::new(rejected(
                BranchRefusalReason::ScenarioResolution(
                    ScenarioRefusalReason::InvalidNativeHistory {
                        detail: format!(
                            "assertion ({}, {}) for fact `{}` has invalid `relation` discriminator",
                            assertion.id.run, assertion.id.seq, assertion.fact_id
                        ),
                    },
                ),
                policy,
                counts,
            )));
        };
        if let Some(prev) = relations.get(&assertion.fact_id) {
            if prev != rel_name {
                return Err(Box::new(rejected(
                    BranchRefusalReason::ScenarioResolution(
                        ScenarioRefusalReason::InvalidNativeHistory {
                            detail: format!(
                                "fact `{}` declares conflicting relations `{prev}` and `{rel_name}`",
                                assertion.fact_id
                            ),
                        },
                    ),
                    policy,
                    counts,
                )));
            }
        } else {
            relations.insert(assertion.fact_id.clone(), rel_name.to_owned());
        }
    }
    Ok(relations)
}

#[allow(clippy::too_many_arguments)]
fn replay_and_verify_baseline(
    baseline_silver: &[SilverRow],
    relation: &str,
    plan: &AdmittedPlan,
    ir: &QueryIr,
    schema: &BranchRelationSchema,
    expected_baseline_receipt: &DerivationReceipt,
    exec_ctx: &ExecContext,
    exec_budget: ExactBudget,
    policy: DiagnosticDisclosurePolicy,
    counts: &mut BranchExecutionCounts,
) -> Result<(Vec<Row>, Vec<Row>, DerivationReceipt), Box<BranchExecutionOutcome>> {
    let mut decode_tracker = ExactTracker::new(exec_budget);
    let baseline_typed = decode_silver_rows(baseline_silver, schema, &mut decode_tracker, exec_ctx)
        .map_err(|err| Box::new(failed(err, policy, *counts)))?;

    let baseline_provider =
        BranchCutProvider::for_baseline(&plan.cut_digest, relation, baseline_typed.clone());
    counts.baseline_input_rows = baseline_provider.row_count();
    counts.baseline_executions = counts.baseline_executions.saturating_add(1);

    let replayed_rows = match replay_baseline_with_withheld_expected(
        plan,
        ir,
        &baseline_provider,
        exec_ctx,
        exec_budget,
    ) {
        Ok(rows) => {
            counts.baseline_provider_scans = baseline_provider.scan_count();
            counts.baseline_output_rows = rows.len();
            rows
        }
        Err(ExecError::Cancelled) => {
            counts.baseline_provider_scans = baseline_provider.scan_count();
            return Err(Box::new(failed(
                BranchExecError::Cancelled,
                policy,
                *counts,
            )));
        }
        Err(err) => {
            counts.baseline_provider_scans = baseline_provider.scan_count();
            return Err(Box::new(failed(
                BranchExecError::Exec(err),
                policy,
                *counts,
            )));
        }
    };

    if exec_ctx.is_cancelled() {
        return Err(Box::new(failed(
            BranchExecError::Cancelled,
            policy,
            *counts,
        )));
    }

    let verified = verify_replayed_baseline(
        expected_baseline_receipt,
        plan,
        ir,
        exec_ctx,
        &replayed_rows,
    )
    .map_err(|err| {
        Box::new(rejected(
            BranchRefusalReason::BaselineVerificationFailed {
                detail: err.to_string(),
            },
            policy,
            *counts,
        ))
    })?;

    Ok((baseline_typed, replayed_rows, verified))
}

fn execute_gated_branch(
    inputs: GatedBranchInputs<'_>,
    mut counts: BranchExecutionCounts,
) -> BranchExecutionOutcome {
    if inputs.exec_ctx.is_cancelled() {
        return failed(BranchExecError::Cancelled, inputs.policy, counts);
    }

    let mut decode_tracker = ExactTracker::new(inputs.exec_budget);
    let branch_silver_rows = match decode_silver_rows(
        inputs.branch_silver,
        inputs.schema,
        &mut decode_tracker,
        inputs.exec_ctx,
    ) {
        Ok(rows) => rows,
        Err(err) => return failed(err, inputs.policy, counts),
    };

    let branch_provider = BranchCutProvider::for_counterfactual_branch(
        &inputs.base_cut_id,
        &inputs.scenario_id,
        &inputs.overlay_digest,
        inputs.relation,
        branch_silver_rows.clone(),
    );
    counts.branch_input_rows = branch_provider.row_count();
    counts.branch_executions = counts.branch_executions.saturating_add(1);

    let branch_rows = match execute_with_budget(
        inputs.plan,
        inputs.ir,
        &branch_provider,
        inputs.exec_ctx,
        inputs.exec_budget,
    ) {
        Ok(rows) => {
            counts.branch_provider_scans = branch_provider.scan_count();
            counts.branch_output_rows = rows.len();
            rows
        }
        Err(ExecError::Cancelled) => {
            counts.branch_provider_scans = branch_provider.scan_count();
            return failed(BranchExecError::Cancelled, inputs.policy, counts);
        }
        Err(err) => {
            counts.branch_provider_scans = branch_provider.scan_count();
            return failed(BranchExecError::Exec(err), inputs.policy, counts);
        }
    };

    if inputs.exec_ctx.is_cancelled() {
        return failed(BranchExecError::Cancelled, inputs.policy, counts);
    }

    let branch_result_digest = match canonical_result_digest_hex(&branch_rows) {
        Ok(d) => d,
        Err(err) => return failed(BranchExecError::Exec(err), inputs.policy, counts),
    };
    let branch_lineage_refs: Vec<String> = branch_rows
        .iter()
        .flat_map(|row| row.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let plan_trace = trace_query_plan(&inputs.ir.root);

    BranchExecutionOutcome::Executed(Box::new(ExecutedBranch {
        is_counterfactual: true,
        scenario_id: inputs.scenario_id,
        overlay_digest: inputs.overlay_digest,
        base_cut_id: inputs.base_cut_id,
        inventory_digest: inputs.inventory_digest,
        baseline_receipt: inputs.verified_baseline,
        baseline_silver_rows: inputs.baseline_silver_rows,
        branch_silver_rows,
        baseline_rows: inputs.baseline_rows,
        branch_rows,
        branch_result_digest,
        branch_lineage_refs,
        resolution_trace: inputs.resolution_trace,
        plan_trace,
        counts,
    }))
}

fn extract_scan_relation(node: &QueryNode) -> &RelationRef {
    match node {
        QueryNode::Scan { relation } => relation,
        QueryNode::Filter { input, .. }
        | QueryNode::Group { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => extract_scan_relation(input),
    }
}

fn parse_numeric_profile(
    id: &str,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> Result<NumericProfile, Box<BranchExecutionOutcome>> {
    match id {
        EXACT_PROFILE_ID => Ok(NumericProfile::ExactV1),
        KEN_BINARY64_PROFILE_ID => Ok(NumericProfile::Binary64FiniteV1),
        other => Err(Box::new(rejected(
            BranchRefusalReason::ScopeBindingMismatch {
                field: "numericProfileId",
                detail: format!("unsupported numeric profile `{other}`"),
            },
            policy,
            counts,
        ))),
    }
}

fn classify_coverage_error(
    err: CoverageError,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> BranchExecutionOutcome {
    match err {
        CoverageError::OmittedInventoryEntry { logical_name } => requires_evidence(
            BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::IncompletePrefix {
                detail: format!("required inventory entry `{logical_name}` is omitted from cut"),
                logical_name,
            }),
            policy,
            counts,
        ),
        CoverageError::PartialPrefix {
            logical_name,
            expected_bytes,
            actual_bytes,
        } => requires_evidence(
            BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::IncompletePrefix {
                detail: format!(
                    "partial prefix `{logical_name}` committed {actual_bytes} of {expected_bytes} required bytes"
                ),
                logical_name,
            }),
            policy,
            counts,
        ),
        other => rejected(
            BranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidAuthorityOrManifest {
                    detail: other.to_string(),
                },
            ),
            policy,
            counts,
        ),
    }
}

fn classify_manifest_error(
    err: CutManifestError,
    policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> BranchExecutionOutcome {
    match err {
        CutManifestError::MissingPrefix { logical_name } => requires_evidence(
            BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::IncompletePrefix {
                detail: format!("committed prefix `{logical_name}` is missing from source storage"),
                logical_name,
            }),
            policy,
            counts,
        ),
        CutManifestError::TruncatedPrefix {
            logical_name,
            expected_bytes,
            actual_bytes,
        } => requires_evidence(
            BranchRefusalReason::ScenarioResolution(ScenarioRefusalReason::IncompletePrefix {
                detail: format!(
                    "committed prefix `{logical_name}` is truncated ({actual_bytes} < {expected_bytes} bytes)"
                ),
                logical_name,
            }),
            policy,
            counts,
        ),
        other => rejected(
            BranchRefusalReason::ScenarioResolution(
                ScenarioRefusalReason::InvalidAuthorityOrManifest {
                    detail: other.to_string(),
                },
            ),
            policy,
            counts,
        ),
    }
}

const fn requires_evidence(
    reason: BranchRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> BranchExecutionOutcome {
    BranchExecutionOutcome::RequiresEvidence {
        reason,
        disclosure_policy,
        counts,
    }
}

const fn rejected(
    reason: BranchRefusalReason,
    disclosure_policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> BranchExecutionOutcome {
    BranchExecutionOutcome::Rejected {
        reason,
        disclosure_policy,
        counts,
    }
}

const fn failed(
    error: BranchExecError,
    disclosure_policy: DiagnosticDisclosurePolicy,
    counts: BranchExecutionCounts,
) -> BranchExecutionOutcome {
    BranchExecutionOutcome::Failed {
        error,
        disclosure_policy,
        counts,
    }
}

#[cfg(test)]
mod tests {
    use ken_compiler::DiagnosticDisclosurePolicy;
    use ken_history::{Assertion, AssertionId, AssertionKind, ScenarioRefusalReason};

    use super::extract_fact_relations;
    use crate::branch::types::{
        BranchExecutionCounts, BranchExecutionOutcome, BranchRefusalReason,
    };

    #[test]
    fn extract_fact_relations_rejects_nul_in_relation_discriminator() {
        let assertions = vec![Assertion {
            id: AssertionId::new("run-1", 1),
            fact_id: "f1".to_owned(),
            kind: AssertionKind::Assert {
                payload: serde_json::json!({
                    "relation": "items\0hidden",
                    "value": 1,
                }),
            },
            effective_at: 1,
            observed_at: 10,
            evidence_sha256: "a".repeat(64),
        }];
        let result = extract_fact_relations(
            &assertions,
            DiagnosticDisclosurePolicy::FullInternal,
            BranchExecutionCounts::default(),
        );
        assert!(matches!(
            result,
            Err(ref outcome)
                if matches!(
                    outcome.as_ref(),
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::InvalidNativeHistory { .. }
                        ),
                        ..
                    }
                )
        ));
    }
}
