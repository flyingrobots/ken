//! Two-sided evidence footprint derivation and `ken-delta` dispatch for offline
//! two-investigation comparison (`Z02`, `RFC 13 §3 & §5`, `RFC 04`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use ken_compiler::containment::{CoverageSolverConfig, ProofBudget};
use ken_compiler::domain::DomainBudget;
use ken_compiler::evidence::{EvidenceLimits, ObservationKind};
use ken_compiler::footprint::FootprintLimits;
use ken_compiler::operations::{
    OperationAdmissionOutcome, OperationAdmissionToken, SubjectEvidenceInput,
};
use ken_compiler::trust::trust_snapshot_digest_hex;
use ken_compiler::{AggregateOp, DiagnosticDisclosurePolicy, Expr, QueryNode};
use ken_delta::{
    AdditiveDeltaReport, AttributionCategory, CODE_DECOMPOSITION_UNSUPPORTED,
    CROSS_POLICY_DELTA_DOMAIN, ContributionKind, ContributionReason, CrossPolicyOptions,
    DeltaCoverageRequest, EXPLAIN_DELTA_VERSION, OrderStatKind, TransitionKind,
    admit_explain_delta, explain_avg_delta, explain_cross_policy_delta, explain_order_stat_delta,
    explain_rank_boundary_delta, explain_silver_delta, reconcile_additive_count,
    reconcile_additive_sum,
};
use ken_exec::{DerivationReceipt, Row, Value};
use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactTracker};
use serde_json::json;

use crate::compare::adapter::{EvaluatedDropSide, VerifiedSideState};
use crate::compare::compatibility::{CompatibilityVerdict, assess_compatibility};
use crate::compare::{
    COMPARISON_DELTA_DOMAIN, ComparisonAvgDelta, ComparisonContribution, ComparisonFacts,
    ComparisonGroupReconciliation, ComparisonMeasureDelta, ComparisonOrderStatDelta,
    ComparisonRankBoundaryDelta, ComparisonRefusal, ComparisonSide, ComparisonSilverTransition,
    ComparisonStatus, CrossPolicyChangeRecord, CrossPolicyComparisonView,
    CrossPolicyTransitionView, PolicyComparisonMapping, SamePolicyDeltaView,
    TwoSidedFootprintFacts,
};
use crate::verify::evaluator::{
    authorized_inventory_records, build_checked_authorization, build_local_reconstructed_coverage,
    build_offline_verifier, field_types_from_catalog,
};
use crate::verify::predicate::{
    eval_silver_predicates, extract_silver_where_predicates, validate_and_check_silver_predicates,
};
use crate::verify::{REDACTED_FAILURE_DETAIL, RecipientVerifyPolicy};

/// Orchestrates side-status checks, contract/policy compatibility, complete history
/// checks, fresh two-sided footprint derivation, and `ken-delta` dispatch.
#[allow(clippy::too_many_lines)]
pub(crate) fn run_comparison_dispatch(
    left: &EvaluatedDropSide,
    right: &EvaluatedDropSide,
    policy: &RecipientVerifyPolicy,
    mapping: Option<&PolicyComparisonMapping>,
) -> ComparisonFacts {
    let contains_counterfactual = left.outcome.is_counterfactual || right.outcome.is_counterfactual;

    // Gate 1: Both sides must have independently passed offline verification.
    // Record separate refusals for each failed side without discarding the valid original.
    let mut side_refusals = Vec::new();
    if left.verified.is_none() {
        side_refusals.push(build_side_verification_refusal(ComparisonSide::Left, left));
    }
    if right.verified.is_none() {
        side_refusals.push(build_side_verification_refusal(
            ComparisonSide::Right,
            right,
        ));
    }
    let (Some(lv), Some(rv)) = (left.verified.as_ref(), right.verified.as_ref()) else {
        return ComparisonFacts {
            comparison_status: ComparisonStatus::SideVerificationFailed,
            is_private: true,
            export_authority_granted: false,
            viewer_executed: false,
            same_policy_reconciled: false,
            contains_counterfactual,
            compatibility: None,
            two_sided_footprint: None,
            same_policy_delta: None,
            cross_policy_delta: None,
            refusals: side_refusals,
        };
    };

    // Gate 2: Check contract and policy compatibility before invoking any delta engine.
    let compat_verdict = assess_compatibility(
        left.outcome.artifact_digest.as_deref(),
        right.outcome.artifact_digest.as_deref(),
        lv,
        rv,
        mapping,
    );

    let (compat_report, cross_policy_opts) = match compat_verdict {
        CompatibilityVerdict::SamePolicyCompatible { report } => (report, None),
        CompatibilityVerdict::CrossPolicyApproved { report, options } => (report, Some(options)),
        CompatibilityVerdict::HardIncompatible { report, refusals } => {
            return ComparisonFacts {
                comparison_status: ComparisonStatus::Incompatible,
                is_private: true,
                export_authority_granted: false,
                viewer_executed: false,
                same_policy_reconciled: false,
                contains_counterfactual,
                compatibility: Some(report),
                two_sided_footprint: None,
                same_policy_delta: None,
                cross_policy_delta: None,
                refusals,
            };
        }
        CompatibilityVerdict::PolicyMappingRequired { report, refusals } => {
            return ComparisonFacts {
                comparison_status: ComparisonStatus::PolicyMappingRequired,
                is_private: true,
                export_authority_granted: false,
                viewer_executed: false,
                same_policy_reconciled: false,
                contains_counterfactual,
                compatibility: Some(report),
                two_sided_footprint: None,
                same_policy_delta: None,
                cross_policy_delta: None,
                refusals,
            };
        }
    };

    // Gate 3: Verify complete Bronze ResolutionHistory coverage on BOTH sides independently.
    // Emit a separate refusal per missing side without discarding either valid original!
    let mut history_refusals = Vec::new();
    if !lv.has_verified_resolution_history {
        history_refusals.push(ComparisonRefusal {
            code: "MISSING_LEFT_HISTORY".to_owned(),
            side: Some(ComparisonSide::Left),
            dimension: Some("resolutionHistory".to_owned()),
            detail: "left investigation lacks complete verified Bronze resolution history; comparison requires history on both sides".to_owned(),
        });
    }
    if !rv.has_verified_resolution_history {
        history_refusals.push(ComparisonRefusal {
            code: "MISSING_RIGHT_HISTORY".to_owned(),
            side: Some(ComparisonSide::Right),
            dimension: Some("resolutionHistory".to_owned()),
            detail: "right investigation lacks complete verified Bronze resolution history; comparison requires history on both sides".to_owned(),
        });
    }
    if !history_refusals.is_empty() {
        return ComparisonFacts {
            comparison_status: ComparisonStatus::RequiresEvidence,
            is_private: true,
            export_authority_granted: false,
            viewer_executed: false,
            same_policy_reconciled: false,
            contains_counterfactual,
            compatibility: Some(compat_report),
            two_sided_footprint: None,
            same_policy_delta: None,
            cross_policy_delta: None,
            refusals: history_refusals,
        };
    }

    // Branch A: Explicitly mapped and approved cross-policy comparison.
    if let (Some(cp_opts), Some(approved_map)) = (cross_policy_opts, mapping) {
        return dispatch_cross_policy(lv, rv, policy, compat_report, approved_map, cp_opts);
    }

    // Branch B: Same-policy compatible comparison -> derive fresh two-sided footprint,
    // admit via `admit_explain_delta`, then dispatch to `ken-delta`.
    let grain_fields = extract_relation_grain(lv);
    if grain_fields.is_empty() {
        return ComparisonFacts {
            comparison_status: ComparisonStatus::Incompatible,
            is_private: true,
            export_authority_granted: false,
            viewer_executed: false,
            same_policy_reconciled: false,
            contains_counterfactual,
            compatibility: Some(compat_report),
            two_sided_footprint: None,
            same_policy_delta: None,
            cross_policy_delta: None,
            refusals: vec![ComparisonRefusal {
                code: "MISSING_RELATION_GRAIN".to_owned(),
                side: None,
                dimension: Some("grain".to_owned()),
                detail: format!(
                    "relation {:?} declares no Silver grain fields for per-grain comparison",
                    lv.inputs.relation
                ),
            }],
        };
    }

    let (token, observed_values_equal) = match admit_two_sided_delta(lv, rv, &grain_fields, policy)
    {
        Ok(pair) => pair,
        Err((status, refusal)) => {
            return ComparisonFacts {
                comparison_status: status,
                is_private: true,
                export_authority_granted: false,
                viewer_executed: false,
                same_policy_reconciled: false,
                contains_counterfactual,
                compatibility: Some(compat_report),
                two_sided_footprint: None,
                same_policy_delta: None,
                cross_policy_delta: None,
                refusals: vec![refusal],
            };
        }
    };

    let left_decision_digest = token
        .decision_digests()
        .first()
        .cloned()
        .unwrap_or_default();
    let right_decision_digest = token.decision_digests().get(1).cloned().unwrap_or_default();

    let two_sided_footprint = TwoSidedFootprintFacts {
        footprint_digest: token.footprint_digest().to_owned(),
        operation_binding_digest: token.operation_binding_digest().to_owned(),
        token_binding_digest: token.binding_digest().to_owned(),
        left_decision_digest,
        right_decision_digest,
        left_history_verified: lv.has_verified_resolution_history,
        right_history_verified: rv.has_verified_resolution_history,
        observed_values_equal,
        grain_fields: grain_fields.clone(),
        explanation_version: EXPLAIN_DELTA_VERSION.to_owned(),
    };

    dispatch_same_policy_delta(
        lv,
        rv,
        &grain_fields,
        policy,
        compat_report,
        two_sided_footprint,
        contains_counterfactual,
    )
}

fn build_side_verification_refusal(
    side: ComparisonSide,
    eval: &EvaluatedDropSide,
) -> ComparisonRefusal {
    if let Some(err) = eval.outcome.extraction_error.clone() {
        return err;
    }
    let code = match side {
        ComparisonSide::Left => "LEFT_VERIFICATION_FAILED",
        ComparisonSide::Right => "RIGHT_VERIFICATION_FAILED",
    };
    let detail = eval
        .outcome
        .verification_report
        .as_ref()
        .and_then(|r| {
            r.facts
                .coverage
                .failures
                .first()
                .or_else(|| r.facts.replay.failures.first())
                .or_else(|| r.facts.historical_trust.failures.first())
                .map(|f| format!("{}: {}", f.code, f.detail))
        })
        .unwrap_or_else(|| format!("{side:?} investigation failed independent verification"));
    ComparisonRefusal {
        code: code.to_owned(),
        side: Some(side),
        dimension: None,
        detail,
    }
}

fn extract_relation_grain(side: &VerifiedSideState) -> Vec<String> {
    side.inputs
        .catalog_meta
        .get(&side.inputs.relation)
        .map(|m| m.grain.clone())
        .unwrap_or_default()
}

#[allow(clippy::too_many_lines)]
fn admit_two_sided_delta(
    left: &VerifiedSideState,
    right: &VerifiedSideState,
    grain_fields: &[String],
    policy: &RecipientVerifyPolicy,
) -> Result<(OperationAdmissionToken, bool), (ComparisonStatus, ComparisonRefusal)> {
    let current_trust_digest =
        trust_snapshot_digest_hex(&policy.current_trust_snapshot).map_err(|e| {
            (
                ComparisonStatus::Incompatible,
                ComparisonRefusal {
                    code: "INVALID_TRUST_SNAPSHOT".to_owned(),
                    side: None,
                    dimension: None,
                    detail: e.to_string(),
                },
            )
        })?;

    let mut combined_inventories = Vec::new();
    combined_inventories.extend_from_slice(authorized_inventory_records(policy, &left.inputs));
    combined_inventories.extend_from_slice(authorized_inventory_records(policy, &right.inputs));

    let verifier =
        build_offline_verifier(&policy.pinned_keys, &combined_inventories).map_err(|detail| {
            (
                ComparisonStatus::Incompatible,
                ComparisonRefusal {
                    code: "INVALID_VERIFIER_CONFIG".to_owned(),
                    side: None,
                    dimension: None,
                    detail,
                },
            )
        })?;

    let field_types = field_types_from_catalog(&left.inputs.base_catalog, &left.inputs.relation)
        .map_err(|detail| {
            (
                ComparisonStatus::Incompatible,
                ComparisonRefusal {
                    code: "INVALID_RELATION_SCHEMA".to_owned(),
                    side: None,
                    dimension: None,
                    detail,
                },
            )
        })?;

    let auth = build_checked_authorization(policy);
    let solver_config = CoverageSolverConfig {
        admission_policy_digest: policy.admission_policy_digest.clone(),
        trust_profile_digest: current_trust_digest.clone(),
        proof_budget: ProofBudget::DEFAULT,
        evidence_limits: EvidenceLimits::DEFAULT,
    };
    let disjoint = BTreeSet::new();

    // Prepare per-side manifests/claims, applying authorized local reconstruction only for
    // sides that already required it under trust rotation.
    let left_local = if left.used_local_reconstruction_for_history {
        policy.local_reconstructor.as_ref().and_then(|rec| {
            build_local_reconstructed_coverage(&left.inputs, policy, rec, &current_trust_digest)
                .ok()
        })
    } else {
        None
    };
    let right_local = if right.used_local_reconstruction_for_history {
        policy.local_reconstructor.as_ref().and_then(|rec| {
            build_local_reconstructed_coverage(&right.inputs, policy, rec, &current_trust_digest)
                .ok()
        })
    } else {
        None
    };

    let (left_manifest, left_claims) = match left_local.as_ref() {
        Some((m, c)) => (m, c),
        None => (
            &left.inputs.bundle_coverage_manifest,
            &left.inputs.bundle_claim_inputs,
        ),
    };
    let (right_manifest, right_claims) = match right_local.as_ref() {
        Some((m, c)) => (m, c),
        None => (
            &right.inputs.bundle_coverage_manifest,
            &right.inputs.bundle_claim_inputs,
        ),
    };

    let values_equal = left.active_result_digest == right.active_result_digest;

    let req = DeltaCoverageRequest {
        ir: &left.inputs.ir,
        before_subject: &left_manifest.subject,
        after_subject: &right_manifest.subject,
        grain_fields,
        selector: None,
        catalog: &left.inputs.catalog_meta,
        catalog_pair: &left.inputs.catalog_pair,
        field_types: &field_types,
        before_evidence: Some(SubjectEvidenceInput {
            manifest: left_manifest,
            claim_inputs: left_claims,
            content_adapter: &left.inputs.segment_store,
        }),
        after_evidence: Some(SubjectEvidenceInput {
            manifest: right_manifest,
            claim_inputs: right_claims,
            content_adapter: &right.inputs.segment_store,
        }),
        observed_values_equal: Some(values_equal),
        trust_snapshot: &policy.current_trust_snapshot,
        authorization: &auth,
        evaluation_time: policy.evaluation_time,
        live_revocation_verified: false,
        disjointness_evidence: &[],
        required_disjointness_fields: &disjoint,
        footprint_limits: FootprintLimits::DEFAULT,
        domain_budget: DomainBudget::DEFAULT,
        solver_config: &solver_config,
    };

    match admit_explain_delta(&req, &verifier) {
        OperationAdmissionOutcome::Admitted(tok) => Ok((*tok, values_equal)),
        OperationAdmissionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
            ..
        } => Err((
            ComparisonStatus::RequiresEvidence,
            ComparisonRefusal {
                code: reason.code().to_owned(),
                side: None,
                dimension: Some("coverage".to_owned()),
                detail: reason.to_consumer_diagnostic(disclosure_policy).message,
            },
        )),
        OperationAdmissionOutcome::Rejected {
            reason,
            disclosure_policy,
            ..
        } => Err((
            ComparisonStatus::Incompatible,
            ComparisonRefusal {
                code: reason.code().to_owned(),
                side: None,
                dimension: Some("coverage".to_owned()),
                detail: reason.to_consumer_diagnostic(disclosure_policy).message,
            },
        )),
    }
}

#[allow(clippy::too_many_lines)]
fn dispatch_same_policy_delta(
    left: &VerifiedSideState,
    right: &VerifiedSideState,
    grain_fields: &[String],
    policy: &RecipientVerifyPolicy,
    compat_report: crate::compare::CompatibilityReport,
    two_sided_footprint: TwoSidedFootprintFacts,
    contains_counterfactual: bool,
) -> ComparisonFacts {
    let grain_refs: Vec<&str> = grain_fields.iter().map(String::as_str).collect();

    // Always compare independently replayed Silver rows (never cached digests!).
    let silver_report = match explain_silver_delta(
        &left.baseline_receipt,
        &left.active_silver_rows,
        &right.baseline_receipt,
        &right.active_silver_rows,
        &grain_refs,
    ) {
        Ok(rep) => rep,
        Err(err) => {
            return ComparisonFacts {
                comparison_status: ComparisonStatus::Incompatible,
                is_private: true,
                export_authority_granted: false,
                viewer_executed: false,
                same_policy_reconciled: false,
                contains_counterfactual,
                compatibility: Some(compat_report),
                two_sided_footprint: Some(two_sided_footprint),
                same_policy_delta: None,
                cross_policy_delta: None,
                refusals: vec![ComparisonRefusal {
                    code: "SILVER_DELTA_FAILED".to_owned(),
                    side: None,
                    dimension: None,
                    detail: err.to_string(),
                }],
            };
        }
    };

    let mut grain_evidence_map: BTreeMap<&str, (&[String], &[String])> = BTreeMap::new();
    let transitions: Vec<ComparisonSilverTransition> = silver_report
        .transitions
        .iter()
        .map(|t| {
            grain_evidence_map.insert(
                t.grain_key.as_str(),
                (t.before_evidence.as_slice(), t.after_evidence.as_slice()),
            );
            ComparisonSilverTransition {
                grain_key: t.grain_key.clone(),
                kind: transition_kind_tag(t.kind).to_owned(),
                before_evidence: t.before_evidence.clone(),
                after_evidence: t.after_evidence.clone(),
            }
        })
        .collect();

    let mut measure_delta =
        compute_measure_delta(left, right, &grain_refs, &grain_evidence_map, policy);
    if policy.disclosure_policy == DiagnosticDisclosurePolicy::RedactedGeneric
        && let ComparisonMeasureDelta::UnsupportedDecomposition { reason, .. } = &mut measure_delta
    {
        REDACTED_FAILURE_DETAIL.clone_into(reason);
    }

    let (reconciled, comparison_status) = same_policy_reconciliation_status(&measure_delta);

    let comparison_delta_digest = compute_comparison_delta_digest(
        &silver_report.delta_digest,
        left.scenario_digest.as_deref(),
        right.scenario_digest.as_deref(),
        &transitions,
        &measure_delta,
    );

    let delta_view = SamePolicyDeltaView {
        explanation_version: EXPLAIN_DELTA_VERSION.to_owned(),
        silver_delta_digest: silver_report.delta_digest,
        comparison_delta_digest,
        is_zero_delta: silver_report.is_zero_delta,
        reconciled,
        transitions,
        measure_delta,
    };

    ComparisonFacts {
        comparison_status,
        is_private: true,
        export_authority_granted: false,
        viewer_executed: false,
        same_policy_reconciled: reconciled,
        contains_counterfactual,
        compatibility: Some(compat_report),
        two_sided_footprint: Some(two_sided_footprint),
        same_policy_delta: Some(delta_view),
        cross_policy_delta: None,
        refusals: Vec::new(),
    }
}

/// Derives `(same_policy_reconciled, comparison_status)` from `measure_delta`, enforcing
/// the invariant `same_policy_reconciled == (comparison_status == ComparisonStatus::Reconciled)`.
fn same_policy_reconciliation_status(
    measure_delta: &ComparisonMeasureDelta,
) -> (bool, ComparisonStatus) {
    let reconciled = match measure_delta {
        ComparisonMeasureDelta::AdditiveSum { all_reconciled, .. }
        | ComparisonMeasureDelta::AdditiveCount { all_reconciled, .. }
        | ComparisonMeasureDelta::AdditiveWithRankBoundary { all_reconciled, .. } => {
            *all_reconciled
        }
        ComparisonMeasureDelta::SilverOnly
        | ComparisonMeasureDelta::Avg { .. }
        | ComparisonMeasureDelta::OrderStat { .. }
        | ComparisonMeasureDelta::RankBoundary { .. } => true,
        ComparisonMeasureDelta::UnsupportedDecomposition { .. } => false,
    };
    let status = if reconciled {
        ComparisonStatus::Reconciled
    } else {
        ComparisonStatus::UnsupportedDecomposition
    };
    (reconciled, status)
}

#[allow(clippy::too_many_lines)]
fn compute_measure_delta(
    left: &VerifiedSideState,
    right: &VerifiedSideState,
    grain_refs: &[&str],
    grain_evidence_map: &BTreeMap<&str, (&[String], &[String])>,
    policy: &RecipientVerifyPolicy,
) -> ComparisonMeasureDelta {
    let limit_opt = extract_top_limit(&left.inputs.ir.root);
    let has_any_limit = tree_contains_any_limit(&left.inputs.ir.root);
    let group_opt = find_group_node(&left.inputs.ir.root);

    // Ungrouped queries with `LIMIT` compute rank-boundary entrants/departures directly
    // from independently replayed output rows (RFC 13 §3), separate from
    // `extract_silver_where_predicates` (which rejects ungrouped `LIMIT` for aggregate math).
    if group_opt.is_none() && has_any_limit {
        return compute_ungrouped_rank_boundary(left, right, grain_refs, limit_opt);
    }

    let where_predicates = match extract_silver_where_predicates(&left.inputs.ir.root) {
        Ok(preds) => preds,
        Err(err) => {
            return ComparisonMeasureDelta::UnsupportedDecomposition {
                code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                measure: err.code().to_owned(),
                reason: err.into_detail(),
            };
        }
    };
    if let Err(detail) = validate_and_check_silver_predicates(
        &where_predicates,
        &left.active_silver_rows,
        &right.active_silver_rows,
        policy.exact_budget,
    ) {
        return ComparisonMeasureDelta::UnsupportedDecomposition {
            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
            measure: "predicate".to_owned(),
            reason: detail,
        };
    }

    let pred = |row: &Row| -> bool {
        if where_predicates.is_empty() {
            true
        } else {
            eval_silver_predicates(&where_predicates, row, policy.exact_budget).unwrap_or(false)
        }
    };

    let mut tracker = ExactTracker::new(policy.exact_budget);

    match group_opt {
        None => ComparisonMeasureDelta::SilverOnly,
        Some((keys, measures)) => {
            let [measure] = measures else {
                return ComparisonMeasureDelta::UnsupportedDecomposition {
                    code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                    measure: "multi_measure".to_owned(),
                    reason: "multi-measure group queries require separate per-measure attribution"
                        .to_owned(),
                };
            };
            let single_group_field = match keys {
                [only] => match &only.expr {
                    Expr::Field { field_id, .. } => Some(field_id.as_str()),
                    _ => None,
                },
                _ => None,
            };

            match measure.op {
                AggregateOp::Sum => {
                    if left.inputs.ir.numeric_profile != EXACT_PROFILE_ID {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: "exact additive SUM reconciliation requires bunny.exact/v1 numeric profile".to_owned(),
                        };
                    }
                    let Some(group_field) = single_group_field else {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: "additive SUM reconciliation requires a single field group key"
                                .to_owned(),
                        };
                    };
                    let Some(Expr::Field {
                        field_id: measure_field,
                        ..
                    }) = measure.expr.as_ref()
                    else {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: "additive SUM reconciliation requires a direct field measure"
                                .to_owned(),
                        };
                    };

                    let add_rep = match reconcile_additive_sum(
                        &left.active_silver_rows,
                        &right.active_silver_rows,
                        grain_refs,
                        group_field,
                        measure_field,
                        pred,
                        &mut tracker,
                    ) {
                        Ok(r) => r,
                        Err(err) => {
                            return ComparisonMeasureDelta::UnsupportedDecomposition {
                                code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                                measure: measure.alias.clone(),
                                reason: err.to_string(),
                            };
                        }
                    };
                    let (contributions, group_reconciliations) =
                        encode_additive_report(&add_rep, grain_evidence_map);

                    if let Some(limit) = limit_opt {
                        let Some(rank_field) =
                            resolve_group_rank_output_field(&left.inputs.ir.root)
                        else {
                            return ComparisonMeasureDelta::UnsupportedDecomposition {
                                code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                                measure: measure.alias.clone(),
                                reason: "rank-boundary attribution requires the group key to remain projected in the query output".to_owned(),
                            };
                        };
                        let (Some(before_keys), Some(after_keys)) = (
                            extract_rank_keys(&left.active_output_rows, &rank_field),
                            extract_rank_keys(&right.active_output_rows, &rank_field),
                        ) else {
                            return ComparisonMeasureDelta::UnsupportedDecomposition {
                                code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                                measure: measure.alias.clone(),
                                reason: format!(
                                    "rank-boundary attribution failed: output rows are missing projected rank field {rank_field:?}"
                                ),
                            };
                        };
                        let rb = explain_rank_boundary_delta(&before_keys, &after_keys, limit);
                        ComparisonMeasureDelta::AdditiveWithRankBoundary {
                            group_field: group_field.to_owned(),
                            measure_field: measure_field.clone(),
                            all_reconciled: add_rep.all_reconciled,
                            contributions,
                            group_reconciliations,
                            rank_boundary: ComparisonRankBoundaryDelta {
                                rank_field,
                                limit: rb.limit,
                                before_top_k: rb.before_ranking,
                                after_top_k: rb.after_ranking,
                                entrants: rb.entered,
                                departures: rb.exited,
                                reordered: rb.reordered,
                            },
                        }
                    } else {
                        ComparisonMeasureDelta::AdditiveSum {
                            group_field: group_field.to_owned(),
                            measure_field: measure_field.clone(),
                            all_reconciled: add_rep.all_reconciled,
                            contributions,
                            group_reconciliations,
                        }
                    }
                }
                AggregateOp::Count => {
                    if measure.expr.is_some() {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: "additive COUNT reconciliation only supports COUNT(*) without a field expression".to_owned(),
                        };
                    }
                    if has_any_limit {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: "additive COUNT reconciliation does not support LIMIT rank boundaries".to_owned(),
                        };
                    }
                    let Some(group_field) = single_group_field else {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason:
                                "additive COUNT reconciliation requires a single field group key"
                                    .to_owned(),
                        };
                    };
                    match reconcile_additive_count(
                        &left.active_silver_rows,
                        &right.active_silver_rows,
                        grain_refs,
                        group_field,
                        pred,
                        &mut tracker,
                    ) {
                        Ok(add_rep) => {
                            let (contributions, group_reconciliations) =
                                encode_additive_report(&add_rep, grain_evidence_map);
                            ComparisonMeasureDelta::AdditiveCount {
                                group_field: group_field.to_owned(),
                                all_reconciled: add_rep.all_reconciled,
                                contributions,
                                group_reconciliations,
                            }
                        }
                        Err(err) => ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: err.to_string(),
                        },
                    }
                }
                AggregateOp::Avg => {
                    if !keys.is_empty() || has_any_limit {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason:
                                "AVG explanation is only supported for ungrouped, unlimited queries"
                                    .to_owned(),
                        };
                    }
                    let Some(Expr::Field {
                        field_id: measure_field,
                        ..
                    }) = measure.expr.as_ref()
                    else {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: "AVG explanation requires a direct field measure".to_owned(),
                        };
                    };
                    let lf = filter_rows(&left.active_silver_rows, pred);
                    let rf = filter_rows(&right.active_silver_rows, pred);
                    match explain_avg_delta(&lf, &rf, measure_field, &mut tracker) {
                        Ok(avg) => ComparisonMeasureDelta::Avg {
                            measure_field: measure_field.clone(),
                            avg: ComparisonAvgDelta {
                                before_numerator: avg.before_numerator.to_canonical_string(),
                                before_denominator: avg.before_denominator.to_canonical_string(),
                                after_numerator: avg.after_numerator.to_canonical_string(),
                                after_denominator: avg.after_denominator.to_canonical_string(),
                                numerator_delta: avg.numerator_delta.to_canonical_string(),
                                denominator_delta: avg.denominator_delta.to_canonical_string(),
                                before_avg: avg
                                    .before_avg
                                    .map(|r| format!("{}/{}", r.num_string(), r.den_string())),
                                after_avg: avg
                                    .after_avg
                                    .map(|r| format!("{}/{}", r.num_string(), r.den_string())),
                                has_unique_per_row_attribution: avg.has_unique_per_row_attribution,
                            },
                        },
                        Err(err) => ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: err.to_string(),
                        },
                    }
                }
                AggregateOp::Min | AggregateOp::Max | AggregateOp::Median => {
                    if !keys.is_empty() || has_any_limit {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: "order-stat explanation is only supported for ungrouped, unlimited queries".to_owned(),
                        };
                    }
                    let (kind, stat_label) = match measure.op {
                        AggregateOp::Min => (OrderStatKind::Min, "min"),
                        AggregateOp::Max => (OrderStatKind::Max, "max"),
                        _ => (OrderStatKind::Median, "median"),
                    };
                    let Some(Expr::Field {
                        field_id: measure_field,
                        ..
                    }) = measure.expr.as_ref()
                    else {
                        return ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: "order-stat explanation requires a direct field measure"
                                .to_owned(),
                        };
                    };
                    let lf = filter_rows(&left.active_silver_rows, pred);
                    let rf = filter_rows(&right.active_silver_rows, pred);
                    match explain_order_stat_delta(
                        kind,
                        &lf,
                        &rf,
                        grain_refs,
                        measure_field,
                        &mut tracker,
                    ) {
                        Ok(os) => ComparisonMeasureDelta::OrderStat {
                            measure_field: measure_field.clone(),
                            order_stat: ComparisonOrderStatDelta {
                                stat: stat_label.to_owned(),
                                before_value: os.before_value.as_ref().map(fmt_val),
                                after_value: os.after_value.as_ref().map(fmt_val),
                                added_contributors: os.added_contributors,
                                removed_contributors: os.removed_contributors,
                                changed_contributors: os.changed_contributors,
                                has_unique_per_row_attribution: os.has_unique_per_row_attribution,
                            },
                        },
                        Err(err) => ComparisonMeasureDelta::UnsupportedDecomposition {
                            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                            measure: measure.alias.clone(),
                            reason: err.to_string(),
                        },
                    }
                }
                _ => ComparisonMeasureDelta::UnsupportedDecomposition {
                    code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                    measure: measure.alias.clone(),
                    reason: format!(
                        "aggregate operator {:?} lacks a lawful additive decomposition",
                        measure.op
                    ),
                },
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn compute_ungrouped_rank_boundary(
    left: &VerifiedSideState,
    right: &VerifiedSideState,
    grain_refs: &[&str],
    limit_opt: Option<usize>,
) -> ComparisonMeasureDelta {
    if count_limits(&left.inputs.ir.root) != 1 || has_filter_above_limit(&left.inputs.ir.root) {
        return ComparisonMeasureDelta::UnsupportedDecomposition {
            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
            measure: "rank_boundary".to_owned(),
            reason: "ungrouped rank-boundary attribution requires a single top-level LIMIT without post-LIMIT filters".to_owned(),
        };
    }
    let Some(limit) = limit_opt else {
        return ComparisonMeasureDelta::UnsupportedDecomposition {
            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
            measure: "rank_boundary".to_owned(),
            reason: "ungrouped rank-boundary attribution requires a representable LIMIT count"
                .to_owned(),
        };
    };
    let [grain_field] = grain_refs else {
        return ComparisonMeasureDelta::UnsupportedDecomposition {
            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
            measure: "rank_boundary".to_owned(),
            reason: "ungrouped rank-boundary attribution requires a single-field Silver grain"
                .to_owned(),
        };
    };
    let Some(rank_field) = resolve_ungrouped_rank_output_field(&left.inputs.ir.root, grain_field)
    else {
        return ComparisonMeasureDelta::UnsupportedDecomposition {
            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
            measure: "rank_boundary".to_owned(),
            reason: "ungrouped rank-boundary attribution requires the grain key to remain projected in the query output".to_owned(),
        };
    };
    let (Some(before_keys), Some(after_keys)) = (
        extract_rank_keys(&left.active_output_rows, &rank_field),
        extract_rank_keys(&right.active_output_rows, &rank_field),
    ) else {
        return ComparisonMeasureDelta::UnsupportedDecomposition {
            code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
            measure: "rank_boundary".to_owned(),
            reason: format!(
                "ungrouped rank-boundary attribution failed: output rows are missing projected rank field {rank_field:?}"
            ),
        };
    };
    let rb = explain_rank_boundary_delta(&before_keys, &after_keys, limit);
    ComparisonMeasureDelta::RankBoundary {
        rank_boundary: ComparisonRankBoundaryDelta {
            rank_field,
            limit: rb.limit,
            before_top_k: rb.before_ranking,
            after_top_k: rb.after_ranking,
            entrants: rb.entered,
            departures: rb.exited,
            reordered: rb.reordered,
        },
    }
}

#[allow(clippy::too_many_lines)]
fn dispatch_cross_policy(
    left: &VerifiedSideState,
    right: &VerifiedSideState,
    policy: &RecipientVerifyPolicy,
    compat_report: crate::compare::CompatibilityReport,
    mapping: &PolicyComparisonMapping,
    options: CrossPolicyOptions,
) -> ComparisonFacts {
    let contains_counterfactual = left.is_counterfactual || right.is_counterfactual;

    // Enforce the same observation-level authorization boundary as same-policy admission:
    // cross-policy per-grain transitions require `ObservationKind::PerGrainExplanation`.
    if !policy
        .allowed_observations
        .contains(&ObservationKind::PerGrainExplanation)
    {
        let detail = match policy.disclosure_policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => REDACTED_FAILURE_DETAIL.to_owned(),
            DiagnosticDisclosurePolicy::FullInternal => format!(
                "observation {:?} is not permitted for audience {:?}; cross-policy per-grain comparison refused",
                ObservationKind::PerGrainExplanation,
                policy.audience
            ),
        };
        return ComparisonFacts {
            comparison_status: ComparisonStatus::Incompatible,
            is_private: true,
            export_authority_granted: false,
            viewer_executed: false,
            same_policy_reconciled: false,
            contains_counterfactual,
            compatibility: Some(compat_report),
            two_sided_footprint: None,
            same_policy_delta: None,
            cross_policy_delta: None,
            refusals: vec![ComparisonRefusal {
                code: "ACCESS_DENIED".to_owned(),
                side: None,
                dimension: Some("observations".to_owned()),
                detail,
            }],
        };
    }

    let evidence_catalog_differs = left.policy_identity.evidence_catalog_digest
        != right.policy_identity.evidence_catalog_digest;
    if evidence_catalog_differs && !options.allow_catalog_change {
        return ComparisonFacts {
            comparison_status: ComparisonStatus::PolicyMappingRequired,
            is_private: true,
            export_authority_granted: false,
            viewer_executed: false,
            same_policy_reconciled: false,
            contains_counterfactual,
            compatibility: Some(compat_report),
            two_sided_footprint: None,
            same_policy_delta: None,
            cross_policy_delta: None,
            refusals: vec![ComparisonRefusal {
                code: "UNAPPROVED_POLICY_COMPARISON".to_owned(),
                side: None,
                dimension: Some("evidenceCatalogDigest".to_owned()),
                detail: format!(
                    "policy mapping {:?} does not authorize observed evidenceCatalogDigest difference",
                    mapping.mapping_id
                ),
            }],
        };
    }

    let left_grain = extract_relation_grain(left);
    let right_grain = extract_relation_grain(right);
    if left_grain.is_empty() || left_grain != right_grain {
        return ComparisonFacts {
            comparison_status: ComparisonStatus::Incompatible,
            is_private: true,
            export_authority_granted: false,
            viewer_executed: false,
            same_policy_reconciled: false,
            contains_counterfactual,
            compatibility: Some(compat_report),
            two_sided_footprint: None,
            same_policy_delta: None,
            cross_policy_delta: None,
            refusals: vec![ComparisonRefusal {
                code: "INCOMPATIBLE_GRAIN".to_owned(),
                side: None,
                dimension: Some("grain".to_owned()),
                detail: format!(
                    "cross-policy comparison requires matching Silver grain fields: left={left_grain:?}, right={right_grain:?}"
                ),
            }],
        };
    }

    let grain_refs: Vec<&str> = left_grain.iter().map(String::as_str).collect();
    let from_receipt: &DerivationReceipt = &left.baseline_receipt;
    let to_receipt: &DerivationReceipt = &right.baseline_receipt;

    let report = match explain_cross_policy_delta(
        from_receipt,
        &left.active_silver_rows,
        to_receipt,
        &right.active_silver_rows,
        &grain_refs,
        options,
    ) {
        Ok(rep) => rep,
        Err(err) => {
            return ComparisonFacts {
                comparison_status: ComparisonStatus::PolicyMappingRequired,
                is_private: true,
                export_authority_granted: false,
                viewer_executed: false,
                same_policy_reconciled: false,
                contains_counterfactual,
                compatibility: Some(compat_report),
                two_sided_footprint: None,
                same_policy_delta: None,
                cross_policy_delta: None,
                refusals: vec![ComparisonRefusal {
                    code: "CROSS_POLICY_DELTA_FAILED".to_owned(),
                    side: None,
                    dimension: None,
                    detail: err.to_string(),
                }],
            };
        }
    };

    let view = build_cross_policy_view(left, right, mapping, report, evidence_catalog_differs);

    ComparisonFacts {
        comparison_status: ComparisonStatus::CrossPolicyMapped,
        is_private: true,
        export_authority_granted: false,
        viewer_executed: false,
        same_policy_reconciled: false,
        contains_counterfactual,
        compatibility: Some(compat_report),
        two_sided_footprint: None,
        same_policy_delta: None,
        cross_policy_delta: Some(view),
        refusals: Vec::new(),
    }
}

fn build_cross_policy_view(
    left: &VerifiedSideState,
    right: &VerifiedSideState,
    mapping: &PolicyComparisonMapping,
    report: ken_delta::CrossPolicyDeltaReport,
    evidence_catalog_differs: bool,
) -> CrossPolicyComparisonView {
    let mut policy_changes: Vec<CrossPolicyChangeRecord> = report
        .policy_changes
        .iter()
        .map(|c| CrossPolicyChangeRecord {
            dimension: c.dimension.field_name().to_owned(),
            category: c.category.tag().to_owned(),
            from: c.from.clone(),
            to: c.to.clone(),
        })
        .collect();
    if evidence_catalog_differs {
        policy_changes.push(CrossPolicyChangeRecord {
            dimension: "evidenceCatalogDigest".to_owned(),
            category: AttributionCategory::DefinitionChange.tag().to_owned(),
            from: left.policy_identity.evidence_catalog_digest.clone(),
            to: right.policy_identity.evidence_catalog_digest.clone(),
        });
    }

    let transitions: Vec<CrossPolicyTransitionView> = report
        .transitions
        .iter()
        .map(|t| {
            let mut cats: BTreeSet<AttributionCategory> = t.attributions.iter().copied().collect();
            if evidence_catalog_differs && t.kind != TransitionKind::ChangedEvidenceOnly {
                cats.insert(AttributionCategory::DefinitionChange);
            }
            CrossPolicyTransitionView {
                grain_key: t.grain_key.clone(),
                kind: transition_kind_tag(t.kind).to_owned(),
                changed_fields: t.changed_fields.clone(),
                attributions: cats.into_iter().map(|a| a.tag().to_owned()).collect(),
                before_evidence: t.before_evidence.clone(),
                after_evidence: t.after_evidence.clone(),
            }
        })
        .collect();

    let mut active_categories: BTreeSet<AttributionCategory> =
        report.attributions.iter().copied().collect();
    if evidence_catalog_differs {
        active_categories.insert(AttributionCategory::DefinitionChange);
    }
    let attributions: Vec<String> = active_categories
        .into_iter()
        .map(|a| a.tag().to_owned())
        .collect();

    let has_definition_change = report.has_definition_change || evidence_catalog_differs;
    let is_zero_delta = report.is_zero_delta
        && !evidence_catalog_differs
        && left.scenario_digest == right.scenario_digest;

    let delta_digest = compute_cross_policy_comparison_delta_digest(
        &report.delta_digest,
        left.scenario_digest.as_deref(),
        right.scenario_digest.as_deref(),
        &attributions,
        &policy_changes,
        &transitions,
    );

    CrossPolicyComparisonView {
        version: report.version,
        mapping_id: mapping.mapping_id.clone(),
        rationale: mapping.rationale.clone(),
        delta_digest,
        left_policy_identity: left.policy_identity.clone(),
        right_policy_identity: right.policy_identity.clone(),
        is_zero_delta,
        has_observation_delta: report.has_observation_delta,
        has_definition_change,
        has_numeric_profile_change: report.has_numeric_profile_change,
        has_execution_profile_change: report.has_execution_profile_change,
        has_scope_change: report.has_scope_change,
        attributions,
        policy_changes,
        transitions,
    }
}

fn compute_cross_policy_comparison_delta_digest(
    base_delta_digest: &str,
    left_scenario_digest: Option<&str>,
    right_scenario_digest: Option<&str>,
    attributions: &[String],
    policy_changes: &[CrossPolicyChangeRecord],
    transitions: &[CrossPolicyTransitionView],
) -> String {
    let payload = json!({
        "version": CROSS_POLICY_DELTA_DOMAIN,
        "baseDeltaDigest": base_delta_digest,
        "leftScenarioDigest": left_scenario_digest,
        "rightScenarioDigest": right_scenario_digest,
        "attributions": attributions,
        "policyChanges": policy_changes,
        "transitions": transitions,
    });
    domain_digest_hex(CROSS_POLICY_DELTA_DOMAIN, &payload).unwrap_or_default()
}

fn encode_additive_report(
    rep: &AdditiveDeltaReport,
    grain_evidence_map: &BTreeMap<&str, (&[String], &[String])>,
) -> (
    Vec<ComparisonContribution>,
    Vec<ComparisonGroupReconciliation>,
) {
    let contributions = rep
        .contributions
        .iter()
        .map(|c| {
            let (before_evidence, after_evidence) =
                match grain_evidence_map.get(c.grain_key.as_str()) {
                    Some((b, a)) => ((*b).to_vec(), (*a).to_vec()),
                    None => (Vec::new(), c.evidence_refs.clone()),
                };
            ComparisonContribution {
                grain_key: c.grain_key.clone(),
                group_key: c.group_key.clone(),
                kind: contribution_kind_tag(c.kind).to_owned(),
                reason: contribution_reason_tag(c.reason).to_owned(),
                delta: c.delta.to_canonical_string(),
                before_evidence,
                after_evidence,
            }
        })
        .collect();

    let groups = rep
        .group_reconciliations
        .iter()
        .map(|g| ComparisonGroupReconciliation {
            group_key: g.group_key.clone(),
            before_total: g
                .before_total
                .as_ref()
                .map(ExactBigInt::to_canonical_string),
            after_total: g.after_total.as_ref().map(ExactBigInt::to_canonical_string),
            expected_delta: g.expected_delta.to_canonical_string(),
            sum_of_contributions: g.sum_of_contributions.to_canonical_string(),
            reconciled: g.reconciled,
        })
        .collect();

    (contributions, groups)
}

fn compute_comparison_delta_digest(
    silver_delta_digest: &str,
    left_scenario_digest: Option<&str>,
    right_scenario_digest: Option<&str>,
    transitions: &[ComparisonSilverTransition],
    measure_delta: &ComparisonMeasureDelta,
) -> String {
    let payload = json!({
        "version": COMPARISON_DELTA_DOMAIN,
        "silverDeltaDigest": silver_delta_digest,
        "leftScenarioDigest": left_scenario_digest,
        "rightScenarioDigest": right_scenario_digest,
        "transitions": transitions,
        "measureDelta": measure_delta,
    });
    domain_digest_hex(COMPARISON_DELTA_DOMAIN, &payload).unwrap_or_default()
}

fn filter_rows(rows: &[Row], pred: impl Fn(&Row) -> bool) -> Vec<Row> {
    rows.iter().filter(|r| pred(r)).cloned().collect()
}

fn extract_rank_keys(rows: &[Row], rank_field: &str) -> Option<Vec<String>> {
    rows.iter()
        .map(|r| r.fields.get(rank_field).map(fmt_val))
        .collect()
}

/// Resolves the output column name carrying the single group key produced by
/// [`QueryNode::Group`], tracking `GroupKey.alias` (or input `field_id` if empty)
/// through any enclosing [`QueryNode::Project`] nodes above `Group`.
///
/// Returns `None` if no single-field `Group` exists or if any enclosing `Project`
/// drops or transforms the group key instead of directly projecting it.
fn resolve_group_rank_output_field(node: &QueryNode) -> Option<String> {
    match node {
        QueryNode::Scan { .. } => None,
        QueryNode::Group { keys, .. } => match keys.as_slice() {
            [only] => match &only.expr {
                Expr::Field { field_id, .. } => {
                    if only.alias.is_empty() {
                        Some(field_id.clone())
                    } else {
                        Some(only.alias.clone())
                    }
                }
                _ => None,
            },
            _ => None,
        },
        QueryNode::Filter { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => resolve_group_rank_output_field(input),
        QueryNode::Project { input, fields } => {
            let incoming = resolve_group_rank_output_field(input)?;
            fields.iter().find_map(|f| match &f.expr {
                Expr::Field { field_id, .. } if field_id == &incoming => Some(f.alias.clone()),
                _ => None,
            })
        }
    }
}

/// Resolves the output column name carrying `grain_field` from [`QueryNode::Scan`]
/// upward through any enclosing [`QueryNode::Project`] nodes in an ungrouped query.
///
/// Returns `None` if any `Project` drops or transforms `grain_field` instead of directly
/// projecting it, or if a `Group` node is encountered.
fn resolve_ungrouped_rank_output_field(node: &QueryNode, grain_field: &str) -> Option<String> {
    match node {
        QueryNode::Scan { .. } => Some(grain_field.to_owned()),
        QueryNode::Filter { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => resolve_ungrouped_rank_output_field(input, grain_field),
        QueryNode::Project { input, fields } => {
            let incoming = resolve_ungrouped_rank_output_field(input, grain_field)?;
            fields.iter().find_map(|f| match &f.expr {
                Expr::Field { field_id, .. } if field_id == &incoming => Some(f.alias.clone()),
                _ => None,
            })
        }
        QueryNode::Group { .. } => None,
    }
}

fn count_limits(node: &QueryNode) -> usize {
    match node {
        QueryNode::Limit { input, .. } => 1 + count_limits(input),
        QueryNode::Filter { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Group { input, .. } => count_limits(input),
        QueryNode::Scan { .. } => 0,
    }
}

fn has_filter_above_limit(node: &QueryNode) -> bool {
    match node {
        QueryNode::Filter { input, .. } => tree_contains_any_limit(input),
        QueryNode::Project { input, .. } | QueryNode::Sort { input, .. } => {
            has_filter_above_limit(input)
        }
        QueryNode::Limit { .. } | QueryNode::Group { .. } | QueryNode::Scan { .. } => false,
    }
}

fn extract_top_limit(node: &QueryNode) -> Option<usize> {
    match node {
        QueryNode::Limit { count, .. } => usize::try_from(*count).ok(),
        QueryNode::Project { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Filter { input, .. } => extract_top_limit(input),
        QueryNode::Scan { .. } | QueryNode::Group { .. } => None,
    }
}

fn tree_contains_any_limit(node: &QueryNode) -> bool {
    match node {
        QueryNode::Limit { .. } => true,
        QueryNode::Project { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Filter { input, .. }
        | QueryNode::Group { input, .. } => tree_contains_any_limit(input),
        QueryNode::Scan { .. } => false,
    }
}

fn find_group_node(
    node: &QueryNode,
) -> Option<(&[ken_compiler::GroupKey], &[ken_compiler::Measure])> {
    match node {
        QueryNode::Group { keys, measures, .. } => Some((keys.as_slice(), measures.as_slice())),
        QueryNode::Filter { input, .. }
        | QueryNode::Project { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. } => find_group_node(input),
        QueryNode::Scan { .. } => None,
    }
}

const fn transition_kind_tag(kind: TransitionKind) -> &'static str {
    match kind {
        TransitionKind::AbsentToPresent => "absent_to_present",
        TransitionKind::PresentToAbsent => "present_to_absent",
        TransitionKind::ChangedValue => "changed_value",
        TransitionKind::ChangedEvidenceOnly => "changed_evidence_only",
    }
}

const fn contribution_kind_tag(kind: ContributionKind) -> &'static str {
    match kind {
        ContributionKind::Credit => "credit",
        ContributionKind::Debit => "debit",
        ContributionKind::EvidenceOnly => "evidence_only",
    }
}

const fn contribution_reason_tag(reason: ContributionReason) -> &'static str {
    match reason {
        ContributionReason::NewArrival => "new_arrival",
        ContributionReason::Removed => "removed",
        ContributionReason::WhereEntered => "where_entered",
        ContributionReason::WhereExited => "where_exited",
        ContributionReason::GroupMoveDebit => "group_move_debit",
        ContributionReason::GroupMoveCredit => "group_move_credit",
        ContributionReason::ValueCorrectedDebit => "value_corrected_debit",
        ContributionReason::ValueCorrectedCredit => "value_corrected_credit",
        ContributionReason::EvidenceChanged => "evidence_changed",
    }
}

fn fmt_val(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::String(s) => s.clone(),
        Value::ExactInt(i) => i.to_canonical_string(),
        Value::ExactRational(r) => format!("{}/{}", r.num_string(), r.den_string()),
        Value::Binary64Finite(f) => f.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ken_compiler::{
        GroupKey, Layer, Measure, NullsOrder, ProjectedField, RelationRef, SemanticType,
        SortDirection, SortKey,
    };

    fn base_group_node(group_alias: &str) -> QueryNode {
        QueryNode::Group {
            input: Box::new(QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "metrics".to_owned(),
                    schema_digest: None,
                },
            }),
            keys: vec![GroupKey {
                alias: group_alias.to_owned(),
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![Measure {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        }
    }

    #[test]
    fn non_reconciled_measure_delta_never_maps_to_reconciled_status() {
        let cases = [
            ComparisonMeasureDelta::AdditiveSum {
                group_field: "group".to_owned(),
                measure_field: "value".to_owned(),
                all_reconciled: false,
                contributions: vec![],
                group_reconciliations: vec![],
            },
            ComparisonMeasureDelta::AdditiveCount {
                group_field: "group".to_owned(),
                all_reconciled: false,
                contributions: vec![],
                group_reconciliations: vec![],
            },
            ComparisonMeasureDelta::AdditiveWithRankBoundary {
                group_field: "group".to_owned(),
                measure_field: "value".to_owned(),
                all_reconciled: false,
                contributions: vec![],
                group_reconciliations: vec![],
                rank_boundary: ComparisonRankBoundaryDelta {
                    rank_field: "grp".to_owned(),
                    limit: 1,
                    before_top_k: vec!["g2".to_owned()],
                    after_top_k: vec!["g1".to_owned()],
                    entrants: vec!["g1".to_owned()],
                    departures: vec!["g2".to_owned()],
                    reordered: vec![],
                },
            },
            ComparisonMeasureDelta::UnsupportedDecomposition {
                code: CODE_DECOMPOSITION_UNSUPPORTED.to_owned(),
                measure: "total".to_owned(),
                reason: "dropped".to_owned(),
            },
        ];

        for delta in cases {
            let (reconciled, status) = same_policy_reconciliation_status(&delta);
            assert!(!reconciled);
            assert_eq!(status, ComparisonStatus::UnsupportedDecomposition);
            assert_eq!(reconciled, status == ComparisonStatus::Reconciled);
        }

        let reconciled_sum = ComparisonMeasureDelta::AdditiveSum {
            group_field: "group".to_owned(),
            measure_field: "value".to_owned(),
            all_reconciled: true,
            contributions: vec![],
            group_reconciliations: vec![],
        };
        assert_eq!(
            same_policy_reconciliation_status(&reconciled_sum),
            (true, ComparisonStatus::Reconciled)
        );
    }

    #[test]
    fn resolve_group_rank_output_field_tracks_group_and_project_aliases_and_fails_on_drop() {
        // 1. Direct GroupKey alias without outer Project.
        let direct = QueryNode::Limit {
            count: 1,
            input: Box::new(base_group_node("grp")),
        };
        assert_eq!(
            resolve_group_rank_output_field(&direct).as_deref(),
            Some("grp")
        );

        // 2. Empty GroupKey alias falls back to input field_id.
        let empty_alias = base_group_node("");
        assert_eq!(
            resolve_group_rank_output_field(&empty_alias).as_deref(),
            Some("group")
        );

        // 3. Chained GroupKey alias -> inner Project -> Sort -> Limit -> outer Project.
        let chained = QueryNode::Project {
            fields: vec![
                ProjectedField {
                    alias: "final_grp".to_owned(),
                    expr: Expr::Field {
                        field_id: "mid_grp".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedField {
                    alias: "total".to_owned(),
                    expr: Expr::Field {
                        field_id: "total".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                },
            ],
            input: Box::new(QueryNode::Limit {
                count: 1,
                input: Box::new(QueryNode::Sort {
                    keys: vec![SortKey {
                        expr: Expr::Field {
                            field_id: "total".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    }],
                    input: Box::new(QueryNode::Project {
                        fields: vec![
                            ProjectedField {
                                alias: "mid_grp".to_owned(),
                                expr: Expr::Field {
                                    field_id: "g_in".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedField {
                                alias: "total".to_owned(),
                                expr: Expr::AggregateRef {
                                    alias: "total".to_owned(),
                                    agg: AggregateOp::Sum,
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                        input: Box::new(base_group_node("g_in")),
                    }),
                }),
            }),
        };
        assert_eq!(
            resolve_group_rank_output_field(&chained).as_deref(),
            Some("final_grp")
        );

        // 4. Outer Project drops group key -> None.
        let dropped = QueryNode::Project {
            fields: vec![ProjectedField {
                alias: "total".to_owned(),
                expr: Expr::Field {
                    field_id: "total".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
                semantic_type: SemanticType::ExactInt,
            }],
            input: Box::new(base_group_node("group")),
        };
        assert_eq!(resolve_group_rank_output_field(&dropped), None);
    }

    #[test]
    fn extract_rank_keys_fails_closed_when_any_row_lacks_rank_field() {
        assert_eq!(extract_rank_keys(&[], "grp"), Some(vec![]));

        let row_with_grp = Row::new(BTreeMap::from([(
            "grp".to_owned(),
            Value::String("g1".to_owned()),
        )]));
        let row_without_grp = Row::new(BTreeMap::from([(
            "total".to_owned(),
            Value::String("10".to_owned()),
        )]));

        assert_eq!(
            extract_rank_keys(std::slice::from_ref(&row_with_grp), "grp"),
            Some(vec!["g1".to_owned()])
        );
        assert_eq!(
            extract_rank_keys(&[row_with_grp, row_without_grp], "grp"),
            None
        );
    }

    #[test]
    fn resolve_ungrouped_rank_output_field_tracks_aliases_and_fails_on_drop() {
        let scan = QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: "metrics".to_owned(),
                schema_digest: None,
            },
        };
        let direct = QueryNode::Limit {
            count: 2,
            input: Box::new(scan.clone()),
        };
        assert_eq!(
            resolve_ungrouped_rank_output_field(&direct, "fact_id").as_deref(),
            Some("fact_id")
        );
        assert_eq!(count_limits(&direct), 1);
        assert!(!has_filter_above_limit(&direct));

        let aliased = QueryNode::Project {
            fields: vec![ProjectedField {
                alias: "outer_id".to_owned(),
                expr: Expr::Field {
                    field_id: "row_id".to_owned(),
                    semantic_type: SemanticType::String,
                },
                semantic_type: SemanticType::String,
            }],
            input: Box::new(QueryNode::Limit {
                count: 2,
                input: Box::new(QueryNode::Project {
                    fields: vec![ProjectedField {
                        alias: "row_id".to_owned(),
                        expr: Expr::Field {
                            field_id: "fact_id".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                    input: Box::new(scan.clone()),
                }),
            }),
        };
        assert_eq!(
            resolve_ungrouped_rank_output_field(&aliased, "fact_id").as_deref(),
            Some("outer_id")
        );

        let dropped = QueryNode::Project {
            fields: vec![ProjectedField {
                alias: "value".to_owned(),
                expr: Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
                semantic_type: SemanticType::ExactInt,
            }],
            input: Box::new(QueryNode::Limit {
                count: 2,
                input: Box::new(scan),
            }),
        };
        assert_eq!(
            resolve_ungrouped_rank_output_field(&dropped, "fact_id"),
            None
        );

        let filtered_above_limit = QueryNode::Filter {
            predicate: Expr::Literal {
                value: ken_compiler::LiteralValue::Bool(true),
            },
            input: Box::new(direct),
        };
        assert!(has_filter_above_limit(&filtered_above_limit));
    }

    #[test]
    fn cross_policy_delta_digest_binds_both_scenario_digests_and_evidence_catalog_changes() {
        let base = "a".repeat(64);
        let s1 = "1".repeat(64);
        let s2 = "2".repeat(64);
        let d_left_1 =
            compute_cross_policy_comparison_delta_digest(&base, Some(&s1), None, &[], &[], &[]);
        let d_left_2 =
            compute_cross_policy_comparison_delta_digest(&base, Some(&s2), None, &[], &[], &[]);
        let d_right_1 =
            compute_cross_policy_comparison_delta_digest(&base, None, Some(&s1), &[], &[], &[]);
        assert_ne!(d_left_1, d_left_2);
        assert_ne!(d_left_1, d_right_1);

        let ev_change = CrossPolicyChangeRecord {
            dimension: "evidenceCatalogDigest".to_owned(),
            category: "definition_change".to_owned(),
            from: "3".repeat(64),
            to: "4".repeat(64),
        };
        let d_no_ev =
            compute_cross_policy_comparison_delta_digest(&base, None, None, &[], &[], &[]);
        let d_with_ev = compute_cross_policy_comparison_delta_digest(
            &base,
            None,
            None,
            &["definition_change".to_owned()],
            &[ev_change],
            &[],
        );
        assert_ne!(d_no_ev, d_with_ev);
    }
}
