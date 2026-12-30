//! Independent post-evaluation commitment comparator (Stage D) and separate
//! historical coverage verifier (Stage E) (`RFC 13` §4, `PR05`, `T09`).
//!
//! Runs strictly AFTER [`crate::verify::evaluator::evaluate_isolated`] finishes,
//! reading expected commitments (`ExpectedResult`, `ExpectedLineage`,
//! `ExpectedExplanation`, `BaselineReceipt`, `BranchReceipt`, `CoverageDecision`,
//! and historical `TrustSnapshot`) only for independent verification.

use std::collections::BTreeSet;

use ken_bundle::{
    BundleKindV2, BundleLimitsV2, BundleRoleV2, EntryResolutionV2, PortableBundleV2,
    parse_manifest_v2_bytes,
};
use ken_canon::decode_strict_json;
use ken_compiler::containment::{CoverageSolverConfig, ProofBudget};
use ken_compiler::domain::DomainBudget;
use ken_compiler::evidence::{
    CoverageDecision, CoverageDecisionStatus, EvidenceLimits, ObservationKind, decision_digest_hex,
    decode_coverage_decision_json,
};
use ken_compiler::footprint::FootprintLimits;
use ken_compiler::operations::{
    OperationAdmissionOutcome, OperationAdmissionRequest, OperationEvidenceBundle,
    OperationFootprintVariant, admit_operation,
};
use ken_compiler::trust::{
    decode_trust_snapshot_json, trust_snapshot_digest_hex, validate_trust_snapshot,
};
use ken_delta::{
    BranchAttributionRequest, BranchDeltaExplanation, BranchDeltaStatus, BranchDeltaStrategy,
    BranchMeasureAttribution, BranchReceipt, BranchReceiptMetadata, BranchVerificationInputs,
    CanonicalOrderStatKind, OrderStatKind, attribute_executed_branch,
    compute_branch_delta_digest_hex, decode_branch_delta_json, decode_branch_lineage_json,
    decode_branch_receipt_json, verify_branch_delta_explanation, verify_branch_lineage,
    verify_branch_receipt_against_artifacts,
};
use ken_exec::{DerivationReceipt, Row, verify_replayed_baseline};
use ken_numeric::{KEN_BINARY64_PROFILE_ID, NumericProfile};

use crate::verify::evaluator::{
    EvaluatedBranchOutput, EvaluatedInputs, IsolatedEvaluationOutput, authorized_inventory_records,
    build_checked_authorization, build_offline_verifier, build_source_rehearsal_variant,
    field_types_from_catalog,
};
use crate::verify::predicate::{
    eval_silver_predicates, extract_silver_where_predicates, validate_and_check_silver_predicates,
};
use crate::verify::wire::decode_expected_result_json_for_profile;
use crate::verify::{
    HistoricalTrustFacts, HistoricalTrustMode, HistoricalTrustStatus, RecipientVerifyPolicy,
    ReplayFacts, SectionStatus, VerificationFailure, redact_failures_for_policy,
};

/// Decoded state of an optional embedded `BundleRoleV2::CoverageDecision` entry.
enum EmbeddedCoverageDecision {
    /// No `CoverageDecision` entry was embedded in the bundle.
    Absent,
    /// Embedded `CoverageDecision` decoded strictly and carried `Status::Established`.
    Valid {
        /// Parsed coverage decision payload.
        decision: Box<CoverageDecision>,
        /// Independently computed canonical `ken.coverage-decision/v1` digest.
        digest: String,
    },
    /// Embedded `CoverageDecision` failed UTF-8/JSON/schema decoding or was not `Established`.
    Invalid {
        /// Stable machine-readable failure code.
        code: &'static str,
        /// Actionable diagnostic detail.
        detail: String,
        /// Optional computed digest when schema decoded cleanly with a non-`Established` status.
        digest: Option<String>,
    },
}

fn inspect_embedded_coverage_decision(bundle: &PortableBundleV2) -> EmbeddedCoverageDecision {
    let Some(bytes) = embedded_singleton_bytes(bundle, BundleRoleV2::CoverageDecision) else {
        return EmbeddedCoverageDecision::Absent;
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return EmbeddedCoverageDecision::Invalid {
            code: "INVALID_COVERAGE_DECISION",
            detail: "coverageDecision entry is not valid UTF-8".to_owned(),
            digest: None,
        };
    };
    let dec = match decode_coverage_decision_json(text) {
        Ok(d) => d,
        Err(err) => {
            return EmbeddedCoverageDecision::Invalid {
                code: "INVALID_COVERAGE_DECISION",
                detail: err.to_string(),
                digest: None,
            };
        }
    };
    let digest = match decision_digest_hex(&dec) {
        Ok(d) => d,
        Err(err) => {
            return EmbeddedCoverageDecision::Invalid {
                code: "INVALID_COVERAGE_DECISION",
                detail: err.to_string(),
                digest: None,
            };
        }
    };
    if dec.status != CoverageDecisionStatus::Established {
        return EmbeddedCoverageDecision::Invalid {
            code: "COVERAGE_DECISION_NOT_ESTABLISHED",
            detail: "embedded coverageDecision status is not Established".to_owned(),
            digest: Some(digest),
        };
    }
    EmbeddedCoverageDecision::Valid {
        decision: Box::new(dec),
        digest,
    }
}

/// Runs Stage E (separate historical coverage check) and Stage D (independent comparison
/// of expected results, lineage, receipts, and explanations) against `eval`.
#[must_use]
pub fn compare_and_verify_historical(
    bundle: &PortableBundleV2,
    eval: &IsolatedEvaluationOutput,
    policy: &RecipientVerifyPolicy,
    bundle_limits: BundleLimitsV2,
) -> (ReplayFacts, HistoricalTrustFacts) {
    let (mut replay, mut historical) =
        compare_and_verify_historical_inner(bundle, eval, policy, bundle_limits);
    redact_failures_for_policy(policy.disclosure_policy, &mut replay.failures);
    redact_failures_for_policy(policy.disclosure_policy, &mut historical.failures);
    (replay, historical)
}

fn compare_and_verify_historical_inner(
    bundle: &PortableBundleV2,
    eval: &IsolatedEvaluationOutput,
    policy: &RecipientVerifyPolicy,
    bundle_limits: BundleLimitsV2,
) -> (ReplayFacts, HistoricalTrustFacts) {
    let embedded_decision = inspect_embedded_coverage_decision(bundle);
    let historical = verify_historical_trust(bundle, eval, &embedded_decision, policy);

    if eval.coverage_facts.status != SectionStatus::Verified {
        return (skipped_replay_facts(), historical);
    }

    if let Some(err) = &eval.replay_failure {
        return (
            ReplayFacts {
                status: SectionStatus::Failed,
                replayed_result_digest: eval.replayed_baseline_result_digest.clone(),
                claimed_result_digest: None,
                replayed_lineage_digest: eval.replayed_baseline_lineage_digest.clone(),
                claimed_lineage_digest: None,
                replayed_row_count: None,
                baseline_derivation_digest: eval
                    .replayed_baseline_receipt
                    .as_ref()
                    .map(|r| r.derivation_digest.clone()),
                branch_scenario_digest: None,
                branch_trace_digest: None,
                branch_receipt_digest: None,
                explanation_digest: None,
                branch_delta_status: None,
                branch_receipt_decision_verified: None,
                failures: vec![err.clone()],
            },
            historical,
        );
    }

    let Some(inputs) = eval.inputs.as_ref() else {
        return (skipped_replay_facts(), historical);
    };

    let replay = match bundle.manifest.kind {
        BundleKindV2::Baseline => compare_baseline_commitments(bundle, eval, inputs, policy),
        BundleKindV2::Branch => compare_branch_commitments(
            bundle,
            eval,
            inputs,
            &embedded_decision,
            &historical,
            policy,
            bundle_limits,
        ),
    };

    (replay, historical)
}

fn skipped_replay_facts() -> ReplayFacts {
    ReplayFacts {
        status: SectionStatus::Skipped,
        replayed_result_digest: None,
        claimed_result_digest: None,
        replayed_lineage_digest: None,
        claimed_lineage_digest: None,
        replayed_row_count: None,
        baseline_derivation_digest: None,
        branch_scenario_digest: None,
        branch_trace_digest: None,
        branch_receipt_digest: None,
        explanation_digest: None,
        branch_delta_status: None,
        branch_receipt_decision_verified: None,
        failures: Vec::new(),
    }
}

fn embedded_singleton_bytes(bundle: &PortableBundleV2, role: BundleRoleV2) -> Option<&[u8]> {
    match bundle.resolve_singleton_role(role)? {
        EntryResolutionV2::Embedded { bytes, .. } => Some(bytes),
        EntryResolutionV2::External { .. } => None,
    }
}

fn compare_baseline_commitments(
    bundle: &PortableBundleV2,
    eval: &IsolatedEvaluationOutput,
    inputs: &EvaluatedInputs,
    policy: &RecipientVerifyPolicy,
) -> ReplayFacts {
    let mut failures = Vec::new();
    let replayed_rows = &eval.replayed_baseline_rows;
    let replayed_result_digest = eval.replayed_baseline_result_digest.clone();
    let replayed_lineage_digest = eval.replayed_baseline_lineage_digest.clone();
    let numeric_profile = numeric_profile_for_ir(&inputs.ir.numeric_profile);

    let claimed_result_digest = compare_expected_result(
        bundle,
        replayed_rows,
        replayed_result_digest.as_deref(),
        numeric_profile,
        policy,
        &mut failures,
    );
    let claimed_lineage_digest = compare_expected_lineage(
        bundle,
        eval.replayed_baseline_lineage.as_ref(),
        replayed_lineage_digest.as_deref(),
        &mut failures,
    );

    ReplayFacts {
        status: if failures.is_empty() {
            SectionStatus::Verified
        } else {
            SectionStatus::Failed
        },
        replayed_result_digest,
        claimed_result_digest,
        replayed_lineage_digest,
        claimed_lineage_digest,
        replayed_row_count: Some(replayed_rows.len()),
        baseline_derivation_digest: eval
            .replayed_baseline_receipt
            .as_ref()
            .map(|r| r.derivation_digest.clone()),
        branch_scenario_digest: None,
        branch_trace_digest: None,
        branch_receipt_digest: None,
        explanation_digest: None,
        branch_delta_status: None,
        branch_receipt_decision_verified: None,
        failures,
    }
}

#[allow(clippy::too_many_lines)]
fn compare_branch_commitments(
    bundle: &PortableBundleV2,
    eval: &IsolatedEvaluationOutput,
    inputs: &EvaluatedInputs,
    embedded_decision: &EmbeddedCoverageDecision,
    historical: &HistoricalTrustFacts,
    policy: &RecipientVerifyPolicy,
    bundle_limits: BundleLimitsV2,
) -> ReplayFacts {
    let mut failures = Vec::new();
    let Some(branch_out) = eval.branch.as_ref() else {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "MISSING_BRANCH_REPLAY".to_owned(),
            detail: "branch replay did not produce output".to_owned(),
        });
        return ReplayFacts {
            status: SectionStatus::Failed,
            replayed_result_digest: None,
            claimed_result_digest: None,
            replayed_lineage_digest: None,
            claimed_lineage_digest: None,
            replayed_row_count: None,
            baseline_derivation_digest: eval
                .replayed_baseline_receipt
                .as_ref()
                .map(|r| r.derivation_digest.clone()),
            branch_scenario_digest: None,
            branch_trace_digest: None,
            branch_receipt_digest: None,
            explanation_digest: None,
            branch_delta_status: None,
            branch_receipt_decision_verified: None,
            failures,
        };
    };

    let replayed_rows = &branch_out.executed.branch_rows;
    let replayed_result_digest = Some(branch_out.result_digest.clone());
    let replayed_lineage_digest = Some(branch_out.lineage_digest.clone());

    let numeric_profile = numeric_profile_for_ir(&inputs.ir.numeric_profile);
    let claimed_result_digest = compare_expected_result(
        bundle,
        replayed_rows,
        Some(&branch_out.result_digest),
        numeric_profile,
        policy,
        &mut failures,
    );
    let claimed_lineage_digest = compare_expected_lineage(
        bundle,
        Some(&branch_out.lineage),
        Some(&branch_out.lineage_digest),
        &mut failures,
    );

    // Verify claimed BaselineReceipt independently against replayed baseline rows.
    let verified_baseline_receipt = verify_claimed_baseline_receipt(
        bundle,
        inputs,
        &eval.replayed_baseline_rows,
        &mut failures,
    );

    // Verify ParentManifest digest when embedded.
    let expected_parent_digest = bundle
        .manifest
        .parent
        .as_ref()
        .map(|p| p.parent_artifact_digest.as_str())
        .unwrap_or_default();
    if let Some(parent_manifest_bytes) =
        embedded_singleton_bytes(bundle, BundleRoleV2::ParentManifest)
    {
        match parse_manifest_v2_bytes(parent_manifest_bytes, bundle_limits) {
            Ok(parent_manifest) => {
                if parent_manifest.artifact_digest != expected_parent_digest {
                    failures.push(VerificationFailure {
                        section: "replay".to_owned(),
                        code: "PARENT_MANIFEST_MISMATCH".to_owned(),
                        detail: format!(
                            "embedded parentManifest digest {} disagreed with parentArtifactDigest {expected_parent_digest}",
                            parent_manifest.artifact_digest
                        ),
                    });
                }
            }
            Err(err) => {
                failures.push(VerificationFailure {
                    section: "replay".to_owned(),
                    code: "INVALID_PARENT_MANIFEST".to_owned(),
                    detail: err.to_string(),
                });
            }
        }
    }

    // Decode and verify claimed ExpectedExplanation independently by recomputing attribution.
    let (claimed_explanation, explanation_digest) = compare_expected_explanation(
        bundle,
        inputs,
        eval,
        branch_out,
        expected_parent_digest,
        policy,
        &mut failures,
    );

    // Decode and verify claimed BranchReceipt against ALL independently recomputed artifacts.
    let (
        branch_scenario_digest,
        branch_receipt_digest,
        branch_delta_status,
        branch_receipt_decision_verified,
    ) = verify_claimed_branch_receipt(
        bundle,
        inputs,
        eval,
        branch_out,
        verified_baseline_receipt.as_ref(),
        claimed_explanation.as_ref(),
        embedded_decision,
        historical,
        expected_parent_digest,
        &mut failures,
    );

    ReplayFacts {
        status: if failures.is_empty() {
            SectionStatus::Verified
        } else {
            SectionStatus::Failed
        },
        replayed_result_digest,
        claimed_result_digest,
        replayed_lineage_digest,
        claimed_lineage_digest,
        replayed_row_count: Some(replayed_rows.len()),
        baseline_derivation_digest: eval
            .replayed_baseline_receipt
            .as_ref()
            .map(|r| r.derivation_digest.clone()),
        branch_scenario_digest,
        branch_trace_digest: Some(branch_out.trace_digest.clone()),
        branch_receipt_digest,
        explanation_digest,
        branch_delta_status,
        branch_receipt_decision_verified,
        failures,
    }
}

fn numeric_profile_for_ir(profile_id: &str) -> NumericProfile {
    if profile_id == KEN_BINARY64_PROFILE_ID {
        NumericProfile::Binary64FiniteV1
    } else {
        NumericProfile::ExactV1
    }
}

fn compare_expected_result(
    bundle: &PortableBundleV2,
    replayed_rows: &[Row],
    replayed_digest: Option<&str>,
    numeric_profile: NumericProfile,
    policy: &RecipientVerifyPolicy,
    failures: &mut Vec<VerificationFailure>,
) -> Option<String> {
    let Some(bytes) = embedded_singleton_bytes(bundle, BundleRoleV2::ExpectedResult) else {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "MISSING_EXPECTED_RESULT".to_owned(),
            detail: "missing embedded expectedResult entry".to_owned(),
        });
        return None;
    };
    let (claimed, claimed_rows, recomputed_claimed_digest) =
        match decode_expected_result_json_for_profile(bytes, numeric_profile, policy.exact_budget) {
            Ok(v) => v,
            Err(detail) => {
                failures.push(VerificationFailure {
                    section: "replay".to_owned(),
                    code: "INVALID_EXPECTED_RESULT".to_owned(),
                    detail,
                });
                return None;
            }
        };

    // Never trust viewer-supplied resultDigest: verify internal consistency first.
    if claimed.result_digest != recomputed_claimed_digest {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "EXPECTED_RESULT_DIGEST_FORGED".to_owned(),
            detail: format!(
                "claimed expectedResult.resultDigest {} disagreed with canonical digest {} of its rows",
                claimed.result_digest, recomputed_claimed_digest
            ),
        });
    }

    if Some(recomputed_claimed_digest.as_str()) != replayed_digest || claimed_rows != replayed_rows
    {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "EXPECTED_RESULT_MISMATCH".to_owned(),
            detail: format!(
                "independently replayed result ({:?}, {} rows) disagreed with claimed expectedResult ({}, {} rows)",
                replayed_digest,
                replayed_rows.len(),
                recomputed_claimed_digest,
                claimed_rows.len()
            ),
        });
    }

    Some(claimed.result_digest)
}

fn compare_expected_lineage(
    bundle: &PortableBundleV2,
    replayed_lineage: Option<&ken_delta::BranchLineageRecord>,
    replayed_lineage_digest: Option<&str>,
    failures: &mut Vec<VerificationFailure>,
) -> Option<String> {
    let Some(bytes) = embedded_singleton_bytes(bundle, BundleRoleV2::ExpectedLineage) else {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "MISSING_EXPECTED_LINEAGE".to_owned(),
            detail: "missing embedded expectedLineage entry".to_owned(),
        });
        return None;
    };
    let claimed = match decode_branch_lineage_json(bytes) {
        Ok(v) => v,
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "INVALID_EXPECTED_LINEAGE".to_owned(),
                detail: err.to_string(),
            });
            return None;
        }
    };
    let claimed_digest = match verify_branch_lineage(&claimed) {
        Ok(d) => d,
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "INVALID_EXPECTED_LINEAGE".to_owned(),
                detail: err.to_string(),
            });
            return None;
        }
    };

    if Some(claimed_digest.as_str()) != replayed_lineage_digest
        || replayed_lineage.is_some_and(|replayed| replayed != &claimed)
    {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "EXPECTED_LINEAGE_MISMATCH".to_owned(),
            detail: format!(
                "independently replayed lineage ({replayed_lineage_digest:?}) disagreed with claimed expectedLineage ({claimed_digest})"
            ),
        });
    }

    Some(claimed_digest)
}

fn verify_claimed_baseline_receipt(
    bundle: &PortableBundleV2,
    inputs: &EvaluatedInputs,
    replayed_baseline_rows: &[Row],
    failures: &mut Vec<VerificationFailure>,
) -> Option<DerivationReceipt> {
    let Some(bytes) = embedded_singleton_bytes(bundle, BundleRoleV2::BaselineReceipt) else {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "MISSING_BASELINE_RECEIPT".to_owned(),
            detail: "missing embedded baselineReceipt entry".to_owned(),
        });
        return None;
    };
    let val = match decode_strict_json(bytes) {
        Ok(v) => v,
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "INVALID_BASELINE_RECEIPT".to_owned(),
                detail: err.to_string(),
            });
            return None;
        }
    };
    let claimed: DerivationReceipt = match serde_json::from_value(val) {
        Ok(r) => r,
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "INVALID_BASELINE_RECEIPT".to_owned(),
                detail: err.to_string(),
            });
            return None;
        }
    };
    match verify_replayed_baseline(
        &claimed,
        &inputs.plan,
        &inputs.ir,
        &inputs.exec_ctx,
        replayed_baseline_rows,
    ) {
        Ok(verified) => Some(verified),
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "BASELINE_RECEIPT_MISMATCH".to_owned(),
                detail: err.to_string(),
            });
            None
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn compare_expected_explanation(
    bundle: &PortableBundleV2,
    inputs: &EvaluatedInputs,
    eval: &IsolatedEvaluationOutput,
    branch_out: &EvaluatedBranchOutput,
    expected_parent_digest: &str,
    policy: &RecipientVerifyPolicy,
    failures: &mut Vec<VerificationFailure>,
) -> (Option<BranchDeltaExplanation>, Option<String>) {
    let Some(bytes) = embedded_singleton_bytes(bundle, BundleRoleV2::ExpectedExplanation) else {
        return (None, None);
    };
    let claimed = match decode_branch_delta_json(bytes) {
        Ok(v) => v,
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "INVALID_EXPECTED_EXPLANATION".to_owned(),
                detail: err.to_string(),
            });
            return (None, None);
        }
    };
    let claimed_digest = match verify_branch_delta_explanation(&claimed) {
        Ok(d) => d,
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "INVALID_EXPECTED_EXPLANATION".to_owned(),
                detail: err.to_string(),
            });
            return (None, None);
        }
    };

    let Some(token) = eval.primary_token.as_ref() else {
        return (Some(claimed), Some(claimed_digest));
    };
    let Some(overlay) = inputs.overlay.as_ref() else {
        return (Some(claimed), Some(claimed_digest));
    };

    let grain_owned: Vec<String> = inputs
        .catalog_meta
        .get(&inputs.relation)
        .map(|m| m.grain.clone())
        .unwrap_or_default();
    let grain_refs: Vec<&str> = grain_owned.iter().map(String::as_str).collect();
    let rank_field_owned = match &claimed.measure_attribution {
        BranchMeasureAttribution::AdditiveWithRankBoundary { group_field, .. } => {
            resolve_projected_field_alias(&inputs.ir.root, group_field)
        }
        BranchMeasureAttribution::RankBoundary { .. } => {
            infer_rank_boundary_field(&inputs.ir.root, &grain_owned)
        }
        _ => String::new(),
    };

    let needs_where_predicate = matches!(
        claimed.measure_attribution,
        BranchMeasureAttribution::AdditiveSum { .. }
            | BranchMeasureAttribution::AdditiveCount { .. }
            | BranchMeasureAttribution::Avg { .. }
            | BranchMeasureAttribution::OrderStat { .. }
            | BranchMeasureAttribution::AdditiveWithRankBoundary { .. }
    );
    let where_predicates = if needs_where_predicate {
        match extract_silver_where_predicates(&inputs.ir.root) {
            Ok(preds) => {
                if let Err(detail) = validate_and_check_silver_predicates(
                    &preds,
                    &branch_out.executed.baseline_silver_rows,
                    &branch_out.executed.branch_silver_rows,
                    policy.exact_budget,
                ) {
                    failures.push(VerificationFailure {
                        section: "replay".to_owned(),
                        code: "EXPECTED_EXPLANATION_UNSUPPORTED_PREDICATE".to_owned(),
                        detail,
                    });
                    return (Some(claimed), Some(claimed_digest));
                }
                preds
            }
            Err(err) => {
                failures.push(VerificationFailure {
                    section: "replay".to_owned(),
                    code: err.code().to_owned(),
                    detail: err.into_detail(),
                });
                return (Some(claimed), Some(claimed_digest));
            }
        }
    } else {
        Vec::new()
    };

    // Plain additive / AVG / order-stat strategies do not model `QueryNode::Limit`
    // (rank-boundary cutoffs require `RankBoundary` or `AdditiveWithRankBoundary`).
    if matches!(
        claimed.measure_attribution,
        BranchMeasureAttribution::AdditiveSum { .. }
            | BranchMeasureAttribution::AdditiveCount { .. }
            | BranchMeasureAttribution::Avg { .. }
            | BranchMeasureAttribution::OrderStat { .. }
    ) && tree_contains_any_limit(&inputs.ir.root)
    {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "EXPECTED_EXPLANATION_UNSUPPORTED_LIMIT".to_owned(),
            detail: "plain additive/avg/order-stat explanation cannot ignore QueryNode::Limit; use a rank-boundary explanation strategy".to_owned(),
        });
        return (Some(claimed), Some(claimed_digest));
    }

    let row_predicate_closure = |row: &Row| -> bool {
        eval_silver_predicates(&where_predicates, row, policy.exact_budget).unwrap_or(false)
    };
    let row_predicate: Option<&dyn Fn(&Row) -> bool> = if where_predicates.is_empty() {
        None
    } else {
        Some(&row_predicate_closure)
    };

    let strategy = match &claimed.measure_attribution {
        BranchMeasureAttribution::SilverOnly => BranchDeltaStrategy::SilverDiffOnly {
            grain_fields: &grain_refs,
        },
        BranchMeasureAttribution::AdditiveSum {
            group_field,
            measure_field,
            ..
        } => BranchDeltaStrategy::AdditiveSum {
            grain_fields: &grain_refs,
            group_field,
            measure_field,
            predicate: row_predicate,
        },
        BranchMeasureAttribution::AdditiveCount { group_field, .. } => {
            BranchDeltaStrategy::AdditiveCount {
                grain_fields: &grain_refs,
                group_field,
                predicate: row_predicate,
            }
        }
        BranchMeasureAttribution::Avg { measure_field, .. } => BranchDeltaStrategy::Avg {
            grain_fields: &grain_refs,
            measure_field,
            predicate: row_predicate,
        },
        BranchMeasureAttribution::OrderStat {
            measure_field,
            order_stat,
        } => {
            let stat = match order_stat.stat {
                CanonicalOrderStatKind::Median => OrderStatKind::Median,
                CanonicalOrderStatKind::Min => OrderStatKind::Min,
                CanonicalOrderStatKind::Max => OrderStatKind::Max,
            };
            BranchDeltaStrategy::OrderStat {
                stat,
                grain_fields: &grain_refs,
                measure_field,
                predicate: row_predicate,
            }
        }
        BranchMeasureAttribution::RankBoundary { rank } => {
            check_rank_boundary_limit(&inputs.ir.root, rank.limit, failures);
            BranchDeltaStrategy::RankBoundary {
                grain_fields: &grain_refs,
                rank_field: &rank_field_owned,
                limit: rank.limit,
            }
        }
        BranchMeasureAttribution::AdditiveWithRankBoundary {
            group_field,
            measure_field,
            rank,
            ..
        } => {
            check_rank_boundary_limit(&inputs.ir.root, rank.limit, failures);
            BranchDeltaStrategy::AdditiveWithRankBoundary {
                grain_fields: &grain_refs,
                group_field,
                measure_field,
                rank_field: &rank_field_owned,
                limit: rank.limit,
                predicate: row_predicate,
            }
        }
    };

    let recomputed = attribute_executed_branch(&BranchAttributionRequest {
        executed: &branch_out.executed,
        overlay,
        admission_token: token,
        parent_artifact_digest: expected_parent_digest,
        evidence_catalog_digest: &inputs.evidence_catalog_digest,
        resolution_profile_digest: &inputs.resolution_profile_digest,
        strategy,
        budget: policy.exact_budget,
        metadata: &BranchReceiptMetadata {
            invocation_id: "ken-native-verifier/delta".to_owned(),
            physical_plan_id: "ken-exec/native-verify/v1".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
            viewer_build: None,
        },
    });

    match recomputed {
        Ok(attr) => {
            match attr.explanation {
                Some(recomputed_expl) => {
                    let recomputed_digest =
                        compute_branch_delta_digest_hex(&recomputed_expl).unwrap_or_default();
                    if recomputed_expl != claimed || recomputed_digest != claimed_digest {
                        failures.push(VerificationFailure {
                        section: "replay".to_owned(),
                        code: "EXPECTED_EXPLANATION_MISMATCH".to_owned(),
                        detail: format!(
                            "independently recomputed explanation ({recomputed_digest}) disagreed with claimed expectedExplanation ({claimed_digest})"
                        ),
                    });
                    }
                }
                None => {
                    failures.push(VerificationFailure {
                    section: "replay".to_owned(),
                    code: "EXPECTED_EXPLANATION_UNSUPPORTED".to_owned(),
                    detail: "recomputation yielded no explanation while expectedExplanation was claimed".to_owned(),
                });
                }
            }
        }
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "EXPLANATION_RECOMPUTE_FAILED".to_owned(),
                detail: err.to_string(),
            });
        }
    }

    (Some(claimed), Some(claimed_digest))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn verify_claimed_branch_receipt(
    bundle: &PortableBundleV2,
    inputs: &EvaluatedInputs,
    eval: &IsolatedEvaluationOutput,
    branch_out: &EvaluatedBranchOutput,
    verified_baseline_receipt: Option<&DerivationReceipt>,
    claimed_explanation: Option<&BranchDeltaExplanation>,
    embedded_decision: &EmbeddedCoverageDecision,
    historical: &HistoricalTrustFacts,
    expected_parent_digest: &str,
    failures: &mut Vec<VerificationFailure>,
) -> (Option<String>, Option<String>, Option<String>, Option<bool>) {
    let Some(bytes) = embedded_singleton_bytes(bundle, BundleRoleV2::BranchReceipt) else {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "MISSING_BRANCH_RECEIPT".to_owned(),
            detail: "missing embedded branchReceipt entry".to_owned(),
        });
        return (None, None, None, None);
    };
    let claimed: BranchReceipt = match decode_branch_receipt_json(bytes) {
        Ok(r) => r,
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "INVALID_BRANCH_RECEIPT".to_owned(),
                detail: err.to_string(),
            });
            return (None, None, None, None);
        }
    };

    let Some(overlay) = inputs.overlay.as_ref() else {
        return (None, None, None, None);
    };
    let Some(token) = eval.primary_token.as_ref() else {
        return (None, None, None, None);
    };
    let Some(baseline_receipt_for_check) =
        verified_baseline_receipt.or(eval.replayed_baseline_receipt.as_ref())
    else {
        return (None, None, None, None);
    };

    // Determine expected coverageDecisionDigest using the airtight anti-smuggling rule:
    // 1. If Stage E verified the historical decision, BranchReceipt MUST match recomputed historical digest.
    // 2. Else if bundle embeds an invalid/corrupt or non-Established CoverageDecision, fail closed.
    // 3. Else if bundle embeds a valid CoverageDecision whose trustProfileDigest equals the
    //    current trust snapshot, BOTH embedded decision and BranchReceipt MUST match current decision.
    // 4. Else if bundle embeds a valid historical CoverageDecision (distinct trustProfileDigest):
    //    - if all witnesses pinned current trust snapshot, BranchReceipt MUST match current decision;
    //    - otherwise BranchReceipt MUST match that embedded CoverageDecision digest (withheld).
    // 5. Else (CoverageDecision absent): BranchReceipt MUST match current decision; never compare
    //    `claimed.coverage_decision_digest` against itself.
    let current_decision_digest = eval
        .coverage_facts
        .current_decision_digest
        .as_deref()
        .unwrap_or_default();
    let current_trust_digest = eval.coverage_facts.current_trust_snapshot_digest.as_str();
    let all_witnesses_pinned_current = !inputs.bundle_claim_inputs.is_empty()
        && inputs.bundle_claim_inputs.values().all(|ci| {
            ci.witness.authority_ref.trust_snapshot_digest.as_deref() == Some(current_trust_digest)
        });

    let (expected_decision_digest, decision_verified): (String, bool) = if let Some(
        recomputed_hist,
    ) =
        historical.recomputed_decision_digest.as_deref()
    {
        (
            recomputed_hist.to_owned(),
            claimed.coverage_decision_digest == recomputed_hist,
        )
    } else {
        match embedded_decision {
            EmbeddedCoverageDecision::Invalid { code, detail, .. } => {
                failures.push(VerificationFailure {
                    section: "replay".to_owned(),
                    code: (*code).to_owned(),
                    detail: detail.clone(),
                });
                (current_decision_digest.to_owned(), false)
            }
            EmbeddedCoverageDecision::Valid { decision, digest } => {
                if decision.trust_profile_digest == current_trust_digest {
                    if digest != current_decision_digest {
                        failures.push(VerificationFailure {
                            section: "replay".to_owned(),
                            code: "CURRENT_TRUST_COVERAGE_DECISION_MISMATCH".to_owned(),
                            detail: format!(
                                "embedded coverageDecision ({digest}) pins current trust snapshot but disagreed with recomputed current decision ({current_decision_digest})"
                            ),
                        });
                    }
                    let matches_both = digest == current_decision_digest
                        && claimed.coverage_decision_digest == current_decision_digest;
                    (current_decision_digest.to_owned(), matches_both)
                } else if all_witnesses_pinned_current {
                    (
                        current_decision_digest.to_owned(),
                        claimed.coverage_decision_digest == current_decision_digest,
                    )
                } else {
                    if claimed.coverage_decision_digest != *digest {
                        failures.push(VerificationFailure {
                            section: "replay".to_owned(),
                            code: "BRANCH_RECEIPT_DECISION_MISMATCH".to_owned(),
                            detail: format!(
                                "branchReceipt.coverageDecisionDigest {} disagreed with bundle coverageDecision digest {digest}",
                                claimed.coverage_decision_digest
                            ),
                        });
                    }
                    (digest.clone(), false)
                }
            }
            EmbeddedCoverageDecision::Absent => {
                if claimed.coverage_decision_digest == current_decision_digest {
                    (current_decision_digest.to_owned(), true)
                } else {
                    failures.push(VerificationFailure {
                        section: "replay".to_owned(),
                        code: "MISSING_COVERAGE_DECISION".to_owned(),
                        detail: format!(
                            "branchReceipt.coverageDecisionDigest {} disagreed with current coverage decision ({current_decision_digest}) and bundle omits coverageDecision",
                            claimed.coverage_decision_digest
                        ),
                    });
                    (current_decision_digest.to_owned(), false)
                }
            }
        }
    };

    let verify_inputs = BranchVerificationInputs {
        expected_parent_artifact_digest: expected_parent_digest,
        baseline_receipt: baseline_receipt_for_check,
        baseline_rows: &eval.replayed_baseline_rows,
        branch_rows: &branch_out.executed.branch_rows,
        overlay,
        trace: &branch_out.trace,
        lineage: &branch_out.lineage,
        expected_query_ir_digest: &inputs.ir_digest,
        expected_catalog_digest: &inputs.base_catalog_digest,
        expected_evidence_catalog_digest: &inputs.evidence_catalog_digest,
        expected_numeric_profile_digest: &inputs.numeric_profile_digest,
        expected_execution_profile: &inputs.ir.execution_profile,
        expected_resolution_profile_digest: &inputs.resolution_profile_digest,
        expected_scope_digest: inputs.scope_binding.scope_digest(),
        expected_footprint_digest: token.footprint_digest(),
        expected_coverage_decision_digest: &expected_decision_digest,
        explanation: claimed_explanation,
    };

    let delta_status_label = match claimed.delta_status {
        BranchDeltaStatus::Explained => "explained",
        BranchDeltaStatus::EvidenceOnly => "evidence_only",
        BranchDeltaStatus::ZeroDelta => "zero_delta",
        BranchDeltaStatus::UnsupportedDecomposition => "unsupported_decomposition",
    }
    .to_owned();

    match verify_branch_receipt_against_artifacts(&claimed, &verify_inputs) {
        Ok(digest) => (
            Some(claimed.scenario_digest),
            Some(digest.into_inner()),
            Some(delta_status_label),
            Some(decision_verified),
        ),
        Err(err) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "BRANCH_RECEIPT_MISMATCH".to_owned(),
                detail: err.to_string(),
            });
            (
                Some(claimed.scenario_digest),
                None,
                Some(delta_status_label),
                Some(false),
            )
        }
    }
}

/// Stage E: Independently rechecks the bundle's historical coverage decision under its
/// pinned historical trust snapshot ONLY when that snapshot is present AND authorized
/// by `policy.historical_trust` (`RFC 13` §4, `PR05`).
#[allow(clippy::too_many_lines)]
fn verify_historical_trust(
    bundle: &PortableBundleV2,
    eval: &IsolatedEvaluationOutput,
    embedded_decision: &EmbeddedCoverageDecision,
    policy: &RecipientVerifyPolicy,
) -> HistoricalTrustFacts {
    let Some(inputs) = eval.inputs.as_ref() else {
        return HistoricalTrustFacts {
            status: HistoricalTrustStatus::Skipped,
            historical_verified: false,
            historical_trust_snapshot_digest: None,
            claimed_decision_digest: None,
            recomputed_decision_digest: None,
            reason: "historical trust check skipped because verified inputs were unavailable"
                .to_owned(),
            failures: Vec::new(),
        };
    };

    // Fail closed immediately whenever an embedded CoverageDecision is corrupt, non-Established,
    // or pins the current trust snapshot while disagreeing with our recomputed current decision,
    // regardless of whether TrustSnapshot is present or authorized.
    match embedded_decision {
        EmbeddedCoverageDecision::Invalid {
            code,
            detail,
            digest,
        } => {
            return failed_historical(None, digest.clone(), None, code, detail);
        }
        EmbeddedCoverageDecision::Valid { decision, digest } => {
            if decision.trust_profile_digest == eval.coverage_facts.current_trust_snapshot_digest
                && let Some(curr_digest) = eval.coverage_facts.current_decision_digest.as_deref()
                && digest != curr_digest
            {
                return failed_historical(
                    None,
                    Some(digest.clone()),
                    Some(curr_digest.to_owned()),
                    "CURRENT_TRUST_COVERAGE_DECISION_MISMATCH",
                    "embedded coverageDecision pins current trust snapshot but disagreed with independently recomputed current decision",
                );
            }
        }
        EmbeddedCoverageDecision::Absent => {}
    }

    let claimed_branch_decision_digest = if bundle.manifest.kind == BundleKindV2::Branch {
        embedded_singleton_bytes(bundle, BundleRoleV2::BranchReceipt)
            .and_then(|b| decode_branch_receipt_json(b).ok())
            .map(|r| r.coverage_decision_digest)
    } else {
        None
    };

    let claimed_decision_digest = match embedded_decision {
        EmbeddedCoverageDecision::Valid { digest, .. } => Some(digest.clone()),
        EmbeddedCoverageDecision::Absent => claimed_branch_decision_digest.clone(),
        EmbeddedCoverageDecision::Invalid { digest, .. } => digest.clone(),
    };

    // Check presence of historical TrustSnapshot.
    let Some(snap_bytes) = embedded_singleton_bytes(bundle, BundleRoleV2::TrustSnapshot) else {
        return HistoricalTrustFacts {
            status: HistoricalTrustStatus::WithheldMissingTrustMaterial,
            historical_verified: false,
            historical_trust_snapshot_digest: None,
            claimed_decision_digest,
            recomputed_decision_digest: None,
            reason: "historical trust snapshot is absent; historical verification claim withheld"
                .to_owned(),
            failures: Vec::new(),
        };
    };

    let Ok(snap_str) = std::str::from_utf8(snap_bytes) else {
        return failed_historical(
            None,
            claimed_decision_digest,
            None,
            "INVALID_HISTORICAL_TRUST_SNAPSHOT",
            "embedded trustSnapshot is not valid UTF-8",
        );
    };
    let hist_snap = match decode_trust_snapshot_json(snap_str) {
        Ok(s) => s,
        Err(e) => {
            return failed_historical(
                None,
                claimed_decision_digest,
                None,
                "INVALID_HISTORICAL_TRUST_SNAPSHOT",
                &e.to_string(),
            );
        }
    };
    if let Err(e) = validate_trust_snapshot(&hist_snap, &EvidenceLimits::DEFAULT) {
        return failed_historical(
            None,
            claimed_decision_digest,
            None,
            "INVALID_HISTORICAL_TRUST_SNAPSHOT",
            &e.to_string(),
        );
    }
    let hist_snap_digest = match trust_snapshot_digest_hex(&hist_snap) {
        Ok(d) => d,
        Err(e) => {
            return failed_historical(
                None,
                claimed_decision_digest,
                None,
                "INVALID_HISTORICAL_TRUST_SNAPSHOT",
                &e.to_string(),
            );
        }
    };

    // Enforce recipient authorization for this historical trust snapshot.
    let authorized = match policy.historical_trust.mode {
        HistoricalTrustMode::Deny => false,
        HistoricalTrustMode::AllowPinned => policy
            .historical_trust
            .authorized_snapshot_digests
            .contains(&hist_snap_digest),
    };
    if !authorized {
        return HistoricalTrustFacts {
            status: HistoricalTrustStatus::WithheldUnauthorizedTrustSnapshot,
            historical_verified: false,
            historical_trust_snapshot_digest: Some(hist_snap_digest),
            claimed_decision_digest,
            recomputed_decision_digest: None,
            reason: "historical trust snapshot is not authorized by recipient policy; historical verification claim withheld".to_owned(),
            failures: Vec::new(),
        };
    }

    // Now historical trust snapshot IS present AND authorized: validate claimed decision!
    let (claimed_dec_opt, expected_hist_digest) = match embedded_decision {
        EmbeddedCoverageDecision::Invalid {
            code,
            detail,
            digest,
        } => {
            return failed_historical(Some(hist_snap_digest), digest.clone(), None, code, detail);
        }
        EmbeddedCoverageDecision::Valid { decision, digest } => {
            if decision.trust_profile_digest != hist_snap_digest {
                return failed_historical(
                    Some(hist_snap_digest),
                    Some(digest.clone()),
                    None,
                    "HISTORICAL_TRUST_PROFILE_MISMATCH",
                    "claimed coverageDecision.trustProfileDigest disagreed with historical trustSnapshot digest",
                );
            }
            if let Some(ref br_dec) = claimed_branch_decision_digest
                && br_dec != digest
            {
                return failed_historical(
                    Some(hist_snap_digest),
                    Some(digest.clone()),
                    None,
                    "HISTORICAL_DECISION_BRANCH_MISMATCH",
                    "claimed coverageDecision digest disagreed with branchReceipt.coverageDecisionDigest",
                );
            }
            (Some(decision.as_ref().clone()), digest.clone())
        }
        EmbeddedCoverageDecision::Absent => match claimed_branch_decision_digest {
            Some(digest) => (None, digest),
            None => {
                return HistoricalTrustFacts {
                    status: HistoricalTrustStatus::WithheldMissingHistoricalDecision,
                    historical_verified: false,
                    historical_trust_snapshot_digest: Some(hist_snap_digest),
                    claimed_decision_digest: None,
                    recomputed_decision_digest: None,
                    reason: "no historical coverageDecision claim present in bundle; historical verification claim withheld".to_owned(),
                    failures: Vec::new(),
                };
            }
        },
    };

    let hist_verifier = match build_offline_verifier(
        &policy.historical_trust.pinned_keys,
        authorized_inventory_records(policy, inputs),
    ) {
        Ok(v) => v,
        Err(detail) => {
            return failed_historical(
                Some(hist_snap_digest),
                Some(expected_hist_digest),
                None,
                "HISTORICAL_VERIFIER_INIT_FAILED",
                &detail,
            );
        }
    };

    let admission_policy_digest = claimed_dec_opt.as_ref().map_or_else(
        || policy.admission_policy_digest.clone(),
        |d| d.admission_policy_digest.clone(),
    );
    let hist_solver_config = CoverageSolverConfig {
        admission_policy_digest,
        trust_profile_digest: hist_snap_digest.clone(),
        proof_budget: ProofBudget::DEFAULT,
        evidence_limits: EvidenceLimits::DEFAULT,
    };

    let variant = match bundle.manifest.kind {
        BundleKindV2::Baseline => OperationFootprintVariant::ValueQuery {
            subject: inputs.bundle_coverage_manifest.subject.clone(),
            requested_observations: vec![
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ],
        },
        BundleKindV2::Branch => {
            let (Some(ov), Some(ov_d)) = (inputs.overlay.as_ref(), inputs.overlay_digest.as_ref())
            else {
                return failed_historical(
                    Some(hist_snap_digest),
                    Some(expected_hist_digest),
                    None,
                    "MISSING_OVERLAY",
                    "branch historical recheck requires validated assertionOverlay",
                );
            };
            build_source_rehearsal_variant(inputs, ov, ov_d)
        }
    };

    let include_source_history = bundle.manifest.kind == BundleKindV2::Branch;
    let auth = build_checked_authorization(policy);
    let field_types = match field_types_from_catalog(&inputs.base_catalog, &inputs.relation) {
        Ok(ft) => ft,
        Err(detail) => {
            return failed_historical(
                Some(hist_snap_digest),
                Some(expected_hist_digest),
                None,
                "INVALID_RELATION_SCHEMA",
                &detail,
            );
        }
    };
    let disjoint = BTreeSet::new();
    let req = OperationAdmissionRequest {
        ir: &inputs.ir,
        variant: &variant,
        catalog: &inputs.catalog_meta,
        catalog_pair: &inputs.catalog_pair,
        field_types: &field_types,
        evidence: OperationEvidenceBundle::SingleSubject {
            manifest: &inputs.bundle_coverage_manifest,
            claim_inputs: &inputs.bundle_claim_inputs,
            content_adapter: &inputs.segment_store,
            source_history: include_source_history.then_some(&inputs.source_history),
        },
        trust_snapshot: &hist_snap,
        authorization: &auth,
        evaluation_time: policy.historical_trust.evaluation_time,
        live_revocation_verified: false,
        disjointness_evidence: &[],
        required_disjointness_fields: &disjoint,
        footprint_limits: FootprintLimits::DEFAULT,
        domain_budget: DomainBudget::DEFAULT,
        solver_config: &hist_solver_config,
    };

    let recomputed_digest = match admit_operation(&req, &hist_verifier) {
        OperationAdmissionOutcome::Admitted(tok) => {
            let Some(d) = tok.decision_digests().first().cloned() else {
                return failed_historical(
                    Some(hist_snap_digest),
                    Some(expected_hist_digest),
                    None,
                    "HISTORICAL_DECISION_MISSING",
                    "historical admission token did not emit a decision digest",
                );
            };
            d
        }
        OperationAdmissionOutcome::RequiresEvidence {
            reason,
            disclosure_policy,
            ..
        }
        | OperationAdmissionOutcome::Rejected {
            reason,
            disclosure_policy,
            ..
        } => {
            return failed_historical(
                Some(hist_snap_digest),
                Some(expected_hist_digest),
                None,
                reason.code(),
                &reason.to_consumer_diagnostic(disclosure_policy).message,
            );
        }
    };

    if recomputed_digest != expected_hist_digest {
        return failed_historical(
            Some(hist_snap_digest),
            Some(expected_hist_digest),
            Some(recomputed_digest),
            "HISTORICAL_DECISION_DIGEST_MISMATCH",
            "independently recomputed historical coverageDecision digest disagreed with claimed decision",
        );
    }

    HistoricalTrustFacts {
        status: HistoricalTrustStatus::Verified,
        historical_verified: true,
        historical_trust_snapshot_digest: Some(hist_snap_digest),
        claimed_decision_digest: Some(expected_hist_digest),
        recomputed_decision_digest: Some(recomputed_digest),
        reason: "historical coverage decision independently verified under authorized pinned trust snapshot".to_owned(),
        failures: Vec::new(),
    }
}

fn failed_historical(
    snapshot_digest: Option<String>,
    claimed_digest: Option<String>,
    recomputed_digest: Option<String>,
    code: &str,
    detail: &str,
) -> HistoricalTrustFacts {
    HistoricalTrustFacts {
        status: HistoricalTrustStatus::Failed,
        historical_verified: false,
        historical_trust_snapshot_digest: snapshot_digest,
        claimed_decision_digest: claimed_digest,
        recomputed_decision_digest: recomputed_digest,
        reason: format!("historical coverage verification failed ({code})"),
        failures: vec![VerificationFailure {
            section: "historicalTrust".to_owned(),
            code: code.to_owned(),
            detail: detail.to_owned(),
        }],
    }
}

fn check_rank_boundary_limit(
    root: &ken_compiler::QueryNode,
    claimed_limit: usize,
    failures: &mut Vec<VerificationFailure>,
) {
    if has_pre_group_or_nested_limit(root) {
        failures.push(VerificationFailure {
            section: "replay".to_owned(),
            code: "EXPECTED_EXPLANATION_UNSUPPORTED_LIMIT".to_owned(),
            detail: "rank boundary explanation does not support pre-group or nested QueryNode::Limit nodes".to_owned(),
        });
        return;
    }
    match infer_outer_limit_count(root) {
        Some(query_limit) if claimed_limit == query_limit => {}
        Some(query_limit) => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "EXPECTED_EXPLANATION_LIMIT_MISMATCH".to_owned(),
                detail: format!(
                    "claimed rank boundary limit {claimed_limit} disagreed with query IR limit {query_limit}"
                ),
            });
        }
        None => {
            failures.push(VerificationFailure {
                section: "replay".to_owned(),
                code: "EXPECTED_EXPLANATION_MISSING_LIMIT".to_owned(),
                detail: format!(
                    "claimed rank boundary with limit {claimed_limit} requires an outer Limit node in query IR"
                ),
            });
        }
    }
}

fn tree_contains_any_limit(node: &ken_compiler::QueryNode) -> bool {
    match node {
        ken_compiler::QueryNode::Limit { .. } => true,
        ken_compiler::QueryNode::Scan { .. } => false,
        ken_compiler::QueryNode::Sort { input, .. }
        | ken_compiler::QueryNode::Project { input, .. }
        | ken_compiler::QueryNode::Group { input, .. }
        | ken_compiler::QueryNode::Filter { input, .. } => tree_contains_any_limit(input),
    }
}

fn has_pre_group_or_nested_limit(root: &ken_compiler::QueryNode) -> bool {
    fn walk(node: &ken_compiler::QueryNode, below_group: bool, limit_seen: bool) -> bool {
        match node {
            ken_compiler::QueryNode::Scan { .. } => false,
            ken_compiler::QueryNode::Group { input, .. } => walk(input, true, limit_seen),
            ken_compiler::QueryNode::Limit { input, .. } => {
                if below_group || limit_seen {
                    return true;
                }
                walk(input, below_group, true)
            }
            ken_compiler::QueryNode::Sort { input, .. }
            | ken_compiler::QueryNode::Project { input, .. }
            | ken_compiler::QueryNode::Filter { input, .. } => walk(input, below_group, limit_seen),
        }
    }
    walk(root, false, false)
}

/// Maps a source/group field name bottom-up through any `Group` and `Project` aliases in `node`.
fn resolve_projected_field_alias(node: &ken_compiler::QueryNode, source_field: &str) -> String {
    match node {
        ken_compiler::QueryNode::Scan { .. } => source_field.to_owned(),
        ken_compiler::QueryNode::Filter { input, .. }
        | ken_compiler::QueryNode::Sort { input, .. }
        | ken_compiler::QueryNode::Limit { input, .. } => {
            resolve_projected_field_alias(input, source_field)
        }
        ken_compiler::QueryNode::Group { input, keys, .. } => {
            let cur = resolve_projected_field_alias(input, source_field);
            keys.iter()
                .find_map(|k| match &k.expr {
                    ken_compiler::Expr::Field { field_id, .. } if field_id == &cur => {
                        Some(k.alias.clone())
                    }
                    _ if k.alias == cur => Some(k.alias.clone()),
                    _ => None,
                })
                .unwrap_or(cur)
        }
        ken_compiler::QueryNode::Project { input, fields } => {
            let cur = resolve_projected_field_alias(input, source_field);
            fields
                .iter()
                .find_map(|f| match &f.expr {
                    ken_compiler::Expr::Field { field_id, .. } if field_id == &cur => {
                        Some(f.alias.clone())
                    }
                    _ => None,
                })
                .or_else(|| {
                    fields
                        .iter()
                        .find(|f| f.alias == cur)
                        .map(|f| f.alias.clone())
                })
                .unwrap_or(cur)
        }
    }
}

/// Derives the rank boundary key field from `Group::keys` (mapped through enclosing `Project`
/// aliases when present), falling back to catalog grain (mapped through `Project` aliases)
/// rather than blindly taking `Project::fields[0]`.
fn infer_rank_boundary_field(node: &ken_compiler::QueryNode, grain: &[String]) -> String {
    if let Some(group_key) = infer_group_key_field(node) {
        return resolve_projected_field_alias(node, &group_key);
    }
    if let Some(grain_field) = grain.first() {
        return resolve_projected_field_alias(node, grain_field);
    }
    "group".to_owned()
}

fn infer_group_key_field(node: &ken_compiler::QueryNode) -> Option<String> {
    match node {
        ken_compiler::QueryNode::Limit { input, .. }
        | ken_compiler::QueryNode::Sort { input, .. }
        | ken_compiler::QueryNode::Filter { input, .. }
        | ken_compiler::QueryNode::Project { input, .. } => infer_group_key_field(input),
        ken_compiler::QueryNode::Group { keys, .. } => keys.first().map(|k| match &k.expr {
            ken_compiler::Expr::Field { field_id, .. } => field_id.clone(),
            _ => k.alias.clone(),
        }),
        ken_compiler::QueryNode::Scan { .. } => None,
    }
}

fn infer_outer_limit_count(node: &ken_compiler::QueryNode) -> Option<usize> {
    match node {
        ken_compiler::QueryNode::Limit { count, .. } => usize::try_from(*count).ok(),
        ken_compiler::QueryNode::Sort { input, .. }
        | ken_compiler::QueryNode::Project { input, .. }
        | ken_compiler::QueryNode::Filter { input, .. } => infer_outer_limit_count(input),
        ken_compiler::QueryNode::Group { .. } | ken_compiler::QueryNode::Scan { .. } => None,
    }
}
