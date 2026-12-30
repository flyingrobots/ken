//! Counterfactual scenario attribution adapter for `ken-delta` (`RFC 13 §3`, `PR03`, `T04`).
//!
//! Consumes an [`ExecutedBranch`] supplied by `T03` together with its F08
//! [`OperationAdmissionToken`], parent artifact identity, pinned catalogs, and
//! resolution profile, compares compatible resolved grains reusing `ken-delta`'s
//! additive and nonlinear routines, and issues a separately typed private
//! [`BranchAttribution`] carrying a verified `ken.branch-receipt/v1` commitment
//! without ever minting an observed `ken.derivation-receipt/v1` for the hypothetical rows.

use ken_compiler::DEFAULT_EXECUTION_PROFILE;
use ken_compiler::operations::OperationAdmissionToken;
use ken_exec::{ExecutedBranch, Row, canonical_result_digest_hex, verify_derivation_receipt};
use ken_history::{AssertionOverlay, compute_assertion_overlay_digest};
use ken_numeric::{ExactBudget, ExactTracker};

use crate::additive::{reconcile_additive_count, reconcile_additive_sum};
use crate::branch_receipt::codec::{
    canonical_resolution_profile_digest_hex, compute_branch_delta_digest_hex,
    compute_branch_lineage_digest_hex, compute_branch_trace_digest_hex,
};
use crate::branch_receipt::error::BranchReceiptError;
use crate::branch_receipt::verify::{
    BranchVerificationInputs, classify_explanation_status, validate_non_blank_no_nul,
    validate_sha256_hex, verify_branch_receipt_against_artifacts, verify_scenario_identity,
};
use crate::branch_receipt::{
    BRANCH_DELTA_VERSION, BRANCH_RECEIPT_VERSION, BranchAttribution, BranchDeltaExplanation,
    BranchDeltaStatus, BranchLineageRecord, BranchMeasureAttribution, BranchReceipt,
    BranchReceiptMetadata, BranchSilverTransition, BranchTraceRecord,
    BranchUnsupportedDecomposition, CanonicalAdditiveDelta, CanonicalAvgDelta,
    CanonicalOrderStatDelta, CanonicalRankBoundaryDelta, ScenarioIdentity,
};
use crate::diff::{DeltaError, diff_silver_rows, format_grain_value};
use crate::nonlinear::{
    OrderStatKind, explain_avg_delta, explain_order_stat_delta, explain_rank_boundary_delta,
};

/// Predicate closure evaluated independently on both resolved baseline and branch Silver rows.
pub type RowPredicate<'a> = &'a dyn Fn(&Row) -> bool;

/// Attribution strategy selecting how compatible baseline and counterfactual branch rows
/// are decomposed by `ken-delta` (`RFC 13 §3`, `PR03`).
#[derive(Clone, Copy)]
pub enum BranchDeltaStrategy<'a> {
    /// Per-grain Silver transition diff only (no aggregate measure).
    SilverDiffOnly {
        /// Ordered Silver grain fields.
        grain_fields: &'a [&'a str],
    },
    /// Exact signed debit/credit reconciliation for additive `SUM` (`reconcile_additive_sum`).
    AdditiveSum {
        /// Ordered Silver grain fields.
        grain_fields: &'a [&'a str],
        /// Grouping dimension field ID.
        group_field: &'a str,
        /// Additive exact-integer measure field ID.
        measure_field: &'a str,
        /// Optional `WHERE` predicate evaluated independently on both sides.
        predicate: Option<RowPredicate<'a>>,
    },
    /// Exact signed debit/credit reconciliation for additive `COUNT(*)` (`reconcile_additive_count`).
    AdditiveCount {
        /// Ordered Silver grain fields.
        grain_fields: &'a [&'a str],
        /// Grouping dimension field ID.
        group_field: &'a str,
        /// Optional `WHERE` predicate evaluated independently on both sides.
        predicate: Option<RowPredicate<'a>>,
    },
    /// Exact numerator/denominator `AVG` explanation (`explain_avg_delta`).
    Avg {
        /// Ordered Silver grain fields.
        grain_fields: &'a [&'a str],
        /// Averaged exact-integer measure field ID.
        measure_field: &'a str,
        /// Optional `WHERE` predicate evaluated independently on both sides.
        predicate: Option<RowPredicate<'a>>,
    },
    /// Order-statistic (`MEDIAN`, `MIN`, `MAX`) contributor summary (`explain_order_stat_delta`).
    OrderStat {
        /// Order statistic kind.
        stat: OrderStatKind,
        /// Ordered Silver grain fields.
        grain_fields: &'a [&'a str],
        /// Exact-integer measure field ID.
        measure_field: &'a str,
        /// Optional `WHERE` predicate evaluated independently on both sides.
        predicate: Option<RowPredicate<'a>>,
    },
    /// `LIMIT` / rank boundary entrants, departures, and reordered items (`explain_rank_boundary_delta`).
    RankBoundary {
        /// Ordered Silver grain fields.
        grain_fields: &'a [&'a str],
        /// Ranked key field ID on output rows.
        rank_field: &'a str,
        /// Configured `LIMIT` boundary.
        limit: usize,
    },
    /// Combined additive `SUM` reconciliation and `LIMIT` / rank boundary diff (for ranked
    /// grouped sum queries such as the RFC 13 PR03 `15 / 12 / 10` leader-promotion example).
    AdditiveWithRankBoundary {
        /// Ordered Silver grain fields.
        grain_fields: &'a [&'a str],
        /// Grouping dimension field ID.
        group_field: &'a str,
        /// Additive exact-integer measure field ID.
        measure_field: &'a str,
        /// Ranked key field ID on output rows.
        rank_field: &'a str,
        /// Configured `LIMIT` boundary.
        limit: usize,
        /// Optional `WHERE` predicate evaluated independently on both sides.
        predicate: Option<RowPredicate<'a>>,
    },
    /// Explicitly unsupported attribution decomposition: retains both independently valid
    /// baseline and branch results and emits `deltaStatus = unsupported_decomposition`
    /// with `deltaDigest = null` (`RFC 13 §3`, `T04`).
    Unsupported {
        /// Measure or construct whose decomposition is unsupported.
        measure: &'a str,
        /// Human-readable reason attribution is withheld.
        reason: &'a str,
    },
}

/// Complete request binding an [`ExecutedBranch`] (`T03`) into a private counterfactual
/// [`BranchAttribution`] and `ken.branch-receipt/v1` (`T04`).
#[derive(Clone, Copy)]
pub struct BranchAttributionRequest<'a> {
    /// Completed counterfactual branch execution supplied by `T03`.
    pub executed: &'a ExecutedBranch,
    /// Applied validated `ken.assertion-overlay/v1` overlay.
    pub overlay: &'a AssertionOverlay,
    /// F08 admission token authorizing `OperationKind::SourceRehearsal` for this exact scenario.
    pub admission_token: &'a OperationAdmissionToken,
    /// Lowercase 64-hex `artifactDigest` of the parent bundle/artifact.
    pub parent_artifact_digest: &'a str,
    /// Lowercase 64-hex `ken.evidence-catalog/v1` companion catalog digest.
    pub evidence_catalog_digest: &'a str,
    /// Lowercase 64-hex pinned resolution profile digest.
    pub resolution_profile_digest: &'a str,
    /// Attribution strategy comparing compatible resolved grains.
    pub strategy: BranchDeltaStrategy<'a>,
    /// Exact arithmetic budget enforced during reconciliation.
    pub budget: ExactBudget,
    /// Non-semantic runtime observability metadata (explicitly excluded from all digests).
    pub metadata: &'a BranchReceiptMetadata,
}

/// Attributes an [`ExecutedBranch`] (`T03`) to its parent artifact, scenario, coverage,
/// trace, lineage, and compatible delta explanation, issuing a verified private
/// [`BranchAttribution`] (`ken.branch-receipt/v1`) without minting an observed
/// `ken.derivation-receipt/v1` for the hypothetical rows (`RFC 13 §3`, `T04`).
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if token authorization, baseline verification, scope,
/// catalog, profile, trace, lineage, reconciliation, or receipt self-verification fails.
pub fn attribute_executed_branch(
    request: &BranchAttributionRequest<'_>,
) -> Result<BranchAttribution, BranchReceiptError> {
    let bound = validate_attribution_inputs(request)?;

    let scenario = ScenarioIdentity::new(
        request.executed.base_cut_id.clone(),
        bound.overlay.clone(),
        request.resolution_profile_digest.to_owned(),
    )?;
    let scenario_digest = verify_scenario_identity(&scenario)?;

    let trace = BranchTraceRecord::from_resolution_trace(&request.executed.resolution_trace)?;
    let resolution_trace_digest = compute_branch_trace_digest_hex(&trace)?;

    let lineage = BranchLineageRecord::from_rows(&request.executed.branch_rows)?;
    let lineage_digest = compute_branch_lineage_digest_hex(&lineage)?;

    let (delta_status, delta_digest, explanation, unsupported) = build_delta_outcome(
        request,
        scenario_digest.as_str(),
        &lineage_digest,
        &bound.branch_result,
    )?;

    let receipt = BranchReceipt {
        version: BRANCH_RECEIPT_VERSION.to_owned(),
        is_counterfactual: true,
        scenario_id: request.overlay.scenario_id().to_owned(),
        scenario_digest: scenario_digest.as_str().to_owned(),
        overlay_digest: bound.overlay,
        parent_artifact_digest: request.parent_artifact_digest.to_owned(),
        base_cut_digest: request.executed.base_cut_id.clone(),
        baseline_derivation_digest: request.executed.baseline_receipt.derivation_digest.clone(),
        baseline_result_digest: request.executed.baseline_receipt.result_digest.clone(),
        query_ir_digest: request.executed.baseline_receipt.query_ir_digest.clone(),
        catalog_digest: request.executed.baseline_receipt.catalog_digest.clone(),
        evidence_catalog_digest: request.evidence_catalog_digest.to_owned(),
        numeric_profile_digest: request
            .executed
            .baseline_receipt
            .numeric_profile_digest
            .clone(),
        execution_profile: request.executed.baseline_receipt.execution_profile.clone(),
        resolution_profile_digest: request.resolution_profile_digest.to_owned(),
        scope_digest: bound.scope,
        footprint_digest: bound.footprint,
        coverage_decision_digest: bound.coverage_decision,
        resolution_trace_digest,
        lineage_digest,
        result_digest: bound.branch_result,
        delta_status,
        delta_digest,
    };

    let verify_inputs = BranchVerificationInputs {
        expected_parent_artifact_digest: request.parent_artifact_digest,
        baseline_receipt: &request.executed.baseline_receipt,
        baseline_rows: &request.executed.baseline_rows,
        branch_rows: &request.executed.branch_rows,
        overlay: request.overlay,
        trace: &trace,
        lineage: &lineage,
        expected_query_ir_digest: &request.executed.baseline_receipt.query_ir_digest,
        expected_catalog_digest: &request.executed.baseline_receipt.catalog_digest,
        expected_evidence_catalog_digest: request.evidence_catalog_digest,
        expected_numeric_profile_digest: &request.executed.baseline_receipt.numeric_profile_digest,
        expected_execution_profile: &request.executed.baseline_receipt.execution_profile,
        expected_resolution_profile_digest: request.resolution_profile_digest,
        expected_scope_digest: request.overlay.scope_digest(),
        expected_footprint_digest: request.admission_token.footprint_digest(),
        expected_coverage_decision_digest: &receipt.coverage_decision_digest,
        explanation: explanation.as_ref(),
    };
    let receipt_digest = verify_branch_receipt_against_artifacts(&receipt, &verify_inputs)?;

    Ok(BranchAttribution {
        scenario,
        scenario_digest,
        trace,
        lineage,
        explanation,
        unsupported,
        receipt,
        receipt_digest,
        baseline_rows: request.executed.baseline_rows.clone(),
        branch_rows: request.executed.branch_rows.clone(),
        metadata: request.metadata.clone(),
    })
}

struct ValidatedAttributionDigests {
    overlay: String,
    scope: String,
    footprint: String,
    coverage_decision: String,
    branch_result: String,
}

fn validate_attribution_inputs(
    request: &BranchAttributionRequest<'_>,
) -> Result<ValidatedAttributionDigests, BranchReceiptError> {
    let executed = request.executed;
    if !executed.is_counterfactual {
        return Err(BranchReceiptError::StructuralViolation {
            field: "executed.isCounterfactual".to_owned(),
            reason: "ExecutedBranch must carry is_counterfactual = true".to_owned(),
        });
    }
    validate_sha256_hex(request.parent_artifact_digest, "parentArtifactDigest")?;
    validate_sha256_hex(request.evidence_catalog_digest, "evidenceCatalogDigest")?;
    validate_sha256_hex(request.resolution_profile_digest, "resolutionProfileDigest")?;

    let overlay_digest = compute_assertion_overlay_digest(request.overlay)?;
    if overlay_digest != executed.overlay_digest {
        return Err(BranchReceiptError::BindingMismatch {
            field: "overlayDigest",
            expected: overlay_digest,
            observed: executed.overlay_digest.clone(),
        });
    }
    if request.overlay.scenario_id() != executed.scenario_id {
        return Err(BranchReceiptError::BindingMismatch {
            field: "scenarioId",
            expected: request.overlay.scenario_id().to_owned(),
            observed: executed.scenario_id.clone(),
        });
    }
    if request.overlay.base_cut_digest() != executed.base_cut_id {
        return Err(BranchReceiptError::BindingMismatch {
            field: "baseCutDigest",
            expected: request.overlay.base_cut_digest().to_owned(),
            observed: executed.base_cut_id.clone(),
        });
    }

    let (scope_digest, footprint_digest, coverage_decision_digest) =
        validate_token_against_executed(request, &overlay_digest)?;

    verify_derivation_receipt(&executed.baseline_receipt, &executed.baseline_rows).map_err(
        |err| BranchReceiptError::BaselineReceiptInvalid {
            detail: err.to_string(),
        },
    )?;

    let branch_result_digest = canonical_result_digest_hex(&executed.branch_rows)?;
    if branch_result_digest != executed.branch_result_digest {
        return Err(BranchReceiptError::DigestMismatch {
            domain: "ken.derivation-result/v1",
            expected: executed.branch_result_digest.clone(),
            computed: branch_result_digest,
        });
    }

    Ok(ValidatedAttributionDigests {
        overlay: overlay_digest,
        scope: scope_digest,
        footprint: footprint_digest,
        coverage_decision: coverage_decision_digest,
        branch_result: branch_result_digest,
    })
}

fn validate_token_against_executed(
    request: &BranchAttributionRequest<'_>,
    overlay_digest: &str,
) -> Result<(String, String, String), BranchReceiptError> {
    let token = request.admission_token;
    let baseline = &request.executed.baseline_receipt;

    token
        .verify_for_source_rehearsal(overlay_digest)
        .map_err(|err| BranchReceiptError::OperationTokenRejected {
            detail: format!("{} ({err:?})", err.code()),
        })?;

    let [subject] = token.ordered_subjects() else {
        return Err(BranchReceiptError::OperationTokenRejected {
            detail: "source rehearsal admission token must bind exactly one subject".to_owned(),
        });
    };
    let [decision_digest] = token.decision_digests() else {
        return Err(BranchReceiptError::OperationTokenRejected {
            detail: "source rehearsal admission token must carry exactly one decision digest"
                .to_owned(),
        });
    };
    let [cov_binding] = token.subject_coverage_bindings() else {
        return Err(BranchReceiptError::OperationTokenRejected {
            detail: "source rehearsal admission token must carry exactly one coverage binding"
                .to_owned(),
        });
    };
    if cov_binding.decision_digest() != decision_digest {
        return Err(BranchReceiptError::OperationTokenRejected {
            detail: "token decision digest disagreed with subject coverage binding".to_owned(),
        });
    }
    validate_source_history_digest(token.source_history_digest())?;

    check_eq(
        "queryIrDigest",
        token.query_ir_digest(),
        &baseline.query_ir_digest,
    )?;
    check_eq(
        "providerKind",
        &subject.provider_kind,
        request.overlay.provider(),
    )?;
    check_eq("namespace", &subject.namespace, request.overlay.namespace())?;
    let expected_resolution_profile_digest =
        canonical_resolution_profile_digest_hex(&subject.resolver_version)?;
    check_eq(
        "resolutionProfileDigest",
        &expected_resolution_profile_digest,
        request.resolution_profile_digest,
    )?;
    check_eq(
        "baseCutDigest",
        &subject.native_cut_digest,
        &baseline.cut_digest,
    )?;
    check_eq(
        "catalogDigest",
        &subject.catalog_digest,
        &baseline.catalog_digest,
    )?;
    validate_subject_evidence_catalog_digest(
        subject.evidence_catalog_digest.as_deref(),
        request.evidence_catalog_digest,
    )?;
    check_eq(
        "numericProfileId",
        &subject.numeric_profile_id,
        &baseline.numeric_profile_id,
    )?;
    check_eq(
        "numericProfileDigest",
        &subject.numeric_profile_digest,
        &baseline.numeric_profile_digest,
    )?;
    check_eq(
        "executionProfile",
        &subject.execution_profile,
        &baseline.execution_profile,
    )?;
    check_eq(
        "executionProfile",
        DEFAULT_EXECUTION_PROFILE,
        &baseline.execution_profile,
    )?;
    check_eq(
        "scopeDigest",
        &subject.scope_digest,
        request.overlay.scope_digest(),
    )?;
    check_eq(
        "trace.scopeDigest",
        &subject.scope_digest,
        &request.executed.resolution_trace.scope_digest,
    )?;

    Ok((
        subject.scope_digest.clone(),
        token.footprint_digest().to_owned(),
        decision_digest.clone(),
    ))
}

type DeltaOutcome = (
    BranchDeltaStatus,
    Option<String>,
    Option<BranchDeltaExplanation>,
    Option<BranchUnsupportedDecomposition>,
);

fn build_delta_outcome(
    request: &BranchAttributionRequest<'_>,
    scenario_digest: &str,
    branch_lineage_digest: &str,
    branch_result_digest: &str,
) -> Result<DeltaOutcome, BranchReceiptError> {
    let executed = request.executed;
    let baseline = &executed.baseline_receipt;

    if let BranchDeltaStrategy::Unsupported { measure, reason } = request.strategy {
        validate_non_blank_no_nul(measure, "unsupported.measure")?;
        validate_non_blank_no_nul(reason, "unsupported.reason")?;
        let refusal = BranchUnsupportedDecomposition::new(
            measure,
            scenario_digest,
            &baseline.derivation_digest,
            &baseline.result_digest,
            branch_result_digest,
            reason,
        );
        return Ok((
            BranchDeltaStatus::UnsupportedDecomposition,
            None,
            None,
            Some(refusal),
        ));
    }

    let grain_fields = strategy_grain_fields(request.strategy);
    let transitions = diff_silver_rows(
        &executed.baseline_silver_rows,
        &executed.branch_silver_rows,
        grain_fields,
    )?;
    let silver_transitions: Vec<BranchSilverTransition> = transitions
        .iter()
        .map(BranchSilverTransition::from)
        .collect();

    let mut tracker = ExactTracker::new(request.budget);
    let measure_attribution = compute_measure_attribution(request, &mut tracker)?;

    let explanation = BranchDeltaExplanation {
        version: BRANCH_DELTA_VERSION.to_owned(),
        scenario_digest: scenario_digest.to_owned(),
        baseline_derivation_digest: baseline.derivation_digest.clone(),
        baseline_result_digest: baseline.result_digest.clone(),
        branch_result_digest: branch_result_digest.to_owned(),
        branch_lineage_digest: branch_lineage_digest.to_owned(),
        silver_transitions,
        measure_attribution,
    };

    let status = classify_explanation_status(&explanation)?;
    let delta_digest = compute_branch_delta_digest_hex(&explanation)?;
    Ok((status, Some(delta_digest), Some(explanation), None))
}

const fn strategy_grain_fields(strategy: BranchDeltaStrategy<'_>) -> &[&str] {
    match strategy {
        BranchDeltaStrategy::SilverDiffOnly { grain_fields }
        | BranchDeltaStrategy::AdditiveSum { grain_fields, .. }
        | BranchDeltaStrategy::AdditiveCount { grain_fields, .. }
        | BranchDeltaStrategy::Avg { grain_fields, .. }
        | BranchDeltaStrategy::OrderStat { grain_fields, .. }
        | BranchDeltaStrategy::RankBoundary { grain_fields, .. }
        | BranchDeltaStrategy::AdditiveWithRankBoundary { grain_fields, .. } => grain_fields,
        BranchDeltaStrategy::Unsupported { .. } => &[],
    }
}

fn compute_measure_attribution(
    request: &BranchAttributionRequest<'_>,
    tracker: &mut ExactTracker,
) -> Result<BranchMeasureAttribution, BranchReceiptError> {
    let executed = request.executed;
    match request.strategy {
        BranchDeltaStrategy::SilverDiffOnly { .. } => Ok(BranchMeasureAttribution::SilverOnly),
        BranchDeltaStrategy::AdditiveSum {
            grain_fields,
            group_field,
            measure_field,
            predicate,
        } => {
            let report = reconcile_additive_sum(
                &executed.baseline_silver_rows,
                &executed.branch_silver_rows,
                grain_fields,
                group_field,
                measure_field,
                |row| predicate.is_none_or(|p| p(row)),
                tracker,
            )?;
            Ok(BranchMeasureAttribution::AdditiveSum {
                group_field: group_field.to_owned(),
                measure_field: measure_field.to_owned(),
                report: CanonicalAdditiveDelta::from_report(&report)?,
            })
        }
        BranchDeltaStrategy::AdditiveCount {
            grain_fields,
            group_field,
            predicate,
        } => {
            let report = reconcile_additive_count(
                &executed.baseline_silver_rows,
                &executed.branch_silver_rows,
                grain_fields,
                group_field,
                |row| predicate.is_none_or(|p| p(row)),
                tracker,
            )?;
            Ok(BranchMeasureAttribution::AdditiveCount {
                group_field: group_field.to_owned(),
                report: CanonicalAdditiveDelta::from_report(&report)?,
            })
        }
        BranchDeltaStrategy::Avg { .. }
        | BranchDeltaStrategy::OrderStat { .. }
        | BranchDeltaStrategy::RankBoundary { .. }
        | BranchDeltaStrategy::AdditiveWithRankBoundary { .. } => {
            compute_nonlinear_or_ranked_attribution(request, tracker)
        }
        BranchDeltaStrategy::Unsupported { .. } => Err(BranchReceiptError::StructuralViolation {
            field: "strategy".to_owned(),
            reason: "unsupported strategy must be handled prior to measure attribution".to_owned(),
        }),
    }
}

fn compute_nonlinear_or_ranked_attribution(
    request: &BranchAttributionRequest<'_>,
    tracker: &mut ExactTracker,
) -> Result<BranchMeasureAttribution, BranchReceiptError> {
    let executed = request.executed;
    match request.strategy {
        BranchDeltaStrategy::Avg {
            measure_field,
            predicate,
            ..
        } => {
            let before = filter_rows(&executed.baseline_silver_rows, predicate);
            let after = filter_rows(&executed.branch_silver_rows, predicate);
            let avg = explain_avg_delta(&before, &after, measure_field, tracker)?;
            Ok(BranchMeasureAttribution::Avg {
                measure_field: measure_field.to_owned(),
                avg: Box::new(CanonicalAvgDelta::from_avg_delta(&avg)?),
            })
        }
        BranchDeltaStrategy::OrderStat {
            stat,
            grain_fields,
            measure_field,
            predicate,
        } => {
            let before = filter_rows(&executed.baseline_silver_rows, predicate);
            let after = filter_rows(&executed.branch_silver_rows, predicate);
            let os = explain_order_stat_delta(
                stat,
                &before,
                &after,
                grain_fields,
                measure_field,
                tracker,
            )?;
            Ok(BranchMeasureAttribution::OrderStat {
                measure_field: measure_field.to_owned(),
                order_stat: CanonicalOrderStatDelta::from_order_stat_delta(&os)?,
            })
        }
        BranchDeltaStrategy::RankBoundary {
            rank_field, limit, ..
        } => {
            let rank = compute_rank_boundary(executed, rank_field, limit)?;
            Ok(BranchMeasureAttribution::RankBoundary { rank })
        }
        BranchDeltaStrategy::AdditiveWithRankBoundary {
            grain_fields,
            group_field,
            measure_field,
            rank_field,
            limit,
            predicate,
        } => {
            let report = reconcile_additive_sum(
                &executed.baseline_silver_rows,
                &executed.branch_silver_rows,
                grain_fields,
                group_field,
                measure_field,
                |row| predicate.is_none_or(|p| p(row)),
                tracker,
            )?;
            let rank = compute_rank_boundary(executed, rank_field, limit)?;
            Ok(BranchMeasureAttribution::AdditiveWithRankBoundary {
                group_field: group_field.to_owned(),
                measure_field: measure_field.to_owned(),
                additive: CanonicalAdditiveDelta::from_report(&report)?,
                rank,
            })
        }
        _ => Err(BranchReceiptError::StructuralViolation {
            field: "strategy".to_owned(),
            reason: "unexpected strategy in nonlinear/ranked dispatcher".to_owned(),
        }),
    }
}

fn compute_rank_boundary(
    executed: &ExecutedBranch,
    rank_field: &str,
    limit: usize,
) -> Result<CanonicalRankBoundaryDelta, BranchReceiptError> {
    let before_ranked = extract_rank_keys("from", &executed.baseline_rows, rank_field)?;
    let after_ranked = extract_rank_keys("to", &executed.branch_rows, rank_field)?;
    let rank = explain_rank_boundary_delta(&before_ranked, &after_ranked, limit);
    Ok(CanonicalRankBoundaryDelta::from(&rank))
}

fn filter_rows(rows: &[Row], predicate: Option<RowPredicate<'_>>) -> Vec<Row> {
    match predicate {
        Some(pred) => rows.iter().filter(|row| pred(row)).cloned().collect(),
        None => rows.to_vec(),
    }
}

fn extract_rank_keys(
    side: &'static str,
    rows: &[Row],
    rank_field: &str,
) -> Result<Vec<String>, DeltaError> {
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let val = row
            .fields
            .get(rank_field)
            .ok_or_else(|| DeltaError::MissingField {
                side,
                field_id: rank_field.to_owned(),
            })?;
        keys.push(format_grain_value(val));
    }
    Ok(keys)
}

fn validate_source_history_digest(
    source_history_digest: Option<&str>,
) -> Result<(), BranchReceiptError> {
    let Some(digest) = source_history_digest else {
        return Err(BranchReceiptError::OperationTokenRejected {
            detail: "source rehearsal admission token must bind sourceHistoryDigest".to_owned(),
        });
    };
    validate_sha256_hex(digest, "token.sourceHistoryDigest")
}

fn validate_subject_evidence_catalog_digest(
    subject_evidence_catalog_digest: Option<&str>,
    expected_evidence_catalog_digest: &str,
) -> Result<(), BranchReceiptError> {
    let Some(subj_ev_cat) = subject_evidence_catalog_digest else {
        return Err(BranchReceiptError::OperationTokenRejected {
            detail: "source rehearsal admission token subject must bind evidenceCatalogDigest"
                .to_owned(),
        });
    };
    check_eq(
        "evidenceCatalogDigest",
        subj_ev_cat,
        expected_evidence_catalog_digest,
    )
}

fn check_eq(field: &'static str, expected: &str, observed: &str) -> Result<(), BranchReceiptError> {
    if observed != expected {
        return Err(BranchReceiptError::BindingMismatch {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn i4_missing_source_history_digest_and_evidence_catalog_digest_fail_closed() {
        let valid_digest = "ab".repeat(32);
        let alt_digest = "cd".repeat(32);

        assert!(matches!(
            validate_source_history_digest(None),
            Err(BranchReceiptError::OperationTokenRejected { .. })
        ));
        assert!(validate_source_history_digest(Some("not-hex")).is_err());
        assert!(validate_source_history_digest(Some(&valid_digest)).is_ok());

        assert!(matches!(
            validate_subject_evidence_catalog_digest(None, &valid_digest),
            Err(BranchReceiptError::OperationTokenRejected { .. })
        ));
        assert!(matches!(
            validate_subject_evidence_catalog_digest(Some(&alt_digest), &valid_digest),
            Err(BranchReceiptError::BindingMismatch {
                field: "evidenceCatalogDigest",
                ..
            })
        ));
        assert!(
            validate_subject_evidence_catalog_digest(Some(&valid_digest), &valid_digest).is_ok()
        );
    }
}
