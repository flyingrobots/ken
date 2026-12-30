//! Fail-closed structural, semantic, binding, and cycle verifiers for
//! `ken.scenario/v1`, `ken.branch-trace/v1`, `ken.branch-lineage/v1`,
//! `ken.branch-delta/v1`, and `ken.branch-receipt/v1` (`RFC 13 §3`, `T04`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::MAX_SAFE_INT;
use ken_compiler::DEFAULT_EXECUTION_PROFILE;
use ken_exec::{
    DerivationReceipt, ExecutedBranch, Row, canonical_result_digest_hex, verify_derivation_receipt,
};
use ken_history::{AssertionId, AssertionOverlay, compute_assertion_overlay_digest};
use ken_numeric::{ExactBigInt, ExactBudget, ExactTracker, NumericProfile, profile_digest_hex};

use crate::branch_receipt::codec::{
    compute_branch_delta_digest_hex, compute_branch_lineage_digest_hex,
    compute_branch_receipt_digest, compute_branch_trace_digest_hex, compute_scenario_digest,
    decode_branch_receipt_json,
};
use crate::branch_receipt::error::BranchReceiptError;
use crate::branch_receipt::{
    BRANCH_DELTA_VERSION, BRANCH_LINEAGE_VERSION, BRANCH_RECEIPT_VERSION, BRANCH_TRACE_VERSION,
    BranchAttribution, BranchDeltaExplanation, BranchDeltaStatus, BranchLineageRecord,
    BranchMeasureAttribution, BranchReceipt, BranchReceiptDigest, BranchSilverTransition,
    BranchTraceAssertionRef, BranchTraceDisposition, BranchTraceFactRecord, BranchTraceRecord,
    BranchTransitionKind, CanonicalAdditiveDelta, CanonicalAvgDelta, CanonicalContributionKind,
    CanonicalContributionReason, CanonicalOrderStatDelta, CanonicalRankBoundaryDelta,
    SCENARIO_VERSION, ScenarioDigest, ScenarioIdentity, TaggedExactInt,
    aggregate_contribution_totals,
};
use crate::diff::DeltaError;
use crate::nonlinear::{CODE_DECOMPOSITION_UNSUPPORTED, explain_rank_boundary_delta};

/// Independently supplied artifacts and expected commitments used by
/// [`verify_branch_receipt_against_artifacts`] to authenticate a private branch receipt
/// without trusting any self-signed field (`RFC 13 §3`, `T04`).
#[derive(Clone, Copy)]
pub struct BranchVerificationInputs<'a> {
    /// Expected lowercase 64-hex `artifactDigest` of the parent artifact.
    pub expected_parent_artifact_digest: &'a str,
    /// Observed baseline [`DerivationReceipt`] verified against `baseline_rows`.
    pub baseline_receipt: &'a DerivationReceipt,
    /// Observed baseline query output rows.
    pub baseline_rows: &'a [Row],
    /// Counterfactual branch query output rows.
    pub branch_rows: &'a [Row],
    /// Applied validated `ken.assertion-overlay/v1` overlay.
    pub overlay: &'a AssertionOverlay,
    /// Canonical `ken.branch-trace/v1` record.
    pub trace: &'a BranchTraceRecord,
    /// Canonical `ken.branch-lineage/v1` record.
    pub lineage: &'a BranchLineageRecord,
    /// Expected lowercase 64-hex `data-query-ir/v1` digest.
    pub expected_query_ir_digest: &'a str,
    /// Expected lowercase 64-hex `wesley-data-catalog/v2` digest.
    pub expected_catalog_digest: &'a str,
    /// Expected lowercase 64-hex `ken.evidence-catalog/v1` digest.
    pub expected_evidence_catalog_digest: &'a str,
    /// Expected lowercase 64-hex ratified numeric profile digest.
    pub expected_numeric_profile_digest: &'a str,
    /// Expected execution profile identifier (must equal `"ken.exec/v1"`).
    pub expected_execution_profile: &'a str,
    /// Expected lowercase 64-hex resolution profile digest.
    pub expected_resolution_profile_digest: &'a str,
    /// Expected lowercase 64-hex `ken.evidence-scope/v1` digest.
    pub expected_scope_digest: &'a str,
    /// Expected lowercase 64-hex `ken.evidence-footprint/v1` digest.
    pub expected_footprint_digest: &'a str,
    /// Expected lowercase 64-hex `ken.coverage-decision/v1` digest.
    pub expected_coverage_decision_digest: &'a str,
    /// Optional `ken.branch-delta/v1` explanation (`None` iff `UnsupportedDecomposition`).
    pub explanation: Option<&'a BranchDeltaExplanation>,
}

/// Expected external bindings for verifying a complete [`BranchAttribution`] against its
/// underlying [`ExecutedBranch`] (`T04`).
#[derive(Clone, Copy)]
pub struct BranchExpectedBindings<'a> {
    /// Expected lowercase 64-hex `artifactDigest` of the parent artifact.
    pub parent_artifact_digest: &'a str,
    /// Applied validated `ken.assertion-overlay/v1` overlay.
    pub overlay: &'a AssertionOverlay,
    /// Expected lowercase 64-hex `ken.evidence-catalog/v1` digest.
    pub evidence_catalog_digest: &'a str,
    /// Expected lowercase 64-hex resolution profile digest.
    pub resolution_profile_digest: &'a str,
    /// Expected lowercase 64-hex `ken.evidence-scope/v1` digest.
    pub scope_digest: &'a str,
    /// Expected lowercase 64-hex `ken.evidence-footprint/v1` digest.
    pub footprint_digest: &'a str,
    /// Expected lowercase 64-hex `ken.coverage-decision/v1` digest.
    pub coverage_decision_digest: &'a str,
}

/// Validates a `ken.scenario/v1` payload and computes its typed [`ScenarioDigest`].
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on version, digest format, cycle, or JCS errors.
pub fn verify_scenario_identity(
    scenario: &ScenarioIdentity,
) -> Result<ScenarioDigest, BranchReceiptError> {
    if scenario.version != SCENARIO_VERSION {
        return Err(BranchReceiptError::UnsupportedVersion {
            domain: SCENARIO_VERSION,
            found: scenario.version.clone(),
            expected: SCENARIO_VERSION,
        });
    }
    validate_sha256_hex(&scenario.base_cut_digest, "scenario.baseCutDigest")?;
    validate_sha256_hex(&scenario.overlay_digest, "scenario.overlayDigest")?;
    validate_sha256_hex(
        &scenario.resolution_profile_digest,
        "scenario.resolutionProfileDigest",
    )?;
    let digest = compute_scenario_digest(scenario)?;
    if digest.as_str() == scenario.base_cut_digest {
        return Err(BranchReceiptError::CycleDetected {
            field: "scenarioDigest",
            reason: "scenarioDigest must remain distinct from baseCutDigest".to_owned(),
        });
    }
    Ok(digest)
}

/// Independently verifies a `ken.branch-trace/v1` record, enforcing UTF-8 fact ordering,
/// canonical decimal `u64` sequences, separate sorted unique native and hypothetical
/// exclusions, pairwise exclusion disjointness, cross-fact `(run, seq)` uniqueness, and
/// disposition/winner consistency, returning its canonical digest.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on any version, ordering, uniqueness, or disposition violation.
pub fn verify_branch_trace(trace: &BranchTraceRecord) -> Result<String, BranchReceiptError> {
    if trace.version != BRANCH_TRACE_VERSION {
        return Err(BranchReceiptError::UnsupportedVersion {
            domain: BRANCH_TRACE_VERSION,
            found: trace.version.clone(),
            expected: BRANCH_TRACE_VERSION,
        });
    }
    validate_non_blank_no_nul(&trace.scenario_id, "trace.scenarioId")?;
    validate_sha256_hex(&trace.overlay_digest, "trace.overlayDigest")?;
    validate_sha256_hex(&trace.base_cut_digest, "trace.baseCutDigest")?;
    validate_non_blank_no_nul(&trace.provider, "trace.provider")?;
    validate_non_blank_no_nul(&trace.namespace, "trace.namespace")?;
    validate_non_blank_no_nul(&trace.relation, "trace.relation")?;
    validate_sha256_hex(&trace.scope_digest, "trace.scopeDigest")?;

    if trace.facts.is_empty() {
        return Err(BranchReceiptError::StructuralViolation {
            field: "trace.facts".to_owned(),
            reason: "branch trace must contain at least one fact".to_owned(),
        });
    }

    let mut global_ids: BTreeMap<AssertionId, &str> = BTreeMap::new();
    let mut total_hypothetical = 0usize;

    for (idx, fact) in trace.facts.iter().enumerate() {
        if idx > 0 && trace.facts[idx - 1].fact_id >= fact.fact_id {
            return Err(BranchReceiptError::StructuralViolation {
                field: "trace.facts".to_owned(),
                reason: "facts must be strictly sorted and unique by UTF-8 factId".to_owned(),
            });
        }
        total_hypothetical += verify_trace_fact(fact, idx, &mut global_ids)?;
    }

    if total_hypothetical == 0 {
        return Err(BranchReceiptError::StructuralViolation {
            field: "trace.facts".to_owned(),
            reason: "counterfactual branch trace must record at least one hypothetical exclusion"
                .to_owned(),
        });
    }

    compute_branch_trace_digest_hex(trace)
}

fn verify_trace_fact<'a>(
    fact: &'a BranchTraceFactRecord,
    idx: usize,
    global_ids: &mut BTreeMap<AssertionId, &'a str>,
) -> Result<usize, BranchReceiptError> {
    let prefix = format!("trace.facts[{idx}]");
    validate_non_blank_no_nul(&fact.fact_id, &format!("{prefix}.factId"))?;

    let considered_ids =
        parse_unique_assertion_refs(&fact.considered, &format!("{prefix}.considered"), false)?;
    let native_ids = parse_unique_assertion_refs(
        &fact.native_retracted,
        &format!("{prefix}.nativeRetracted"),
        true,
    )?;
    let hyp_ids = parse_unique_assertion_refs(
        &fact.hypothetical_retracted,
        &format!("{prefix}.hypotheticalRetracted"),
        true,
    )?;

    let considered_set: BTreeSet<&AssertionId> = considered_ids.iter().collect();
    let native_set: BTreeSet<&AssertionId> = native_ids.iter().collect();
    let hyp_set: BTreeSet<&AssertionId> = hyp_ids.iter().collect();

    if !native_set.is_disjoint(&hyp_set) {
        return Err(BranchReceiptError::StructuralViolation {
            field: format!("{prefix}.hypotheticalRetracted"),
            reason: "nativeRetracted and hypotheticalRetracted must be disjoint".to_owned(),
        });
    }
    if !considered_set.is_disjoint(&native_set) || !considered_set.is_disjoint(&hyp_set) {
        return Err(BranchReceiptError::StructuralViolation {
            field: format!("{prefix}.considered"),
            reason: "considered candidates must be disjoint from excluded assertions".to_owned(),
        });
    }

    for id in considered_ids
        .iter()
        .chain(native_ids.iter())
        .chain(hyp_ids.iter())
    {
        if let Some(prev_fact) = global_ids.insert(id.clone(), fact.fact_id.as_str()) {
            return Err(BranchReceiptError::StructuralViolation {
                field: format!("{prefix}.factId"),
                reason: format!(
                    "native assertion ({}, {}) appeared under both fact {:?} and {:?}",
                    id.run, id.seq, prev_fact, fact.fact_id
                ),
            });
        }
    }

    verify_trace_fact_disposition(fact, &prefix, &considered_ids)?;
    Ok(hyp_ids.len())
}

fn verify_trace_fact_disposition(
    fact: &BranchTraceFactRecord,
    prefix: &str,
    considered_ids: &[AssertionId],
) -> Result<(), BranchReceiptError> {
    match fact.disposition {
        BranchTraceDisposition::Empty => {
            if fact.winner.is_some()
                || fact.winning_evidence_sha256.is_some()
                || !considered_ids.is_empty()
            {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.disposition"),
                    reason:
                        "empty disposition requires null winner, null winningEvidenceSha256, and empty considered list"
                            .to_owned(),
                });
            }
            if fact.native_retracted.is_empty() && fact.hypothetical_retracted.is_empty() {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.disposition"),
                    reason:
                        "empty disposition requires at least one nativeRetracted or hypotheticalRetracted assertion"
                            .to_owned(),
                });
            }
        }
        BranchTraceDisposition::Asserted | BranchTraceDisposition::Tombstoned => {
            let Some(winner_ref) = &fact.winner else {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.winner"),
                    reason: "asserted or tombstoned disposition requires a winner".to_owned(),
                });
            };
            let winner_id = winner_ref.to_assertion_id()?;
            let Some(ev_sha) = &fact.winning_evidence_sha256 else {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.winningEvidenceSha256"),
                    reason: "asserted or tombstoned disposition requires winningEvidenceSha256"
                        .to_owned(),
                });
            };
            validate_sha256_hex(ev_sha, &format!("{prefix}.winningEvidenceSha256"))?;
            if considered_ids.last() != Some(&winner_id) {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.winner"),
                    reason: "winner must equal the highest-precedence (last) considered candidate"
                        .to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn parse_unique_assertion_refs(
    refs: &[BranchTraceAssertionRef],
    field: &str,
    require_sorted: bool,
) -> Result<Vec<AssertionId>, BranchReceiptError> {
    let mut parsed = Vec::with_capacity(refs.len());
    let mut seen = BTreeSet::new();
    for (idx, item) in refs.iter().enumerate() {
        let id = item
            .to_assertion_id()
            .map_err(|err| BranchReceiptError::StructuralViolation {
                field: format!("{field}[{idx}]"),
                reason: err.to_string(),
            })?;
        if require_sorted
            && let Some(prev) = parsed.last()
            && prev >= &id
        {
            return Err(BranchReceiptError::StructuralViolation {
                field: field.to_owned(),
                reason: "assertion list must be strictly sorted and unique by (run, seq)"
                    .to_owned(),
            });
        }
        if !seen.insert(id.clone()) {
            return Err(BranchReceiptError::StructuralViolation {
                field: field.to_owned(),
                reason: format!("duplicate assertion reference ({}, {})", id.run, id.seq),
            });
        }
        parsed.push(id);
    }
    Ok(parsed)
}

/// Independently verifies a `ken.branch-lineage/v1` record, enforcing contiguous output
/// ordinals (`0..rowCount`), non-blank/NUL-free references, and strictly sorted unique
/// `evidenceRefs` per row, returning its canonical digest.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on any version, count, ordinal, or ordering violation.
pub fn verify_branch_lineage(lineage: &BranchLineageRecord) -> Result<String, BranchReceiptError> {
    if lineage.version != BRANCH_LINEAGE_VERSION {
        return Err(BranchReceiptError::UnsupportedVersion {
            domain: BRANCH_LINEAGE_VERSION,
            found: lineage.version.clone(),
            expected: BRANCH_LINEAGE_VERSION,
        });
    }
    if lineage.row_count != lineage.rows.len() {
        return Err(BranchReceiptError::StructuralViolation {
            field: "lineage.rowCount".to_owned(),
            reason: format!(
                "rowCount {} disagreed with rows.len() {}",
                lineage.row_count,
                lineage.rows.len()
            ),
        });
    }
    check_safe_usize(lineage.row_count, "lineage.rowCount")?;

    for (expected_ordinal, row) in lineage.rows.iter().enumerate() {
        if row.ordinal != expected_ordinal {
            return Err(BranchReceiptError::StructuralViolation {
                field: format!("lineage.rows[{expected_ordinal}].ordinal"),
                reason: format!(
                    "expected contiguous ordinal {expected_ordinal}, found {}",
                    row.ordinal
                ),
            });
        }
        for (ref_idx, ev) in row.evidence_refs.iter().enumerate() {
            validate_non_blank_no_nul(
                ev,
                &format!("lineage.rows[{expected_ordinal}].evidenceRefs[{ref_idx}]"),
            )?;
        }
        validate_strictly_sorted_unique(
            &row.evidence_refs,
            &format!("lineage.rows[{expected_ordinal}].evidenceRefs"),
        )?;
    }

    compute_branch_lineage_digest_hex(lineage)
}

/// Independently verifies a `ken.branch-delta/v1` explanation record, checking digest
/// formats, sorted Silver transitions, exact additive contribution sums, nonlinear
/// rational identities, and rank boundary invariants, returning its canonical digest.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on any version, structural, or reconciliation violation.
pub fn verify_branch_delta_explanation(
    explanation: &BranchDeltaExplanation,
) -> Result<String, BranchReceiptError> {
    if explanation.version != BRANCH_DELTA_VERSION {
        return Err(BranchReceiptError::UnsupportedVersion {
            domain: BRANCH_DELTA_VERSION,
            found: explanation.version.clone(),
            expected: BRANCH_DELTA_VERSION,
        });
    }
    validate_sha256_hex(&explanation.scenario_digest, "delta.scenarioDigest")?;
    validate_sha256_hex(
        &explanation.baseline_derivation_digest,
        "delta.baselineDerivationDigest",
    )?;
    validate_sha256_hex(
        &explanation.baseline_result_digest,
        "delta.baselineResultDigest",
    )?;
    validate_sha256_hex(
        &explanation.branch_result_digest,
        "delta.branchResultDigest",
    )?;
    validate_sha256_hex(
        &explanation.branch_lineage_digest,
        "delta.branchLineageDigest",
    )?;

    verify_silver_transitions(&explanation.silver_transitions)?;
    verify_measure_attribution(&explanation.measure_attribution)?;
    if classify_explanation_status(explanation)? == BranchDeltaStatus::ZeroDelta
        && explanation.baseline_result_digest != explanation.branch_result_digest
    {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.branchResultDigest".to_owned(),
            reason:
                "zero_delta explanation requires baselineResultDigest to equal branchResultDigest"
                    .to_owned(),
        });
    }
    compute_branch_delta_digest_hex(explanation)
}

fn verify_silver_transitions(
    transitions: &[BranchSilverTransition],
) -> Result<(), BranchReceiptError> {
    for (idx, t) in transitions.iter().enumerate() {
        let prefix = format!("delta.silverTransitions[{idx}]");
        validate_non_blank_no_nul(&t.grain_key, &format!("{prefix}.grainKey"))?;
        if idx > 0 && transitions[idx - 1].grain_key >= t.grain_key {
            return Err(BranchReceiptError::StructuralViolation {
                field: "delta.silverTransitions".to_owned(),
                reason: "silverTransitions must be strictly sorted and unique by grainKey"
                    .to_owned(),
            });
        }
        validate_ref_list(&t.before_evidence, &format!("{prefix}.beforeEvidence"))?;
        validate_ref_list(&t.after_evidence, &format!("{prefix}.afterEvidence"))?;
        match t.kind {
            BranchTransitionKind::AbsentToPresent if !t.before_evidence.is_empty() => {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.beforeEvidence"),
                    reason: "absent_to_present transition must have empty beforeEvidence"
                        .to_owned(),
                });
            }
            BranchTransitionKind::PresentToAbsent if !t.after_evidence.is_empty() => {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.afterEvidence"),
                    reason: "present_to_absent transition must have empty afterEvidence".to_owned(),
                });
            }
            BranchTransitionKind::ChangedEvidenceOnly if t.before_evidence == t.after_evidence => {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.kind"),
                    reason:
                        "changed_evidence_only transition requires distinct before/after evidence"
                            .to_owned(),
                });
            }
            _ => {}
        }
    }
    Ok(())
}

fn verify_measure_attribution(
    attribution: &BranchMeasureAttribution,
) -> Result<(), BranchReceiptError> {
    match attribution {
        BranchMeasureAttribution::SilverOnly => Ok(()),
        BranchMeasureAttribution::AdditiveSum {
            group_field,
            measure_field,
            report,
        } => {
            validate_non_blank_no_nul(group_field, "delta.measureAttribution.groupField")?;
            validate_non_blank_no_nul(measure_field, "delta.measureAttribution.measureField")?;
            verify_canonical_additive(report, "delta.measureAttribution.report", false)
        }
        BranchMeasureAttribution::AdditiveCount {
            group_field,
            report,
        } => {
            validate_non_blank_no_nul(group_field, "delta.measureAttribution.groupField")?;
            verify_canonical_additive(report, "delta.measureAttribution.report", true)
        }
        BranchMeasureAttribution::Avg { measure_field, avg } => {
            validate_non_blank_no_nul(measure_field, "delta.measureAttribution.measureField")?;
            verify_canonical_avg(avg)
        }
        BranchMeasureAttribution::OrderStat {
            measure_field,
            order_stat,
        } => {
            validate_non_blank_no_nul(measure_field, "delta.measureAttribution.measureField")?;
            verify_canonical_order_stat(order_stat)
        }
        BranchMeasureAttribution::RankBoundary { rank } => verify_canonical_rank(rank),
        BranchMeasureAttribution::AdditiveWithRankBoundary {
            group_field,
            measure_field,
            additive,
            rank,
        } => {
            validate_non_blank_no_nul(group_field, "delta.measureAttribution.groupField")?;
            validate_non_blank_no_nul(measure_field, "delta.measureAttribution.measureField")?;
            verify_canonical_additive(additive, "delta.measureAttribution.additive", false)?;
            verify_canonical_rank(rank)
        }
    }
}

fn verify_canonical_additive(
    report: &CanonicalAdditiveDelta,
    prefix: &str,
    is_count: bool,
) -> Result<(), BranchReceiptError> {
    if !report.all_reconciled {
        return Err(BranchReceiptError::StructuralViolation {
            field: format!("{prefix}.allReconciled"),
            reason: "additive delta report must have allReconciled = true".to_owned(),
        });
    }
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let zero = ExactBigInt::zero();
    for (idx, c) in report.contributions.iter().enumerate() {
        verify_canonical_contribution(c, idx, prefix, is_count, &mut tracker)?;
    }

    let summed = aggregate_contribution_totals(&report.contributions, &mut tracker)?;
    let mut known_groups = BTreeSet::new();

    for (idx, g) in report.group_reconciliations.iter().enumerate() {
        let g_prefix = format!("{prefix}.groupReconciliations[{idx}]");
        validate_non_blank_no_nul(&g.group_key, &format!("{g_prefix}.groupKey"))?;
        if idx > 0 && report.group_reconciliations[idx - 1].group_key >= g.group_key {
            return Err(BranchReceiptError::StructuralViolation {
                field: format!("{prefix}.groupReconciliations"),
                reason: "groupReconciliations must be strictly sorted and unique by groupKey"
                    .to_owned(),
            });
        }
        if !g.reconciled {
            return Err(BranchReceiptError::StructuralViolation {
                field: format!("{g_prefix}.reconciled"),
                reason: "every group reconciliation must have reconciled = true".to_owned(),
            });
        }
        let before = match &g.before_total {
            Some(v) => parse_tagged_int(v, &format!("{g_prefix}.beforeTotal"), &mut tracker)?,
            None => ExactBigInt::zero(),
        };
        let after = match &g.after_total {
            Some(v) => parse_tagged_int(v, &format!("{g_prefix}.afterTotal"), &mut tracker)?,
            None => ExactBigInt::zero(),
        };
        if is_count && before < zero {
            return Err(BranchReceiptError::StructuralViolation {
                field: format!("{g_prefix}.beforeTotal"),
                reason: "additive count beforeTotal must be non-negative".to_owned(),
            });
        }
        if is_count && after < zero {
            return Err(BranchReceiptError::StructuralViolation {
                field: format!("{g_prefix}.afterTotal"),
                reason: "additive count afterTotal must be non-negative".to_owned(),
            });
        }
        let expected_delta = parse_tagged_int(
            &g.expected_delta,
            &format!("{g_prefix}.expectedDelta"),
            &mut tracker,
        )?;
        let sum_contrib = parse_tagged_int(
            &g.sum_of_contributions,
            &format!("{g_prefix}.sumOfContributions"),
            &mut tracker,
        )?;
        let recomputed_expected = after.sub(&before, &mut tracker).map_err(DeltaError::from)?;
        let recomputed_sum = summed.get(&g.group_key).unwrap_or(&zero);
        if expected_delta != recomputed_expected
            || sum_contrib != *recomputed_sum
            || sum_contrib != expected_delta
        {
            return Err(BranchReceiptError::StructuralViolation {
                field: g_prefix,
                reason: format!(
                    "additive reconciliation arithmetic failed for group {:?}",
                    g.group_key
                ),
            });
        }
        known_groups.insert(g.group_key.as_str());
    }

    for group_key in summed.keys() {
        if !known_groups.contains(group_key.as_str()) {
            return Err(BranchReceiptError::StructuralViolation {
                field: format!("{prefix}.groupReconciliations"),
                reason: format!("missing group reconciliation for contributed group {group_key:?}"),
            });
        }
    }
    Ok(())
}

fn verify_canonical_contribution(
    c: &crate::branch_receipt::CanonicalContribution,
    idx: usize,
    prefix: &str,
    is_count: bool,
    tracker: &mut ExactTracker,
) -> Result<(), BranchReceiptError> {
    validate_non_blank_no_nul(
        &c.grain_key,
        &format!("{prefix}.contributions[{idx}].grainKey"),
    )?;
    validate_non_blank_no_nul(
        &c.group_key,
        &format!("{prefix}.contributions[{idx}].groupKey"),
    )?;
    validate_ref_list(
        &c.evidence_refs,
        &format!("{prefix}.contributions[{idx}].evidenceRefs"),
    )?;
    let delta_val = parse_tagged_int(
        &c.delta,
        &format!("{prefix}.contributions[{idx}].delta"),
        tracker,
    )?;
    let expected_kind = expected_contribution_kind(c.reason);
    if c.kind != expected_kind {
        return Err(BranchReceiptError::StructuralViolation {
            field: format!("{prefix}.contributions[{idx}].reason"),
            reason: format!(
                "contribution reason {:?} is incompatible with kind {:?}",
                c.reason, c.kind
            ),
        });
    }
    let zero = ExactBigInt::zero();
    match c.kind {
        CanonicalContributionKind::EvidenceOnly if delta_val != zero => {
            Err(BranchReceiptError::StructuralViolation {
                field: format!("{prefix}.contributions[{idx}].delta"),
                reason: "evidence_only contribution must carry zero numeric delta".to_owned(),
            })
        }
        CanonicalContributionKind::Credit if is_count => {
            let plus_one = ExactBigInt::from_i128(1, tracker).map_err(DeltaError::from)?;
            if delta_val != plus_one {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.contributions[{idx}].delta"),
                    reason: "additive count credit contribution must carry delta +1".to_owned(),
                });
            }
            Ok(())
        }
        CanonicalContributionKind::Debit if is_count => {
            let minus_one = ExactBigInt::from_i128(-1, tracker).map_err(DeltaError::from)?;
            if delta_val != minus_one {
                return Err(BranchReceiptError::StructuralViolation {
                    field: format!("{prefix}.contributions[{idx}].delta"),
                    reason: "additive count debit contribution must carry delta -1".to_owned(),
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn verify_canonical_avg(avg: &CanonicalAvgDelta) -> Result<(), BranchReceiptError> {
    if avg.has_unique_per_row_attribution {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.avg.hasUniquePerRowAttribution".to_owned(),
            reason: "AVG must never claim unique per-row causal attribution".to_owned(),
        });
    }
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let bn = parse_tagged_int(&avg.before_numerator, "avg.beforeNumerator", &mut tracker)?;
    let bd = parse_tagged_int(
        &avg.before_denominator,
        "avg.beforeDenominator",
        &mut tracker,
    )?;
    let an = parse_tagged_int(&avg.after_numerator, "avg.afterNumerator", &mut tracker)?;
    let ad = parse_tagged_int(&avg.after_denominator, "avg.afterDenominator", &mut tracker)?;
    let nd = parse_tagged_int(&avg.numerator_delta, "avg.numeratorDelta", &mut tracker)?;
    let dd = parse_tagged_int(&avg.denominator_delta, "avg.denominatorDelta", &mut tracker)?;

    let zero = ExactBigInt::zero();
    if bd < zero {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.avg.beforeDenominator".to_owned(),
            reason: "AVG beforeDenominator must be non-negative".to_owned(),
        });
    }
    if ad < zero {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.avg.afterDenominator".to_owned(),
            reason: "AVG afterDenominator must be non-negative".to_owned(),
        });
    }

    if an.sub(&bn, &mut tracker).map_err(DeltaError::from)? != nd
        || ad.sub(&bd, &mut tracker).map_err(DeltaError::from)? != dd
    {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.avg".to_owned(),
            reason: "AVG numerator or denominator delta disagreed with before/after totals"
                .to_owned(),
        });
    }
    verify_avg_ratio(
        &bn,
        &bd,
        avg.before_avg.as_ref(),
        "avg.beforeAvg",
        &mut tracker,
    )?;
    verify_avg_ratio(
        &an,
        &ad,
        avg.after_avg.as_ref(),
        "avg.afterAvg",
        &mut tracker,
    )?;
    Ok(())
}

fn verify_avg_ratio(
    num: &ExactBigInt,
    den: &ExactBigInt,
    observed: Option<&crate::branch_receipt::TaggedExactRational>,
    field: &str,
    tracker: &mut ExactTracker,
) -> Result<(), BranchReceiptError> {
    let zero = ExactBigInt::zero();
    if *den == zero {
        if observed.is_some() {
            return Err(BranchReceiptError::StructuralViolation {
                field: field.to_owned(),
                reason: "AVG with zero denominator must be null".to_owned(),
            });
        }
        return Ok(());
    }
    let Some(obs) = observed else {
        return Err(BranchReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "AVG with non-zero denominator must carry a reduced rational".to_owned(),
        });
    };
    if obs.type_tag != ken_canon::EXACT_RATIONAL_TAG {
        return Err(BranchReceiptError::StructuralViolation {
            field: format!("{field}.$type"),
            reason: format!(
                "expected {:?}, found {:?}",
                ken_canon::EXACT_RATIONAL_TAG,
                obs.type_tag
            ),
        });
    }
    let expected = num.div_rational(den, tracker).map_err(DeltaError::from)?;
    if obs.num != expected.num_string() || obs.den != expected.den_string() {
        return Err(BranchReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: format!(
                "reduced AVG rational {}/{} disagreed with expected {}/{}",
                obs.num,
                obs.den,
                expected.num_string(),
                expected.den_string()
            ),
        });
    }
    Ok(())
}

fn verify_canonical_order_stat(stat: &CanonicalOrderStatDelta) -> Result<(), BranchReceiptError> {
    if stat.has_unique_per_row_attribution {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.orderStat.hasUniquePerRowAttribution".to_owned(),
            reason: "order statistics must never claim unique per-row causal attribution"
                .to_owned(),
        });
    }
    validate_ref_list(
        &stat.added_contributors,
        "delta.measureAttribution.orderStat.addedContributors",
    )?;
    validate_ref_list(
        &stat.removed_contributors,
        "delta.measureAttribution.orderStat.removedContributors",
    )?;
    validate_ref_list(
        &stat.changed_contributors,
        "delta.measureAttribution.orderStat.changedContributors",
    )?;
    let added: BTreeSet<&str> = stat.added_contributors.iter().map(String::as_str).collect();
    let removed: BTreeSet<&str> = stat
        .removed_contributors
        .iter()
        .map(String::as_str)
        .collect();
    let changed: BTreeSet<&str> = stat
        .changed_contributors
        .iter()
        .map(String::as_str)
        .collect();
    if !added.is_disjoint(&removed)
        || !added.is_disjoint(&changed)
        || !removed.is_disjoint(&changed)
    {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.orderStat".to_owned(),
            reason: "addedContributors, removedContributors, and changedContributors must be pairwise disjoint"
                .to_owned(),
        });
    }
    Ok(())
}

fn verify_canonical_rank(rank: &CanonicalRankBoundaryDelta) -> Result<(), BranchReceiptError> {
    check_safe_usize(rank.limit, "delta.measureAttribution.rank.limit")?;
    if rank.before_ranking.len() > rank.limit {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.rank.beforeRanking".to_owned(),
            reason: "beforeRanking length exceeds declared limit".to_owned(),
        });
    }
    if rank.after_ranking.len() > rank.limit {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.rank.afterRanking".to_owned(),
            reason: "afterRanking length exceeds declared limit".to_owned(),
        });
    }
    validate_ref_list(&rank.entered, "delta.measureAttribution.rank.entered")?;
    validate_ref_list(&rank.exited, "delta.measureAttribution.rank.exited")?;
    validate_ref_list(&rank.reordered, "delta.measureAttribution.rank.reordered")?;
    let mut seen_before = BTreeSet::new();
    for (idx, k) in rank.before_ranking.iter().enumerate() {
        validate_non_blank_no_nul(
            k,
            &format!("delta.measureAttribution.rank.beforeRanking[{idx}]"),
        )?;
        if !seen_before.insert(k.as_str()) {
            return Err(BranchReceiptError::StructuralViolation {
                field: "delta.measureAttribution.rank.beforeRanking".to_owned(),
                reason: format!("duplicate key {k:?} in beforeRanking"),
            });
        }
    }
    let mut seen_after = BTreeSet::new();
    for (idx, k) in rank.after_ranking.iter().enumerate() {
        validate_non_blank_no_nul(
            k,
            &format!("delta.measureAttribution.rank.afterRanking[{idx}]"),
        )?;
        if !seen_after.insert(k.as_str()) {
            return Err(BranchReceiptError::StructuralViolation {
                field: "delta.measureAttribution.rank.afterRanking".to_owned(),
                reason: format!("duplicate key {k:?} in afterRanking"),
            });
        }
    }
    let expected = CanonicalRankBoundaryDelta::from(&explain_rank_boundary_delta(
        &rank.before_ranking,
        &rank.after_ranking,
        rank.limit,
    ));
    if rank.entered != expected.entered
        || rank.exited != expected.exited
        || rank.reordered != expected.reordered
    {
        return Err(BranchReceiptError::StructuralViolation {
            field: "delta.measureAttribution.rank".to_owned(),
            reason: "entered, exited, and reordered must match canonical derivation from beforeRanking, afterRanking, and limit"
                .to_owned(),
        });
    }
    Ok(())
}

const fn expected_contribution_kind(
    reason: CanonicalContributionReason,
) -> CanonicalContributionKind {
    match reason {
        CanonicalContributionReason::NewArrival
        | CanonicalContributionReason::WhereEntered
        | CanonicalContributionReason::GroupMoveCredit
        | CanonicalContributionReason::ValueCorrectedCredit => CanonicalContributionKind::Credit,
        CanonicalContributionReason::Removed
        | CanonicalContributionReason::WhereExited
        | CanonicalContributionReason::GroupMoveDebit
        | CanonicalContributionReason::ValueCorrectedDebit => CanonicalContributionKind::Debit,
        CanonicalContributionReason::EvidenceChanged => CanonicalContributionKind::EvidenceOnly,
    }
}

/// Independently verifies a private `ken.branch-receipt/v1` commitment, enforcing all
/// structural, format, profile, `ken.scenario/v1` recomputation, `deltaStatus`/`deltaDigest`
/// nullability, and acyclic-identity invariants.
///
/// Fails closed on forged self-signed receipts and returns the independently computed
/// [`BranchReceiptDigest`].
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on any version, structural, profile, scenario, nullability,
/// or cycle violation.
pub fn verify_branch_receipt(
    receipt: &BranchReceipt,
) -> Result<BranchReceiptDigest, BranchReceiptError> {
    if receipt.version != BRANCH_RECEIPT_VERSION {
        return Err(BranchReceiptError::UnsupportedVersion {
            domain: BRANCH_RECEIPT_VERSION,
            found: receipt.version.clone(),
            expected: BRANCH_RECEIPT_VERSION,
        });
    }
    if !receipt.is_counterfactual {
        return Err(BranchReceiptError::StructuralViolation {
            field: "isCounterfactual".to_owned(),
            reason: "ken.branch-receipt/v1 requires isCounterfactual = true".to_owned(),
        });
    }
    validate_non_blank_no_nul(&receipt.scenario_id, "scenarioId")?;

    validate_receipt_digests(receipt)?;
    validate_receipt_profiles(receipt)?;

    let scenario = ScenarioIdentity::new(
        receipt.base_cut_digest.clone(),
        receipt.overlay_digest.clone(),
        receipt.resolution_profile_digest.clone(),
    )?;
    let recomputed_scenario = verify_scenario_identity(&scenario)?;
    if receipt.scenario_digest != recomputed_scenario.as_str() {
        return Err(BranchReceiptError::DigestMismatch {
            domain: SCENARIO_VERSION,
            expected: receipt.scenario_digest.clone(),
            computed: recomputed_scenario.into_inner(),
        });
    }

    validate_delta_status_nullability(receipt)?;
    if receipt.delta_status == BranchDeltaStatus::ZeroDelta
        && receipt.baseline_result_digest != receipt.result_digest
    {
        return Err(BranchReceiptError::StructuralViolation {
            field: "deltaStatus".to_owned(),
            reason: "zero_delta requires baselineResultDigest to equal resultDigest".to_owned(),
        });
    }

    let receipt_digest = compute_branch_receipt_digest(receipt)?;
    verify_acyclic_commitments(receipt, &receipt_digest)?;
    Ok(receipt_digest)
}

/// Verifies `receipt` via [`verify_branch_receipt`] and checks that its computed digest
/// equals `expected_digest`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] if verification fails or the digest disagrees.
pub fn verify_branch_receipt_with_expected_digest(
    receipt: &BranchReceipt,
    expected_digest: &str,
) -> Result<BranchReceiptDigest, BranchReceiptError> {
    validate_sha256_hex(expected_digest, "expectedBranchReceiptDigest")?;
    let computed = verify_branch_receipt(receipt)?;
    if computed.as_str() != expected_digest {
        return Err(BranchReceiptError::DigestMismatch {
            domain: BRANCH_RECEIPT_VERSION,
            expected: expected_digest.to_owned(),
            computed: computed.into_inner(),
        });
    }
    Ok(computed)
}

/// Strictly decodes `bytes` as `ken.branch-receipt/v1` and verifies it fail-closed via
/// [`verify_branch_receipt`].
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on strict JSON decode or verification failure.
pub fn verify_branch_receipt_json(
    bytes: &[u8],
) -> Result<(BranchReceipt, BranchReceiptDigest), BranchReceiptError> {
    let receipt = decode_branch_receipt_json(bytes)?;
    let digest = verify_branch_receipt(&receipt)?;
    Ok((receipt, digest))
}

/// Independently verifies `receipt` against every bound parent, overlay, baseline,
/// profile, coverage, trace, lineage, output, and explanation artifact (`RFC 13 §3`, `T04`).
///
/// Fails closed if a parent changes while an old branch commitment is reused, if any
/// bound scope/policy/profile/trace/lineage/outcome differs, or if an explanation is
/// missing/present contrary to `deltaStatus`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on self-verification failure or any artifact mismatch.
pub fn verify_branch_receipt_against_artifacts(
    receipt: &BranchReceipt,
    inputs: &BranchVerificationInputs<'_>,
) -> Result<BranchReceiptDigest, BranchReceiptError> {
    let receipt_digest = verify_branch_receipt(receipt)?;

    verify_derivation_receipt(inputs.baseline_receipt, inputs.baseline_rows).map_err(|err| {
        BranchReceiptError::BaselineReceiptInvalid {
            detail: err.to_string(),
        }
    })?;

    verify_parent_and_semantic_bindings(receipt, inputs)?;
    verify_overlay_and_trace_bindings(receipt, inputs)?;
    verify_lineage_and_result_bindings(receipt, inputs)?;
    verify_explanation_binding(receipt, inputs)?;

    Ok(receipt_digest)
}

/// Independently verifies a complete [`BranchAttribution`] against its expected external
/// bindings and the [`ExecutedBranch`] supplied by `T03`.
///
/// # Errors
///
/// Returns [`BranchReceiptError`] on any binding, digest, trace, lineage, or explanation mismatch.
pub fn verify_branch_attribution(
    attribution: &BranchAttribution,
    expected: &BranchExpectedBindings<'_>,
    executed: &ExecutedBranch,
) -> Result<BranchReceiptDigest, BranchReceiptError> {
    if !executed.is_counterfactual {
        return Err(BranchReceiptError::StructuralViolation {
            field: "executed.isCounterfactual".to_owned(),
            reason: "ExecutedBranch must carry is_counterfactual = true".to_owned(),
        });
    }
    let inputs = BranchVerificationInputs {
        expected_parent_artifact_digest: expected.parent_artifact_digest,
        baseline_receipt: &executed.baseline_receipt,
        baseline_rows: &executed.baseline_rows,
        branch_rows: &executed.branch_rows,
        overlay: expected.overlay,
        trace: &attribution.trace,
        lineage: &attribution.lineage,
        expected_query_ir_digest: &executed.baseline_receipt.query_ir_digest,
        expected_catalog_digest: &executed.baseline_receipt.catalog_digest,
        expected_evidence_catalog_digest: expected.evidence_catalog_digest,
        expected_numeric_profile_digest: &executed.baseline_receipt.numeric_profile_digest,
        expected_execution_profile: &executed.baseline_receipt.execution_profile,
        expected_resolution_profile_digest: expected.resolution_profile_digest,
        expected_scope_digest: expected.scope_digest,
        expected_footprint_digest: expected.footprint_digest,
        expected_coverage_decision_digest: expected.coverage_decision_digest,
        explanation: attribution.explanation.as_ref(),
    };
    let verified_digest = verify_branch_receipt_against_artifacts(&attribution.receipt, &inputs)?;
    verify_executed_branch_headers(attribution, executed)?;
    let expected_trace = BranchTraceRecord::from_resolution_trace(&executed.resolution_trace)?;
    if attribution.trace != expected_trace {
        return Err(BranchReceiptError::BindingMismatch {
            field: "trace",
            expected: compute_branch_trace_digest_hex(&expected_trace)?,
            observed: compute_branch_trace_digest_hex(&attribution.trace)?,
        });
    }
    verify_unsupported_binding(attribution)?;
    if verified_digest != attribution.receipt_digest {
        return Err(BranchReceiptError::DigestMismatch {
            domain: BRANCH_RECEIPT_VERSION,
            expected: attribution.receipt_digest.as_str().to_owned(),
            computed: verified_digest.into_inner(),
        });
    }
    let scenario_digest = verify_scenario_identity(&attribution.scenario)?;
    if scenario_digest != attribution.scenario_digest
        || scenario_digest.as_str() != attribution.receipt.scenario_digest
    {
        return Err(BranchReceiptError::DigestMismatch {
            domain: SCENARIO_VERSION,
            expected: attribution.receipt.scenario_digest.clone(),
            computed: scenario_digest.into_inner(),
        });
    }
    if attribution.baseline_rows != executed.baseline_rows {
        return Err(BranchReceiptError::BindingMismatch {
            field: "baselineRows",
            expected: format!("{} rows", executed.baseline_rows.len()),
            observed: format!("{} rows", attribution.baseline_rows.len()),
        });
    }
    if attribution.branch_rows != executed.branch_rows {
        return Err(BranchReceiptError::BindingMismatch {
            field: "branchRows",
            expected: format!("{} rows", executed.branch_rows.len()),
            observed: format!("{} rows", attribution.branch_rows.len()),
        });
    }
    Ok(verified_digest)
}

fn verify_executed_branch_headers(
    attribution: &BranchAttribution,
    executed: &ExecutedBranch,
) -> Result<(), BranchReceiptError> {
    check_binding(
        "executed.scenarioId",
        &attribution.receipt.scenario_id,
        &executed.scenario_id,
    )?;
    check_binding(
        "executed.overlayDigest",
        &attribution.receipt.overlay_digest,
        &executed.overlay_digest,
    )?;
    check_binding(
        "executed.baseCutId",
        &attribution.receipt.base_cut_digest,
        &executed.base_cut_id,
    )?;
    check_binding(
        "executed.branchResultDigest",
        &attribution.receipt.result_digest,
        &executed.branch_result_digest,
    )?;
    Ok(())
}

fn verify_unsupported_binding(attribution: &BranchAttribution) -> Result<(), BranchReceiptError> {
    match (
        attribution.receipt.delta_status,
        attribution.unsupported.as_ref(),
    ) {
        (BranchDeltaStatus::UnsupportedDecomposition, Some(u)) => {
            check_binding("unsupported.code", CODE_DECOMPOSITION_UNSUPPORTED, &u.code)?;
            validate_non_blank_no_nul(&u.measure, "unsupported.measure")?;
            validate_non_blank_no_nul(&u.reason, "unsupported.reason")?;
            check_binding(
                "unsupported.scenarioDigest",
                &attribution.receipt.scenario_digest,
                &u.scenario_digest,
            )?;
            check_binding(
                "unsupported.baselineDerivationDigest",
                &attribution.receipt.baseline_derivation_digest,
                &u.baseline_derivation_digest,
            )?;
            check_binding(
                "unsupported.baselineResultDigest",
                &attribution.receipt.baseline_result_digest,
                &u.baseline_result_digest,
            )?;
            check_binding(
                "unsupported.branchResultDigest",
                &attribution.receipt.result_digest,
                &u.branch_result_digest,
            )?;
            Ok(())
        }
        (BranchDeltaStatus::UnsupportedDecomposition, None) => {
            Err(BranchReceiptError::BindingMismatch {
                field: "unsupported",
                expected: "Some(BranchUnsupportedDecomposition)".to_owned(),
                observed: "None".to_owned(),
            })
        }
        (
            BranchDeltaStatus::Explained
            | BranchDeltaStatus::EvidenceOnly
            | BranchDeltaStatus::ZeroDelta,
            None,
        ) => Ok(()),
        (
            BranchDeltaStatus::Explained
            | BranchDeltaStatus::EvidenceOnly
            | BranchDeltaStatus::ZeroDelta,
            Some(_),
        ) => Err(BranchReceiptError::BindingMismatch {
            field: "unsupported",
            expected: "None".to_owned(),
            observed: "Some(BranchUnsupportedDecomposition)".to_owned(),
        }),
    }
}

fn validate_receipt_digests(receipt: &BranchReceipt) -> Result<(), BranchReceiptError> {
    validate_sha256_hex(&receipt.scenario_digest, "scenarioDigest")?;
    validate_sha256_hex(&receipt.overlay_digest, "overlayDigest")?;
    validate_sha256_hex(&receipt.parent_artifact_digest, "parentArtifactDigest")?;
    validate_sha256_hex(&receipt.base_cut_digest, "baseCutDigest")?;
    validate_sha256_hex(
        &receipt.baseline_derivation_digest,
        "baselineDerivationDigest",
    )?;
    validate_sha256_hex(&receipt.baseline_result_digest, "baselineResultDigest")?;
    validate_sha256_hex(&receipt.query_ir_digest, "queryIrDigest")?;
    validate_sha256_hex(&receipt.catalog_digest, "catalogDigest")?;
    validate_sha256_hex(&receipt.evidence_catalog_digest, "evidenceCatalogDigest")?;
    validate_sha256_hex(&receipt.numeric_profile_digest, "numericProfileDigest")?;
    validate_sha256_hex(
        &receipt.resolution_profile_digest,
        "resolutionProfileDigest",
    )?;
    validate_sha256_hex(&receipt.scope_digest, "scopeDigest")?;
    validate_sha256_hex(&receipt.footprint_digest, "footprintDigest")?;
    validate_sha256_hex(&receipt.coverage_decision_digest, "coverageDecisionDigest")?;
    validate_sha256_hex(&receipt.resolution_trace_digest, "resolutionTraceDigest")?;
    validate_sha256_hex(&receipt.lineage_digest, "lineageDigest")?;
    validate_sha256_hex(&receipt.result_digest, "resultDigest")?;
    Ok(())
}

fn validate_receipt_profiles(receipt: &BranchReceipt) -> Result<(), BranchReceiptError> {
    if receipt.execution_profile != DEFAULT_EXECUTION_PROFILE {
        return Err(BranchReceiptError::StructuralViolation {
            field: "executionProfile".to_owned(),
            reason: format!(
                "expected {:?}, found {:?}",
                DEFAULT_EXECUTION_PROFILE, receipt.execution_profile
            ),
        });
    }
    let exact_digest =
        profile_digest_hex(NumericProfile::ExactV1).map_err(|err| BranchReceiptError::Codec {
            detail: err.to_string(),
        })?;
    let b64_digest = profile_digest_hex(NumericProfile::Binary64FiniteV1).map_err(|err| {
        BranchReceiptError::Codec {
            detail: err.to_string(),
        }
    })?;
    if receipt.numeric_profile_digest != exact_digest
        && receipt.numeric_profile_digest != b64_digest
    {
        return Err(BranchReceiptError::StructuralViolation {
            field: "numericProfileDigest".to_owned(),
            reason: "numericProfileDigest does not match any ratified v1 numeric profile"
                .to_owned(),
        });
    }
    Ok(())
}

fn validate_delta_status_nullability(receipt: &BranchReceipt) -> Result<(), BranchReceiptError> {
    match (receipt.delta_status, &receipt.delta_digest) {
        (BranchDeltaStatus::UnsupportedDecomposition, None) => Ok(()),
        (BranchDeltaStatus::UnsupportedDecomposition, Some(_)) => {
            Err(BranchReceiptError::StructuralViolation {
                field: "deltaDigest".to_owned(),
                reason: "deltaDigest must be null when deltaStatus is unsupported_decomposition"
                    .to_owned(),
            })
        }
        (
            BranchDeltaStatus::Explained
            | BranchDeltaStatus::EvidenceOnly
            | BranchDeltaStatus::ZeroDelta,
            Some(digest),
        ) => validate_sha256_hex(digest, "deltaDigest"),
        (
            BranchDeltaStatus::Explained
            | BranchDeltaStatus::EvidenceOnly
            | BranchDeltaStatus::ZeroDelta,
            None,
        ) => Err(BranchReceiptError::StructuralViolation {
            field: "deltaDigest".to_owned(),
            reason: format!(
                "deltaDigest must be non-null when deltaStatus is {:?}",
                receipt.delta_status
            ),
        }),
    }
}

fn verify_acyclic_commitments(
    receipt: &BranchReceipt,
    receipt_digest: &BranchReceiptDigest,
) -> Result<(), BranchReceiptError> {
    if receipt.parent_artifact_digest == receipt_digest.as_str() {
        return Err(BranchReceiptError::CycleDetected {
            field: "parentArtifactDigest",
            reason: "branch receipt cannot reference itself as parentArtifactDigest".to_owned(),
        });
    }
    if receipt.baseline_derivation_digest == receipt_digest.as_str() {
        return Err(BranchReceiptError::CycleDetected {
            field: "baselineDerivationDigest",
            reason: "branch receipt cannot reference itself as baselineDerivationDigest".to_owned(),
        });
    }
    if receipt.delta_digest.as_deref() == Some(receipt_digest.as_str()) {
        return Err(BranchReceiptError::CycleDetected {
            field: "deltaDigest",
            reason: "explanation deltaDigest cannot equal branch receipt digest".to_owned(),
        });
    }
    Ok(())
}

fn verify_parent_and_semantic_bindings(
    receipt: &BranchReceipt,
    inputs: &BranchVerificationInputs<'_>,
) -> Result<(), BranchReceiptError> {
    check_binding(
        "parentArtifactDigest",
        inputs.expected_parent_artifact_digest,
        &receipt.parent_artifact_digest,
    )?;
    check_binding(
        "baseCutDigest",
        &inputs.baseline_receipt.cut_digest,
        &receipt.base_cut_digest,
    )?;
    check_binding(
        "baselineDerivationDigest",
        &inputs.baseline_receipt.derivation_digest,
        &receipt.baseline_derivation_digest,
    )?;
    check_binding(
        "baselineResultDigest",
        &inputs.baseline_receipt.result_digest,
        &receipt.baseline_result_digest,
    )?;
    check_binding(
        "queryIrDigest",
        inputs.expected_query_ir_digest,
        &receipt.query_ir_digest,
    )?;
    check_binding(
        "baselineReceipt.queryIrDigest",
        inputs.expected_query_ir_digest,
        &inputs.baseline_receipt.query_ir_digest,
    )?;
    check_binding(
        "catalogDigest",
        inputs.expected_catalog_digest,
        &receipt.catalog_digest,
    )?;
    check_binding(
        "baselineReceipt.catalogDigest",
        inputs.expected_catalog_digest,
        &inputs.baseline_receipt.catalog_digest,
    )?;
    check_binding(
        "evidenceCatalogDigest",
        inputs.expected_evidence_catalog_digest,
        &receipt.evidence_catalog_digest,
    )?;
    check_binding(
        "numericProfileDigest",
        inputs.expected_numeric_profile_digest,
        &receipt.numeric_profile_digest,
    )?;
    check_binding(
        "baselineReceipt.numericProfileDigest",
        inputs.expected_numeric_profile_digest,
        &inputs.baseline_receipt.numeric_profile_digest,
    )?;
    check_binding(
        "executionProfile",
        inputs.expected_execution_profile,
        &receipt.execution_profile,
    )?;
    check_binding(
        "baselineReceipt.executionProfile",
        inputs.expected_execution_profile,
        &inputs.baseline_receipt.execution_profile,
    )?;
    check_binding(
        "resolutionProfileDigest",
        inputs.expected_resolution_profile_digest,
        &receipt.resolution_profile_digest,
    )?;
    check_binding(
        "scopeDigest",
        inputs.expected_scope_digest,
        &receipt.scope_digest,
    )?;
    check_binding(
        "footprintDigest",
        inputs.expected_footprint_digest,
        &receipt.footprint_digest,
    )?;
    check_binding(
        "coverageDecisionDigest",
        inputs.expected_coverage_decision_digest,
        &receipt.coverage_decision_digest,
    )?;
    Ok(())
}

fn verify_overlay_and_trace_bindings(
    receipt: &BranchReceipt,
    inputs: &BranchVerificationInputs<'_>,
) -> Result<(), BranchReceiptError> {
    let overlay_digest = compute_assertion_overlay_digest(inputs.overlay)?;
    check_binding(
        "scenarioId",
        inputs.overlay.scenario_id(),
        &receipt.scenario_id,
    )?;
    check_binding("overlayDigest", &overlay_digest, &receipt.overlay_digest)?;
    check_binding(
        "overlay.baseCutDigest",
        &receipt.base_cut_digest,
        inputs.overlay.base_cut_digest(),
    )?;
    check_binding(
        "overlay.scopeDigest",
        &receipt.scope_digest,
        inputs.overlay.scope_digest(),
    )?;

    let computed_trace_digest = verify_branch_trace(inputs.trace)?;
    check_binding(
        "trace.scenarioId",
        &receipt.scenario_id,
        &inputs.trace.scenario_id,
    )?;
    check_binding(
        "trace.overlayDigest",
        &receipt.overlay_digest,
        &inputs.trace.overlay_digest,
    )?;
    check_binding(
        "trace.baseCutDigest",
        &receipt.base_cut_digest,
        &inputs.trace.base_cut_digest,
    )?;
    check_binding(
        "trace.scopeDigest",
        &receipt.scope_digest,
        &inputs.trace.scope_digest,
    )?;
    check_binding(
        "trace.provider",
        inputs.overlay.provider(),
        &inputs.trace.provider,
    )?;
    check_binding(
        "trace.namespace",
        inputs.overlay.namespace(),
        &inputs.trace.namespace,
    )?;
    check_binding(
        "trace.relation",
        inputs.overlay.relation(),
        &inputs.trace.relation,
    )?;

    let expected_targets: BTreeSet<(String, AssertionId)> = inputs
        .overlay
        .targets()
        .iter()
        .map(|t| (t.fact_id().to_owned(), t.assertion_id()))
        .collect();
    let mut observed_targets: BTreeSet<(String, AssertionId)> = BTreeSet::new();
    for fact in &inputs.trace.facts {
        for hyp in &fact.hypothetical_retracted {
            observed_targets.insert((fact.fact_id.clone(), hyp.to_assertion_id()?));
        }
    }
    if observed_targets != expected_targets {
        return Err(BranchReceiptError::BindingMismatch {
            field: "trace.hypotheticalRetracted",
            expected: format!("{} overlay targets", expected_targets.len()),
            observed: format!("{} trace hypothetical exclusions", observed_targets.len()),
        });
    }

    if receipt.resolution_trace_digest != computed_trace_digest {
        return Err(BranchReceiptError::DigestMismatch {
            domain: BRANCH_TRACE_VERSION,
            expected: receipt.resolution_trace_digest.clone(),
            computed: computed_trace_digest,
        });
    }
    Ok(())
}

fn verify_lineage_and_result_bindings(
    receipt: &BranchReceipt,
    inputs: &BranchVerificationInputs<'_>,
) -> Result<(), BranchReceiptError> {
    let computed_lineage_digest = verify_branch_lineage(inputs.lineage)?;
    let rebuilt_lineage = BranchLineageRecord::from_rows(inputs.branch_rows)?;
    if *inputs.lineage != rebuilt_lineage {
        return Err(BranchReceiptError::BindingMismatch {
            field: "lineage",
            expected: format!(
                "rebuilt lineage for {} branch rows",
                rebuilt_lineage.row_count
            ),
            observed: format!("supplied lineage for {} rows", inputs.lineage.row_count),
        });
    }
    if receipt.lineage_digest != computed_lineage_digest {
        return Err(BranchReceiptError::DigestMismatch {
            domain: BRANCH_LINEAGE_VERSION,
            expected: receipt.lineage_digest.clone(),
            computed: computed_lineage_digest,
        });
    }

    let computed_result_digest = canonical_result_digest_hex(inputs.branch_rows)?;
    if receipt.result_digest != computed_result_digest {
        return Err(BranchReceiptError::DigestMismatch {
            domain: "ken.derivation-result/v1",
            expected: receipt.result_digest.clone(),
            computed: computed_result_digest,
        });
    }
    Ok(())
}

fn verify_explanation_binding(
    receipt: &BranchReceipt,
    inputs: &BranchVerificationInputs<'_>,
) -> Result<(), BranchReceiptError> {
    if let Some(exp) = inputs.explanation {
        if !receipt.delta_status.requires_delta_digest() {
            return Err(BranchReceiptError::BindingMismatch {
                field: "deltaStatus",
                expected: "explained, evidence_only, or zero_delta".to_owned(),
                observed: format!("{:?}", receipt.delta_status),
            });
        }
        let computed_delta_digest = verify_branch_delta_explanation(exp)?;
        check_binding(
            "delta.scenarioDigest",
            &receipt.scenario_digest,
            &exp.scenario_digest,
        )?;
        check_binding(
            "delta.baselineDerivationDigest",
            &receipt.baseline_derivation_digest,
            &exp.baseline_derivation_digest,
        )?;
        check_binding(
            "delta.baselineResultDigest",
            &receipt.baseline_result_digest,
            &exp.baseline_result_digest,
        )?;
        check_binding(
            "delta.branchResultDigest",
            &receipt.result_digest,
            &exp.branch_result_digest,
        )?;
        check_binding(
            "delta.branchLineageDigest",
            &receipt.lineage_digest,
            &exp.branch_lineage_digest,
        )?;
        let expected_status = classify_explanation_status(exp)?;
        if receipt.delta_status != expected_status {
            return Err(BranchReceiptError::BindingMismatch {
                field: "deltaStatus",
                expected: format!("{expected_status:?}"),
                observed: format!("{:?}", receipt.delta_status),
            });
        }
        let Some(claimed_digest) = receipt.delta_digest.as_deref() else {
            return Err(BranchReceiptError::BindingMismatch {
                field: "deltaDigest",
                expected: computed_delta_digest,
                observed: "null".to_owned(),
            });
        };
        if claimed_digest != computed_delta_digest {
            return Err(BranchReceiptError::DigestMismatch {
                domain: BRANCH_DELTA_VERSION,
                expected: claimed_digest.to_owned(),
                computed: computed_delta_digest,
            });
        }
        Ok(())
    } else {
        if receipt.delta_status != BranchDeltaStatus::UnsupportedDecomposition
            || receipt.delta_digest.is_some()
        {
            return Err(BranchReceiptError::BindingMismatch {
                field: "deltaStatus",
                expected: "unsupported_decomposition with null deltaDigest".to_owned(),
                observed: format!("{:?} ({:?})", receipt.delta_status, receipt.delta_digest),
            });
        }
        Ok(())
    }
}

/// Classifies an independently verified [`BranchDeltaExplanation`] into its canonical
/// [`BranchDeltaStatus`] (`Explained`, `EvidenceOnly`, or `ZeroDelta`).
pub(crate) fn classify_explanation_status(
    explanation: &BranchDeltaExplanation,
) -> Result<BranchDeltaStatus, BranchReceiptError> {
    let has_value_transition = explanation
        .silver_transitions
        .iter()
        .any(|t| t.kind != BranchTransitionKind::ChangedEvidenceOnly);
    let has_evidence_only_transition = explanation
        .silver_transitions
        .iter()
        .any(|t| t.kind == BranchTransitionKind::ChangedEvidenceOnly);

    let (has_numeric_change, has_evidence_only_contrib) =
        classify_measure_changes(&explanation.measure_attribution)?;

    if has_value_transition || has_numeric_change {
        Ok(BranchDeltaStatus::Explained)
    } else if has_evidence_only_transition || has_evidence_only_contrib {
        Ok(BranchReceiptError::ok_evidence_only())
    } else {
        Ok(BranchDeltaStatus::ZeroDelta)
    }
}

impl BranchReceiptError {
    const fn ok_evidence_only() -> BranchDeltaStatus {
        BranchDeltaStatus::EvidenceOnly
    }
}

fn classify_measure_changes(
    attribution: &BranchMeasureAttribution,
) -> Result<(bool, bool), BranchReceiptError> {
    let mut tracker = ExactTracker::new(ExactBudget::default());
    let zero = ExactBigInt::zero();
    match attribution {
        BranchMeasureAttribution::SilverOnly => Ok((false, false)),
        BranchMeasureAttribution::AdditiveSum { report, .. }
        | BranchMeasureAttribution::AdditiveCount { report, .. } => {
            classify_additive_changes(report, &zero, &mut tracker)
        }
        BranchMeasureAttribution::Avg { avg, .. } => {
            let nd = parse_tagged_int(&avg.numerator_delta, "avg.numeratorDelta", &mut tracker)?;
            let dd =
                parse_tagged_int(&avg.denominator_delta, "avg.denominatorDelta", &mut tracker)?;
            Ok((nd != zero || dd != zero, false))
        }
        BranchMeasureAttribution::OrderStat { order_stat, .. } => {
            let changed = order_stat.before_value != order_stat.after_value
                || !order_stat.added_contributors.is_empty()
                || !order_stat.removed_contributors.is_empty()
                || !order_stat.changed_contributors.is_empty();
            Ok((changed, false))
        }
        BranchMeasureAttribution::RankBoundary { rank } => {
            let changed = rank.before_ranking != rank.after_ranking
                || !rank.entered.is_empty()
                || !rank.exited.is_empty()
                || !rank.reordered.is_empty();
            Ok((changed, false))
        }
        BranchMeasureAttribution::AdditiveWithRankBoundary { additive, rank, .. } => {
            let (add_num, add_ev) = classify_additive_changes(additive, &zero, &mut tracker)?;
            let rank_changed = rank.before_ranking != rank.after_ranking
                || !rank.entered.is_empty()
                || !rank.exited.is_empty()
                || !rank.reordered.is_empty();
            Ok((add_num || rank_changed, add_ev))
        }
    }
}

fn classify_additive_changes(
    report: &CanonicalAdditiveDelta,
    zero: &ExactBigInt,
    tracker: &mut ExactTracker,
) -> Result<(bool, bool), BranchReceiptError> {
    let mut numeric_change = false;
    let mut evidence_only = false;
    for g in &report.group_reconciliations {
        let delta = parse_tagged_int(&g.expected_delta, "expectedDelta", tracker)?;
        if delta != *zero || g.before_total != g.after_total {
            numeric_change = true;
        }
    }
    for c in &report.contributions {
        match c.kind {
            CanonicalContributionKind::Credit | CanonicalContributionKind::Debit => {
                numeric_change = true;
            }
            CanonicalContributionKind::EvidenceOnly => {
                evidence_only = true;
            }
        }
    }
    Ok((numeric_change, evidence_only))
}

pub(crate) fn parse_tagged_int(
    tagged: &TaggedExactInt,
    field: &str,
    tracker: &mut ExactTracker,
) -> Result<ExactBigInt, BranchReceiptError> {
    if tagged.type_tag != ken_canon::EXACT_INT_TAG {
        return Err(BranchReceiptError::StructuralViolation {
            field: format!("{field}.$type"),
            reason: format!(
                "expected {:?}, found {:?}",
                ken_canon::EXACT_INT_TAG,
                tagged.type_tag
            ),
        });
    }
    let parsed = ExactBigInt::parse_str(&tagged.value, tracker).map_err(DeltaError::from)?;
    if parsed.to_canonical_string() != tagged.value {
        return Err(BranchReceiptError::StructuralViolation {
            field: format!("{field}.value"),
            reason: format!(
                "non-canonical ken.int/v1 literal {:?}; expected {:?}",
                tagged.value,
                parsed.to_canonical_string()
            ),
        });
    }
    Ok(parsed)
}

fn check_binding(
    field: &'static str,
    expected: &str,
    observed: &str,
) -> Result<(), BranchReceiptError> {
    if observed != expected {
        return Err(BranchReceiptError::BindingMismatch {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_sha256_hex(value: &str, field: &str) -> Result<(), BranchReceiptError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(BranchReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "must be a 64-character lowercase hexadecimal SHA-256 digest".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_non_blank_no_nul(
    value: &str,
    field: &str,
) -> Result<(), BranchReceiptError> {
    if value.trim().is_empty() || value.as_bytes().contains(&0) {
        return Err(BranchReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "must be non-empty, non-blank, and free of NUL bytes".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_strictly_sorted_unique(
    values: &[String],
    field: &str,
) -> Result<(), BranchReceiptError> {
    if values.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(BranchReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "must be strictly sorted and unique".to_owned(),
        });
    }
    Ok(())
}

fn validate_ref_list(values: &[String], field: &str) -> Result<(), BranchReceiptError> {
    for (idx, val) in values.iter().enumerate() {
        validate_non_blank_no_nul(val, &format!("{field}[{idx}]"))?;
    }
    validate_strictly_sorted_unique(values, field)
}

fn check_safe_usize(value: usize, field: &str) -> Result<(), BranchReceiptError> {
    let as_i64 = i64::try_from(value).map_err(|_| BranchReceiptError::StructuralViolation {
        field: field.to_owned(),
        reason: "count exceeds IEEE-754 safe integer range".to_owned(),
    })?;
    if as_i64 > MAX_SAFE_INT {
        return Err(BranchReceiptError::StructuralViolation {
            field: field.to_owned(),
            reason: "count exceeds IEEE-754 safe integer range".to_owned(),
        });
    }
    Ok(())
}
