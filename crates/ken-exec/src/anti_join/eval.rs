//! Bounded anti-join evaluator (`RFC-11` §J06; `ADR-0002`; `V05`).
//!
//! Enforces:
//! - Pre-scan dispatch revalidation via `ken_compiler::revalidate_join_dispatch`
//!   (cut alignment, authorization, audience, scope, validity horizon, catalog pair,
//!   predicates, trust snapshot, admission policy, and cancellation) with **zero scans**
//!   on refusal.
//! - Cryptographic digest binding of the presented [`JoinMatchWitness`] against the
//!   private [`CheckedJoinExecutionContext`], refusing any missing, stale, or tampered
//!   absence witness before scanning.
//! - Strict distinction between genuine SQL `NULL` keys (`Value::Null`) and withheld /
//!   redacted key columns (absent from `row.fields`), checking every key component for
//!   presence before classifying a null key so a withheld column can never hide behind
//!   a null sibling in a composite key.
//! - Complete runtime bag verification against committed witness digests and per-key
//!   multiplicities so an omitted right partition (such as shipped-only orders) can
//!   never fabricate a nonbuyer.
//! - Rejection of forward `MANY_TO_ONE` multiplicity violations (`> 1` right match) with
//!   zero output, while reverse anti-joins cleanly drop multi-match left rows.
//! - Preserved left grain and typed [`AbsenceBasis`] on every emitted row with zero
//!   right-side payload or lineage exposure.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ken_canon::{EXACT_RATIONAL_TAG, ExactInt, decode_exact_rational};
use ken_catalog::RelationshipCardinality;
use ken_compiler::containment::{SegmentRow, canonical_segment_rows_digest_hex};
use ken_compiler::evidence::CanonicalValue;
use ken_compiler::{
    AccessDenialKind, CheckedJoinDispatchContracts, CheckedJoinExecutionContext, JoinCoverageError,
    JoinDirection, JoinDispatchError, JoinKeyScalar, JoinKeyTuple, JoinKind, JoinMatchCoverageMode,
    JoinMatchWitness, JoinObligationKind, JoinSide, Layer, ObligationStatus, QueryIrV2,
    RelationRef, SemanticType, join_match_witness_digest_hex, revalidate_join_dispatch,
    validate_join_match_witness,
};
use ken_numeric::{EXACT_PROFILE_ID, ExactTracker, KEN_BINARY64_PROFILE_ID};
use serde_json::{Map, Value as JsonValue};

use crate::anti_join::basis::{
    AbsenceBasis, AntiJoinBudget, AntiJoinExecutionStats, AntiJoinGrainField, AntiJoinOutcome,
    AntiJoinOutputRow, AntiJoinRowBasis, NullKeyAbsence, WitnessedAbsence,
};
use crate::anti_join::error::AntiJoinError;
use crate::anti_join::memory::{
    WorkingMemoryTracker, estimate_absence_basis_bytes, estimate_fields_bytes,
    estimate_grain_bytes, estimate_join_key_bytes, estimate_row_bytes, estimate_value_bytes,
};
use crate::anti_join::post_ops::{
    CanonicalGrainKey, PostJoinEvalContext, eval_local_operand_filters_bounded,
    eval_post_join_node, format_grain_display, grain_canonical_key, normalize_fields,
};
use crate::exec::{CutProvider, ExecContext, ExecError, Row, Value};

/// Complete bounded anti-join execution dispatch request (`V05`).
#[derive(Debug, Clone)]
pub struct AntiJoinDispatchRequest<'a> {
    /// Private, unforgeable `V03` checked join execution context minted by `admit_join_checked`.
    pub checked: &'a CheckedJoinExecutionContext,
    /// Verified `ken.join-match-witness/v1` whose canonical digest must match
    /// `checked.match_witness_digest()`.
    pub match_witness: &'a JoinMatchWitness,
    /// Decoded `data-query-ir/v2` anti-join query plan.
    pub ir: &'a QueryIrV2,
    /// Live dispatch contracts, ordered subjects, authorization policies, clock, and cancellation.
    pub contracts: &'a CheckedJoinDispatchContracts<'a>,
    /// Execution authorization scopes and cooperative cancellation flag.
    pub exec_ctx: &'a ExecContext,
    /// Explicit bounded execution resource budget.
    pub budget: AntiJoinBudget,
}

impl<'a> AntiJoinDispatchRequest<'a> {
    /// Constructs a bounded anti-join dispatch request using [`AntiJoinBudget::DEFAULT`].
    #[must_use]
    pub const fn with_default_budget(
        checked: &'a CheckedJoinExecutionContext,
        match_witness: &'a JoinMatchWitness,
        ir: &'a QueryIrV2,
        contracts: &'a CheckedJoinDispatchContracts<'a>,
        exec_ctx: &'a ExecContext,
    ) -> Self {
        Self {
            checked,
            match_witness,
            ir,
            contracts,
            exec_ctx,
            budget: AntiJoinBudget::DEFAULT,
        }
    }
}

/// Verified per-key entry extracted from the bound [`JoinMatchWitness`].
#[derive(Debug, Clone)]
struct VerifiedWitnessKeyEntry {
    count: u64,
    bag_digest: String,
}

/// Pre-scan verified witness and obligation metadata.
struct VerifiedAntiJoinPrep {
    empty_bag_digest: String,
    witness_id: String,
    match_obligation_id: String,
    left_input_content_digest: String,
    right_full_content_digest: Option<String>,
    right_total_row_count: Option<u64>,
    witnessed_keys: BTreeMap<JoinKeyTuple, VerifiedWitnessKeyEntry>,
}

/// Classified join-key state for one surviving left row.
enum LeftRowKeyState {
    NullKey { null_key_fields: Vec<String> },
    NonNull(JoinKeyTuple),
}

/// Prepared surviving left row carrying preserved grain, key classification, and left lineage.
struct PreparedLeftRow {
    grain_key: CanonicalGrainKey,
    left_grain: Vec<AntiJoinGrainField>,
    key_state: LeftRowKeyState,
    fields: BTreeMap<String, Value>,
    evidence_refs: Vec<String>,
    retained_bytes: usize,
    grain_key_bytes: usize,
}

/// Executes an admitted, bounded `data-query-ir/v2` anti-join against `provider`, requiring
/// either a verified zero-match absence witness or a genuine SQL `NULL`-key basis for every
/// emitted left grain (`RFC-11` §J06; `V05`).
///
/// # Errors
///
/// Returns [`AntiJoinError`] on any pre-scan dispatch refusal, tampered/missing absence
/// witness, withheld key column, invalid left or forward right target grain, forward
/// `MANY_TO_ONE` multiplicity violation, runtime bag divergence, right-field access,
/// cooperative cancellation, or resource budget overrun.
pub fn execute_anti_join(
    request: &AntiJoinDispatchRequest<'_>,
    provider: &dyn CutProvider,
) -> Result<AntiJoinOutcome, AntiJoinError> {
    let mut working_memory = WorkingMemoryTracker::new(request.budget.max_working_memory_bytes);
    let prep = revalidate_before_scan(request, &mut working_memory)?;
    let plan = request.checked.typed_plan();
    let allow_right_scan = should_scan_right(request.checked);

    let guarded = AntiJoinBoundaryProvider {
        inner: provider,
        expected_cut_digest: &request.checked.left_subject().native_cut_digest,
        left_relation: plan.left_relation(),
        right_relation: plan.right_relation(),
        allow_right_scan,
        left_scans: AtomicUsize::new(0),
        right_scans: AtomicUsize::new(0),
        dispatch_cancelled: request.contracts.cancelled,
    };

    let mut tracker = ExactTracker::new(request.budget.exact_budget);
    let mut comparisons_used = 0usize;

    let (left_rows_scanned, mut surviving_left, runtime_demanded_keys) = scan_and_verify_left(
        request,
        &prep,
        &guarded,
        &mut tracker,
        &mut comparisons_used,
        &mut working_memory,
    )?;

    let right_rows_scanned = if allow_right_scan {
        scan_and_verify_right(
            request,
            &prep,
            &guarded,
            &runtime_demanded_keys,
            &mut tracker,
            &mut comparisons_used,
            &mut working_memory,
        )?
    } else {
        0
    };

    // Deterministic canonical left-grain ordering before emission and post-join stages.
    surviving_left.sort_by(|a, b| a.grain_key.cmp(&b.grain_key));
    let left_rows_filtered = surviving_left.len();

    let (base_rows, witnessed_absence_rows, null_key_rows, matched_rows_dropped) =
        emit_anti_join_rows(
            request,
            &prep,
            surviving_left,
            &mut comparisons_used,
            &mut working_memory,
        )?;

    let mut post_ctx = PostJoinEvalContext {
        numeric_profile: &request.ir.numeric_profile,
        tracker: &mut tracker,
        exec_ctx: request.exec_ctx,
        dispatch_cancelled: request.contracts.cancelled,
        budget: &request.budget,
        comparisons_used: &mut comparisons_used,
        working_memory: &mut working_memory,
    };
    let final_rows = eval_post_join_node(&request.ir.root, base_rows, &mut post_ctx)?;

    check_cancelled(request)?;
    let left_scan_count = guarded.left_scan_count();
    let right_scan_count = guarded.right_scan_count();
    let expected_right_scans = usize::from(allow_right_scan);
    if left_scan_count != 1 || right_scan_count != expected_right_scans {
        return Err(AntiJoinError::RuntimeDivergence {
            detail: format!(
                "expected scan counts (left=1, right={expected_right_scans}), observed (left={left_scan_count}, right={right_scan_count})"
            ),
        });
    }

    Ok(AntiJoinOutcome {
        rows: final_rows,
        query_ir_digest: request.checked.query_ir_digest().to_owned(),
        context_binding_digest: request.checked.binding_digest().to_owned(),
        match_witness_digest: request.checked.match_witness_digest().to_owned(),
        relationship: plan.relationship().to_owned(),
        direction: plan.direction(),
        stats: AntiJoinExecutionStats {
            left_scan_count,
            right_scan_count,
            left_rows_scanned,
            left_rows_filtered,
            right_rows_scanned,
            distinct_keys_checked: runtime_demanded_keys.len(),
            comparisons_used,
            witnessed_absence_rows,
            null_key_rows,
            matched_rows_dropped,
        },
    })
}

fn should_scan_right(checked: &CheckedJoinExecutionContext) -> bool {
    match checked.coverage_mode() {
        JoinMatchCoverageMode::EmptyLeftNoScan => false,
        JoinMatchCoverageMode::KeyScopedMultiplicities => !checked.demanded_keys().is_empty(),
        JoinMatchCoverageMode::FullRightRelation => true,
    }
}

// ---------------------------------------------------------------------------
// Phase 1: Pre-scan dispatch & absence-witness verification (ZERO scans on error)
// ---------------------------------------------------------------------------

fn revalidate_before_scan(
    request: &AntiJoinDispatchRequest<'_>,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<VerifiedAntiJoinPrep, AntiJoinError> {
    check_cancelled(request)?;

    let ir_kind = request.ir.join_node().kind;
    if ir_kind != JoinKind::Anti {
        return Err(AntiJoinError::UnsupportedJoinKind { found: ir_kind });
    }
    let plan = request.checked.typed_plan();
    if plan.kind() != JoinKind::Anti {
        return Err(AntiJoinError::UnsupportedJoinKind { found: plan.kind() });
    }
    if plan.is_execution_blocked()
        || request.checked.obligations().is_empty()
        || request
            .checked
            .obligations()
            .iter()
            .any(|o| o.status != ObligationStatus::Established)
    {
        return Err(AntiJoinError::UnestablishedObligations);
    }

    revalidate_join_dispatch(request.checked, request.ir, request.contracts)?;
    validate_exec_scopes(request)?;
    validate_numeric_profile(&request.ir.numeric_profile)?;

    if request.checked.demanded_keys().len() > request.budget.max_distinct_keys {
        return Err(AntiJoinError::BudgetExceeded {
            limit: "maxDistinctKeys",
            observed: request.checked.demanded_keys().len(),
            max: request.budget.max_distinct_keys,
        });
    }

    verify_bound_match_witness(request, working_memory)
}

fn validate_exec_scopes(request: &AntiJoinDispatchRequest<'_>) -> Result<(), AntiJoinError> {
    let checked = request.checked;
    let plan = checked.typed_plan();
    if request.exec_ctx.authorized_scopes != *checked.authorized_relations() {
        return Err(AntiJoinError::Dispatch(JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::ExecScopeMismatch,
            detail: "ExecContext authorized scopes disagreed with admitted join relations"
                .to_owned(),
        }));
    }
    if !request
        .exec_ctx
        .authorized_scopes
        .contains(plan.left_relation())
        || !request
            .exec_ctx
            .authorized_scopes
            .contains(plan.right_relation())
    {
        return Err(AntiJoinError::Dispatch(JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: "ExecContext lacks authorized scope for one or both anti-join relations"
                .to_owned(),
        }));
    }
    Ok(())
}

fn validate_numeric_profile(profile: &str) -> Result<(), AntiJoinError> {
    match profile {
        EXACT_PROFILE_ID | KEN_BINARY64_PROFILE_ID => Ok(()),
        other => Err(AntiJoinError::Exec(ExecError::UnsupportedNumericProfile {
            found: other.to_owned(),
        })),
    }
}

fn verify_bound_match_witness(
    request: &AntiJoinDispatchRequest<'_>,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<VerifiedAntiJoinPrep, AntiJoinError> {
    let cov_budget = request.budget.to_coverage_budget();
    let normalized =
        validate_join_match_witness(request.match_witness, &cov_budget).map_err(map_cov_err)?;
    let observed_digest =
        join_match_witness_digest_hex(&normalized, &cov_budget).map_err(map_cov_err)?;

    if observed_digest != request.checked.match_witness_digest() {
        return Err(AntiJoinError::TamperedAbsenceWitness {
            reason: format!(
                "match witness digest mismatch: admitted {}, observed {observed_digest}",
                request.checked.match_witness_digest()
            ),
        });
    }

    if normalized.coverage_mode != request.checked.coverage_mode()
        || normalized.demanded_keys_digest != request.checked.demanded_keys_digest()
        || normalized.left_filtered_row_count != request.checked.left_filtered_row_count()
        || normalized.left_predicates_digest != request.checked.left_predicates_digest()
        || normalized.right_predicates_digest != request.checked.right_predicates_digest()
    {
        return Err(AntiJoinError::TamperedAbsenceWitness {
            reason: "match witness metadata disagreed with admitted context".to_owned(),
        });
    }

    let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[]).map_err(|err| {
        AntiJoinError::TamperedAbsenceWitness {
            reason: format!("failed to compute empty bag digest: {err}"),
        }
    })?;

    let plan = request.checked.typed_plan();
    let is_forward_many_to_one = plan.direction() == JoinDirection::Forward
        && plan.cardinality() == RelationshipCardinality::ManyToOne;

    let mut witnessed_keys = BTreeMap::new();
    for entry in &normalized.key_multiplicities {
        if entry.right_match_count == 0 && entry.right_bag_digest != empty_bag_digest {
            return Err(AntiJoinError::TamperedAbsenceWitness {
                reason: format!(
                    "zero-match key {:?} carried non-empty right bag digest {}",
                    entry.key, entry.right_bag_digest
                ),
            });
        }
        if is_forward_many_to_one && entry.right_match_count > 1 {
            return Err(AntiJoinError::ForwardMultiplicityViolation {
                key: entry.key.clone(),
                observed_multiplicity: entry.right_match_count,
            });
        }
        let entry_bytes = estimate_join_key_bytes(&entry.key)
            .saturating_add(40)
            .saturating_add(entry.right_bag_digest.len());
        working_memory.charge(entry_bytes)?;
        witnessed_keys.insert(
            entry.key.clone(),
            VerifiedWitnessKeyEntry {
                count: entry.right_match_count,
                bag_digest: entry.right_bag_digest.clone(),
            },
        );
    }

    for (key, admitted_count) in request.checked.key_multiplicities() {
        match witnessed_keys.get(key) {
            Some(entry) if entry.count == *admitted_count => {}
            _ => {
                return Err(AntiJoinError::TamperedAbsenceWitness {
                    reason: format!(
                        "match witness key multiplicity disagreed with admitted context for {key:?}"
                    ),
                });
            }
        }
    }

    let match_obligation_id = request
        .checked
        .obligations()
        .iter()
        .find(|o| o.kind == JoinObligationKind::AlignedMatchCoverage)
        .map(|o| o.obligation_id.clone())
        .ok_or(AntiJoinError::UnestablishedObligations)?;

    Ok(VerifiedAntiJoinPrep {
        empty_bag_digest,
        witness_id: normalized.witness_id,
        match_obligation_id,
        left_input_content_digest: normalized.left_input_content_digest,
        right_full_content_digest: normalized.right_full_content_digest,
        right_total_row_count: normalized.right_total_row_count,
        witnessed_keys,
    })
}

fn map_cov_err(err: JoinCoverageError) -> AntiJoinError {
    match err {
        JoinCoverageError::LimitExceeded {
            limit,
            observed,
            max,
            ..
        } => AntiJoinError::BudgetExceeded {
            limit,
            observed,
            max,
        },
        other => AntiJoinError::TamperedAbsenceWitness {
            reason: other.to_string(),
        },
    }
}

// ---------------------------------------------------------------------------
// Phase 2: Left scan, withheld-key check, grain extraction, and content digest
// ---------------------------------------------------------------------------

fn scan_and_verify_left(
    request: &AntiJoinDispatchRequest<'_>,
    prep: &VerifiedAntiJoinPrep,
    provider: &AntiJoinBoundaryProvider<'_>,
    tracker: &mut ExactTracker,
    comparisons_used: &mut usize,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<(usize, Vec<PreparedLeftRow>, BTreeSet<JoinKeyTuple>), AntiJoinError> {
    let plan = request.checked.typed_plan();
    let left_ref = request.ir.join_node().left.scan_relation();
    let left_rows = provider
        .scan_side(
            JoinSide::Left,
            left_ref,
            &request.checked.left_subject().native_cut_digest,
            request.exec_ctx,
        )
        .map_err(map_provider_err)?;
    check_cancelled(request)?;

    if left_rows.len() > request.budget.max_left_scan_rows {
        return Err(AntiJoinError::BudgetExceeded {
            limit: "maxLeftScanRows",
            observed: left_rows.len(),
            max: request.budget.max_left_scan_rows,
        });
    }

    // Charge scanned left rows before normalizing or copying into segment rows / bags.
    for row in &left_rows {
        check_cancelled(request)?;
        working_memory.charge(estimate_row_bytes(row))?;
    }

    let left_filters = request.ir.join_node().left.local_filters();
    let key_specs: Vec<(&str, SemanticType)> = plan
        .resolved_key_pairs()
        .iter()
        .map(|p| (p.left_field.as_str(), p.semantic_type))
        .collect();

    let mut seg_rows = Vec::with_capacity(left_rows.len());
    let mut retained_seg_bytes = 0usize;
    let mut surviving = Vec::new();
    let mut seen_grains: BTreeSet<CanonicalGrainKey> = BTreeSet::new();
    let mut seen_grains_bytes = 0usize;
    let mut demanded_keys = BTreeSet::new();

    for (row_index, mut row) in left_rows.into_iter().enumerate() {
        check_cancelled(request)?;
        let row_bytes = estimate_row_bytes(&row);
        row.fields = normalize_fields(row.fields)?;

        let seg_row_bytes = estimate_fields_bytes(&row.fields);
        working_memory.charge(seg_row_bytes)?;
        let seg_row = row_to_segment_row(&row)?;
        retained_seg_bytes = retained_seg_bytes.saturating_add(seg_row_bytes);

        let passes = eval_side_local_filters(
            request,
            &row.fields,
            &left_filters,
            plan.left_relation(),
            row_index,
            tracker,
            comparisons_used,
            working_memory,
        )?;
        seg_rows.push(seg_row);
        if !passes {
            drop(row);
            working_memory.release(row_bytes);
            continue;
        }

        let (prepared, grain_bytes) = prepare_surviving_left_row(
            request,
            row,
            row_bytes,
            row_index,
            &key_specs,
            &mut seen_grains,
            &mut demanded_keys,
            working_memory,
        )?;
        seen_grains_bytes = seen_grains_bytes.saturating_add(grain_bytes);
        surviving.push(prepared);
    }

    verify_left_bag_and_demand(request, prep, &seg_rows, surviving.len(), &demanded_keys)?;
    let scanned_count = seg_rows.len();
    drop(seg_rows);
    drop(seen_grains);
    working_memory.release(retained_seg_bytes.saturating_add(seen_grains_bytes));
    Ok((scanned_count, surviving, demanded_keys))
}

#[allow(clippy::too_many_arguments)]
fn prepare_surviving_left_row(
    request: &AntiJoinDispatchRequest<'_>,
    row: Row,
    row_bytes: usize,
    row_index: usize,
    key_specs: &[(&str, SemanticType)],
    seen_grains: &mut BTreeSet<CanonicalGrainKey>,
    demanded_keys: &mut BTreeSet<JoinKeyTuple>,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<(PreparedLeftRow, usize), AntiJoinError> {
    let plan = request.checked.typed_plan();
    let estimated_grain_bytes = plan.left_grain().iter().fold(24usize, |acc, field_id| {
        let val_bytes = row.fields.get(field_id).map_or(16, estimate_value_bytes);
        acc.saturating_add(24)
            .saturating_add(field_id.len())
            .saturating_add(val_bytes)
    });
    // Charge `left_grain` plus two copies of `grain_key` (`seen_grains` and `PreparedLeftRow`)
    // before allocating any grain clones.
    working_memory.charge(estimated_grain_bytes.saturating_mul(3))?;
    let left_grain = extract_left_grain(&row, plan.left_grain(), plan.left_relation(), row_index)?;
    let grain_bytes = estimate_grain_bytes(&left_grain);
    if grain_bytes > estimated_grain_bytes {
        working_memory.charge(
            grain_bytes
                .saturating_sub(estimated_grain_bytes)
                .saturating_mul(3),
        )?;
    }
    let grain_key = grain_canonical_key(&left_grain)?;
    if !seen_grains.insert(grain_key.clone()) {
        return Err(AntiJoinError::DuplicateLeftGrain {
            relation: plan.left_relation().to_owned(),
            grain_key: format_grain_display(&left_grain),
        });
    }

    let key_state = extract_row_key_state(
        &row,
        key_specs,
        JoinSide::Left,
        plan.left_relation(),
        row_index,
    )?;
    let key_state_bytes = charge_left_key_state(
        &key_state,
        demanded_keys,
        request.budget.max_distinct_keys,
        working_memory,
    )?;

    let mut evidence_refs = row.evidence_refs;
    evidence_refs.sort();
    evidence_refs.dedup();
    let retained_bytes = row_bytes
        .saturating_add(grain_bytes.saturating_mul(2))
        .saturating_add(key_state_bytes);
    Ok((
        PreparedLeftRow {
            grain_key,
            left_grain,
            key_state,
            fields: row.fields,
            evidence_refs,
            retained_bytes,
            grain_key_bytes: grain_bytes,
        },
        grain_bytes,
    ))
}

fn charge_left_key_state(
    key_state: &LeftRowKeyState,
    demanded_keys: &mut BTreeSet<JoinKeyTuple>,
    max_distinct_keys: usize,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<usize, AntiJoinError> {
    match key_state {
        LeftRowKeyState::NonNull(key) => {
            let kb = estimate_join_key_bytes(key);
            if demanded_keys.contains(key) {
                working_memory.charge(kb)?;
            } else {
                if demanded_keys.len() >= max_distinct_keys {
                    return Err(AntiJoinError::BudgetExceeded {
                        limit: "maxDistinctKeys",
                        observed: demanded_keys.len().saturating_add(1),
                        max: max_distinct_keys,
                    });
                }
                working_memory.charge(kb.saturating_mul(2))?;
                demanded_keys.insert(key.clone());
            }
            Ok(kb)
        }
        LeftRowKeyState::NullKey { null_key_fields } => {
            let kb = null_key_fields.iter().fold(24usize, |acc, f| {
                acc.saturating_add(24).saturating_add(f.len())
            });
            working_memory.charge(kb)?;
            Ok(kb)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_side_local_filters(
    request: &AntiJoinDispatchRequest<'_>,
    fields: &BTreeMap<String, Value>,
    filters: &[&ken_compiler::Expr],
    relation: &str,
    row_index: usize,
    tracker: &mut ExactTracker,
    comparisons_used: &mut usize,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<bool, AntiJoinError> {
    if filters.is_empty() {
        return Ok(true);
    }
    let mut filter_ctx = PostJoinEvalContext {
        numeric_profile: &request.ir.numeric_profile,
        tracker,
        exec_ctx: request.exec_ctx,
        dispatch_cancelled: request.contracts.cancelled,
        budget: &request.budget,
        comparisons_used,
        working_memory,
    };
    eval_local_operand_filters_bounded(fields, filters, relation, row_index, &mut filter_ctx)
}

fn verify_left_bag_and_demand(
    request: &AntiJoinDispatchRequest<'_>,
    prep: &VerifiedAntiJoinPrep,
    seg_rows: &[SegmentRow],
    surviving_count: usize,
    demanded_keys: &BTreeSet<JoinKeyTuple>,
) -> Result<(), AntiJoinError> {
    let plan = request.checked.typed_plan();
    let (observed_left_digest, _) = canonical_segment_rows_digest_hex(seg_rows).map_err(|err| {
        AntiJoinError::Exec(ExecError::TypeMismatch {
            detail: err.to_string(),
        })
    })?;
    if observed_left_digest != prep.left_input_content_digest {
        return Err(AntiJoinError::RuntimeContentMismatch {
            side: JoinSide::Left,
            relation: plan.left_relation().to_owned(),
            expected_digest: prep.left_input_content_digest.clone(),
            observed_digest: observed_left_digest,
        });
    }

    let filtered_u64 =
        u64::try_from(surviving_count).map_err(|_| AntiJoinError::RuntimeDemandMismatch {
            detail: "filtered left row count exceeded u64".to_owned(),
        })?;
    if filtered_u64 != request.checked.left_filtered_row_count() {
        return Err(AntiJoinError::RuntimeDemandMismatch {
            detail: format!(
                "filtered left row count mismatch: admitted {}, observed {filtered_u64}",
                request.checked.left_filtered_row_count()
            ),
        });
    }

    let admitted_keys: BTreeSet<JoinKeyTuple> =
        request.checked.demanded_keys().iter().cloned().collect();
    if *demanded_keys != admitted_keys {
        return Err(AntiJoinError::RuntimeDemandMismatch {
            detail: format!(
                "runtime demanded key set size {} disagreed with admitted key set size {}",
                demanded_keys.len(),
                admitted_keys.len()
            ),
        });
    }
    Ok(())
}

fn extract_left_grain(
    row: &Row,
    grain_fields: &[String],
    relation: &str,
    row_index: usize,
) -> Result<Vec<AntiJoinGrainField>, AntiJoinError> {
    let mut out = Vec::with_capacity(grain_fields.len());
    for field_id in grain_fields {
        let Some(val) = row.fields.get(field_id) else {
            return Err(AntiJoinError::InvalidLeftGrain {
                relation: relation.to_owned(),
                field_id: field_id.clone(),
                row_index,
                reason: "grain field is absent/withheld",
            });
        };
        if matches!(val, Value::Null) {
            return Err(AntiJoinError::InvalidLeftGrain {
                relation: relation.to_owned(),
                field_id: field_id.clone(),
                row_index,
                reason: "grain field must not be SQL NULL",
            });
        }
        out.push(AntiJoinGrainField {
            field_id: field_id.clone(),
            value: val.clone(),
        });
    }
    Ok(out)
}

/// Checks ALL key fields for presence FIRST so a withheld/redacted component can never
/// hide behind a genuine `Value::Null` sibling in a composite key (`RFC-11` §J06).
fn extract_row_key_state(
    row: &Row,
    key_specs: &[(&str, SemanticType)],
    side: JoinSide,
    relation: &str,
    row_index: usize,
) -> Result<LeftRowKeyState, AntiJoinError> {
    let mut present_values = Vec::with_capacity(key_specs.len());
    for (field_id, expected_ty) in key_specs {
        let Some(val) = row.fields.get(*field_id) else {
            return Err(AntiJoinError::WithheldKeyField {
                side,
                relation: relation.to_owned(),
                field_id: (*field_id).to_owned(),
                row_index,
            });
        };
        present_values.push((*field_id, *expected_ty, val));
    }

    let mut null_key_fields = Vec::new();
    for (field_id, _, val) in &present_values {
        if matches!(val, Value::Null) {
            null_key_fields.push((*field_id).to_owned());
        }
    }
    if !null_key_fields.is_empty() {
        return Ok(LeftRowKeyState::NullKey { null_key_fields });
    }

    let mut components = Vec::with_capacity(present_values.len());
    for (field_id, expected_ty, val) in present_values {
        let scalar = value_to_key_scalar(val, expected_ty, side, relation, field_id)?;
        components.push(scalar);
    }
    let tuple = JoinKeyTuple::new(components).map_err(|err| {
        AntiJoinError::Exec(ExecError::TypeMismatch {
            detail: err.to_string(),
        })
    })?;
    Ok(LeftRowKeyState::NonNull(tuple))
}

fn value_to_key_scalar(
    value: &Value,
    expected_ty: SemanticType,
    side: JoinSide,
    relation: &str,
    field_id: &str,
) -> Result<JoinKeyScalar, AntiJoinError> {
    match (value, expected_ty) {
        (Value::String(s), SemanticType::String) => {
            JoinKeyScalar::string(s.clone()).map_err(|err| {
                AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("{side}.{relation}.{field_id}: {err}"),
                })
            })
        }
        (Value::ExactInt(i), SemanticType::ExactInt) => {
            let parsed = ExactInt::parse(&i.to_canonical_string()).map_err(ExecError::from)?;
            Ok(JoinKeyScalar::exact_int(&parsed))
        }
        (other, _) => Err(AntiJoinError::Exec(ExecError::TypeMismatch {
            detail: format!(
                "{side}.{relation}.{field_id} expected {expected_ty:?} key scalar, found {other:?}"
            ),
        })),
    }
}

// ---------------------------------------------------------------------------
// Phase 3: Right scan, existence index, forward multiplicity & bag digest check
// ---------------------------------------------------------------------------

fn scan_and_verify_right(
    request: &AntiJoinDispatchRequest<'_>,
    prep: &VerifiedAntiJoinPrep,
    provider: &AntiJoinBoundaryProvider<'_>,
    demanded_keys: &BTreeSet<JoinKeyTuple>,
    tracker: &mut ExactTracker,
    comparisons_used: &mut usize,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<usize, AntiJoinError> {
    let plan = request.checked.typed_plan();
    let right_ref = request.ir.join_node().right.scan_relation();
    let right_rows = provider
        .scan_side(
            JoinSide::Right,
            right_ref,
            &request.checked.right_subject().native_cut_digest,
            request.exec_ctx,
        )
        .map_err(map_provider_err)?;
    check_cancelled(request)?;

    if right_rows.len() > request.budget.max_right_scan_rows {
        return Err(AntiJoinError::BudgetExceeded {
            limit: "maxRightScanRows",
            observed: right_rows.len(),
            max: request.budget.max_right_scan_rows,
        });
    }

    let (mut right_bags, mut right_retained_bytes) =
        charge_right_scan_and_init_bags(request, &right_rows, demanded_keys, working_memory)?;
    let right_filters = request.ir.join_node().right.local_filters();
    let right_key_specs: Vec<(&str, SemanticType)> = plan
        .resolved_key_pairs()
        .iter()
        .map(|p| (p.right_field.as_str(), p.semantic_type))
        .collect();
    let is_forward_many_to_one = plan.direction() == JoinDirection::Forward
        && plan.cardinality() == RelationshipCardinality::ManyToOne;
    let keep_all_right_seg_rows =
        request.checked.coverage_mode() == JoinMatchCoverageMode::FullRightRelation;

    let right_rows_scanned = right_rows.len();
    let mut all_right_seg_rows = if keep_all_right_seg_rows {
        Vec::with_capacity(right_rows_scanned)
    } else {
        Vec::new()
    };
    let mut forward_seen_counts: BTreeMap<JoinKeyTuple, u64> = BTreeMap::new();

    for (row_index, mut row) in right_rows.into_iter().enumerate() {
        check_cancelled(request)?;
        let row_bytes = estimate_row_bytes(&row);
        row.fields = normalize_fields(row.fields)?;

        let seg_row_bytes = estimate_fields_bytes(&row.fields);
        working_memory.charge(seg_row_bytes)?;
        let seg_row = row_to_segment_row(&row)?;

        let passes = eval_side_local_filters(
            request,
            &row.fields,
            &right_filters,
            plan.right_relation(),
            row_index,
            tracker,
            comparisons_used,
            working_memory,
        )?;
        let maybe_key = if passes {
            extract_right_key(
                &row,
                &right_key_specs,
                plan.right_relation(),
                row_index,
                is_forward_many_to_one,
            )?
        } else {
            None
        };

        let bucket = if let Some(key) = maybe_key {
            charge_comparison(comparisons_used, request.budget.max_comparisons)?;
            if is_forward_many_to_one {
                record_forward_right_multiplicity(
                    &key,
                    &mut forward_seen_counts,
                    &mut right_retained_bytes,
                    working_memory,
                )?;
            }
            right_bags.get_mut(&key)
        } else {
            None
        };
        retain_right_segment_row(
            seg_row,
            seg_row_bytes,
            keep_all_right_seg_rows,
            &mut all_right_seg_rows,
            bucket,
            &mut right_retained_bytes,
            working_memory,
        )?;

        drop(row);
        working_memory.release(row_bytes);
    }

    if keep_all_right_seg_rows {
        verify_full_right_relation_digest(plan.right_relation(), prep, &all_right_seg_rows)?;
    }

    verify_right_bags_against_witness(request, prep, demanded_keys, &right_bags)?;
    drop(all_right_seg_rows);
    drop(right_bags);
    drop(forward_seen_counts);
    working_memory.release(right_retained_bytes);
    Ok(right_rows_scanned)
}

fn charge_right_scan_and_init_bags(
    request: &AntiJoinDispatchRequest<'_>,
    right_rows: &[Row],
    demanded_keys: &BTreeSet<JoinKeyTuple>,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<(BTreeMap<JoinKeyTuple, Vec<SegmentRow>>, usize), AntiJoinError> {
    // Charge scanned right rows before normalizing or copying into segment rows / bags.
    for row in right_rows {
        check_cancelled(request)?;
        working_memory.charge(estimate_row_bytes(row))?;
    }
    let mut right_retained_bytes = 0usize;
    let mut right_bags: BTreeMap<JoinKeyTuple, Vec<SegmentRow>> = BTreeMap::new();
    for key in demanded_keys {
        check_cancelled(request)?;
        let kb = estimate_join_key_bytes(key).saturating_add(24);
        working_memory.charge(kb)?;
        right_retained_bytes = right_retained_bytes.saturating_add(kb);
        right_bags.insert(key.clone(), Vec::new());
    }
    Ok((right_bags, right_retained_bytes))
}

fn extract_right_key(
    row: &Row,
    right_key_specs: &[(&str, SemanticType)],
    relation: &str,
    row_index: usize,
    is_forward_many_to_one: bool,
) -> Result<Option<JoinKeyTuple>, AntiJoinError> {
    match extract_row_key_state(row, right_key_specs, JoinSide::Right, relation, row_index)? {
        LeftRowKeyState::NonNull(key) => Ok(Some(key)),
        LeftRowKeyState::NullKey { null_key_fields } => {
            if is_forward_many_to_one {
                return Err(AntiJoinError::InvalidRightGrain {
                    relation: relation.to_owned(),
                    field_id: null_key_fields.join(","),
                    row_index,
                    reason: "right target key/grain component must not be SQL NULL",
                });
            }
            Ok(None)
        }
    }
}

fn record_forward_right_multiplicity(
    key: &JoinKeyTuple,
    forward_seen_counts: &mut BTreeMap<JoinKeyTuple, u64>,
    right_retained_bytes: &mut usize,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<(), AntiJoinError> {
    if !forward_seen_counts.contains_key(key) {
        let kb = estimate_join_key_bytes(key).saturating_add(16);
        working_memory.charge(kb)?;
        *right_retained_bytes = right_retained_bytes.saturating_add(kb);
    }
    let count = forward_seen_counts.entry(key.clone()).or_insert(0);
    *count = count.saturating_add(1);
    if *count > 1 {
        return Err(AntiJoinError::ForwardMultiplicityViolation {
            key: key.clone(),
            observed_multiplicity: *count,
        });
    }
    Ok(())
}

fn retain_right_segment_row(
    seg_row: SegmentRow,
    seg_row_bytes: usize,
    keep_all_right_seg_rows: bool,
    all_right_seg_rows: &mut Vec<SegmentRow>,
    bucket: Option<&mut Vec<SegmentRow>>,
    right_retained_bytes: &mut usize,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<(), AntiJoinError> {
    match (keep_all_right_seg_rows, bucket) {
        (true, Some(bag)) => {
            working_memory.charge(seg_row_bytes)?;
            all_right_seg_rows.push(seg_row.clone());
            bag.push(seg_row);
            *right_retained_bytes =
                right_retained_bytes.saturating_add(seg_row_bytes.saturating_mul(2));
        }
        (true, None) => {
            all_right_seg_rows.push(seg_row);
            *right_retained_bytes = right_retained_bytes.saturating_add(seg_row_bytes);
        }
        (false, Some(bag)) => {
            bag.push(seg_row);
            *right_retained_bytes = right_retained_bytes.saturating_add(seg_row_bytes);
        }
        (false, None) => {
            drop(seg_row);
            working_memory.release(seg_row_bytes);
        }
    }
    Ok(())
}

fn verify_full_right_relation_digest(
    right_relation: &str,
    prep: &VerifiedAntiJoinPrep,
    all_right_seg_rows: &[SegmentRow],
) -> Result<(), AntiJoinError> {
    let expected_digest = prep.right_full_content_digest.as_ref().ok_or_else(|| {
        AntiJoinError::TamperedAbsenceWitness {
            reason: "FullRightRelation witness missing rightFullContentDigest".to_owned(),
        }
    })?;
    let expected_total =
        prep.right_total_row_count
            .ok_or_else(|| AntiJoinError::TamperedAbsenceWitness {
                reason: "FullRightRelation witness missing rightTotalRowCount".to_owned(),
            })?;
    let (observed_digest, _) =
        canonical_segment_rows_digest_hex(all_right_seg_rows).map_err(|err| {
            AntiJoinError::Exec(ExecError::TypeMismatch {
                detail: err.to_string(),
            })
        })?;
    let observed_total = u64::try_from(all_right_seg_rows.len()).unwrap_or(u64::MAX);
    if observed_total != expected_total || observed_digest != *expected_digest {
        return Err(AntiJoinError::RuntimeContentMismatch {
            side: JoinSide::Right,
            relation: right_relation.to_owned(),
            expected_digest: expected_digest.clone(),
            observed_digest,
        });
    }
    Ok(())
}

fn verify_right_bags_against_witness(
    request: &AntiJoinDispatchRequest<'_>,
    prep: &VerifiedAntiJoinPrep,
    demanded_keys: &BTreeSet<JoinKeyTuple>,
    right_bags: &BTreeMap<JoinKeyTuple, Vec<SegmentRow>>,
) -> Result<(), AntiJoinError> {
    for key in demanded_keys {
        check_cancelled(request)?;
        let Some(witness_entry) = prep.witnessed_keys.get(key) else {
            return Err(AntiJoinError::MissingKeyAbsenceWitness { key: key.clone() });
        };
        let Some(admitted_count) = request.checked.key_multiplicity(key) else {
            return Err(AntiJoinError::MissingKeyAbsenceWitness { key: key.clone() });
        };
        if admitted_count != witness_entry.count {
            return Err(AntiJoinError::TamperedAbsenceWitness {
                reason: format!("multiplicity disagreement for {key:?}"),
            });
        }
        let runtime_bag = right_bags.get(key).map_or(&[][..], Vec::as_slice);
        let observed_count = u64::try_from(runtime_bag.len()).unwrap_or(u64::MAX);
        if observed_count != witness_entry.count {
            return Err(AntiJoinError::RuntimeBagCountMismatch {
                key: key.clone(),
                expected_count: witness_entry.count,
                observed_count,
            });
        }
        let (observed_bag_digest, _) =
            canonical_segment_rows_digest_hex(runtime_bag).map_err(|err| {
                AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: err.to_string(),
                })
            })?;
        if observed_bag_digest != witness_entry.bag_digest {
            return Err(AntiJoinError::RuntimeBagDigestMismatch {
                key: key.clone(),
                expected_digest: witness_entry.bag_digest.clone(),
                observed_digest: observed_bag_digest,
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Phase 4: Anti-join emission (strictly witnessed zero-match or genuine NULL)
// ---------------------------------------------------------------------------

fn emit_anti_join_rows(
    request: &AntiJoinDispatchRequest<'_>,
    prep: &VerifiedAntiJoinPrep,
    surviving_left: Vec<PreparedLeftRow>,
    comparisons_used: &mut usize,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<(Vec<AntiJoinOutputRow>, usize, usize, usize), AntiJoinError> {
    let plan = request.checked.typed_plan();
    let direction = plan.direction();
    let relationship = plan.relationship();
    let is_forward_many_to_one = direction == JoinDirection::Forward
        && plan.cardinality() == RelationshipCardinality::ManyToOne;

    let mut emitted = Vec::new();
    let mut witnessed_absence_rows = 0usize;
    let mut null_key_rows = 0usize;
    let mut matched_rows_dropped = 0usize;

    for row in surviving_left {
        check_cancelled(request)?;
        charge_comparison(comparisons_used, request.budget.max_comparisons)?;

        let basis = match row.key_state {
            LeftRowKeyState::NullKey { null_key_fields } => {
                null_key_rows = null_key_rows.saturating_add(1);
                AbsenceBasis::NullKey(NullKeyAbsence {
                    null_key_fields,
                    relationship: relationship.to_owned(),
                    direction,
                })
            }
            LeftRowKeyState::NonNull(key) => {
                let Some(entry) = prep.witnessed_keys.get(&key) else {
                    return Err(AntiJoinError::MissingKeyAbsenceWitness { key });
                };
                match entry.count {
                    0 => {
                        if entry.bag_digest != prep.empty_bag_digest {
                            return Err(AntiJoinError::TamperedAbsenceWitness {
                                reason: format!(
                                    "zero-match key {key:?} lacked canonical empty bag digest"
                                ),
                            });
                        }
                        witnessed_absence_rows = witnessed_absence_rows.saturating_add(1);
                        AbsenceBasis::WitnessedZeroMatch(WitnessedAbsence {
                            key,
                            witness_id: prep.witness_id.clone(),
                            match_witness_digest: request.checked.match_witness_digest().to_owned(),
                            empty_right_bag_digest: entry.bag_digest.clone(),
                            coverage_mode: request.checked.coverage_mode(),
                            relationship: relationship.to_owned(),
                            direction,
                            obligation_id: prep.match_obligation_id.clone(),
                        })
                    }
                    1 => {
                        matched_rows_dropped = matched_rows_dropped.saturating_add(1);
                        working_memory.release(row.retained_bytes);
                        continue;
                    }
                    n if is_forward_many_to_one => {
                        return Err(AntiJoinError::ForwardMultiplicityViolation {
                            key,
                            observed_multiplicity: n,
                        });
                    }
                    _ => {
                        matched_rows_dropped = matched_rows_dropped.saturating_add(1);
                        working_memory.release(row.retained_bytes);
                        continue;
                    }
                }
            }
        };

        if emitted.len() >= request.budget.max_emitted_rows {
            return Err(AntiJoinError::BudgetExceeded {
                limit: "maxEmittedRows",
                observed: emitted.len().saturating_add(1),
                max: request.budget.max_emitted_rows,
            });
        }
        working_memory.release(row.grain_key_bytes);
        working_memory.charge(estimate_absence_basis_bytes(&basis))?;
        emitted.push(AntiJoinOutputRow {
            fields: row.fields,
            evidence_refs: row.evidence_refs,
            absence: AntiJoinRowBasis::Row {
                left_grain: row.left_grain,
                basis,
            },
        });
    }

    Ok((
        emitted,
        witnessed_absence_rows,
        null_key_rows,
        matched_rows_dropped,
    ))
}

// ---------------------------------------------------------------------------
// Guarded boundary provider & value conversion helpers
// ---------------------------------------------------------------------------

struct AntiJoinBoundaryProvider<'a> {
    inner: &'a dyn CutProvider,
    expected_cut_digest: &'a str,
    left_relation: &'a str,
    right_relation: &'a str,
    allow_right_scan: bool,
    left_scans: AtomicUsize,
    right_scans: AtomicUsize,
    dispatch_cancelled: &'a AtomicBool,
}

impl AntiJoinBoundaryProvider<'_> {
    fn left_scan_count(&self) -> usize {
        self.left_scans.load(Ordering::SeqCst)
    }

    fn right_scan_count(&self) -> usize {
        self.right_scans.load(Ordering::SeqCst)
    }

    fn scan_side(
        &self,
        side: JoinSide,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        if ctx.is_cancelled() || self.dispatch_cancelled.load(Ordering::SeqCst) {
            return Err(ExecError::Cancelled);
        }
        ctx.require_scope(&relation.name)?;
        if relation.layer != Layer::Silver {
            return Err(ExecError::ScopeDenied {
                relation: relation.name.clone(),
            });
        }
        if cut_digest != self.expected_cut_digest {
            return Err(ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            });
        }

        match side {
            JoinSide::Left => {
                if relation.name != self.left_relation {
                    return Err(ExecError::ScopeDenied {
                        relation: relation.name.clone(),
                    });
                }
                let prior = self.left_scans.fetch_add(1, Ordering::SeqCst);
                if prior >= 1 {
                    return Err(ExecError::TypeMismatch {
                        detail: "anti-join boundary refused duplicate left scan".to_owned(),
                    });
                }
            }
            JoinSide::Right => {
                if relation.name != self.right_relation {
                    return Err(ExecError::ScopeDenied {
                        relation: relation.name.clone(),
                    });
                }
                if !self.allow_right_scan {
                    return Err(ExecError::TypeMismatch {
                        detail: "anti-join boundary refused right scan under zero-right-scan mode"
                            .to_owned(),
                    });
                }
                let prior = self.right_scans.fetch_add(1, Ordering::SeqCst);
                if prior >= 1 {
                    return Err(ExecError::TypeMismatch {
                        detail: "anti-join boundary refused duplicate right scan".to_owned(),
                    });
                }
            }
        }

        self.inner.scan(relation, cut_digest, ctx)
    }
}

fn row_to_segment_row(row: &Row) -> Result<SegmentRow, AntiJoinError> {
    let mut values = BTreeMap::new();
    for (k, v) in &row.fields {
        values.insert(k.clone(), exec_value_to_canonical(v)?);
    }
    Ok(SegmentRow { values })
}

fn exec_value_to_canonical(value: &Value) -> Result<CanonicalValue, AntiJoinError> {
    match value {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        Value::String(s) => {
            if s.as_bytes().contains(&0) {
                return Err(AntiJoinError::Exec(ExecError::TypeMismatch {
                    detail: "string value must not contain NUL bytes".to_owned(),
                }));
            }
            Ok(CanonicalValue::String(s.clone()))
        }
        Value::ExactInt(i) => {
            let parsed = ExactInt::parse(&i.to_canonical_string()).map_err(ExecError::from)?;
            Ok(CanonicalValue::ExactInt(parsed))
        }
        Value::ExactRational(r) => {
            let mut map = Map::new();
            map.insert(
                "$type".to_owned(),
                JsonValue::String(EXACT_RATIONAL_TAG.to_owned()),
            );
            map.insert("num".to_owned(), JsonValue::String(r.num_string()));
            map.insert("den".to_owned(), JsonValue::String(r.den_string()));
            let rat = decode_exact_rational(&JsonValue::Object(map)).map_err(ExecError::from)?;
            Ok(CanonicalValue::ExactRational(rat))
        }
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(AntiJoinError::Exec(ExecError::NonFinite));
            }
            Ok(CanonicalValue::Binary64Finite(if *f == 0.0 {
                0.0
            } else {
                *f
            }))
        }
    }
}

pub(crate) fn charge_comparison(used: &mut usize, max: usize) -> Result<(), AntiJoinError> {
    let next = used.saturating_add(1);
    if next > max {
        return Err(AntiJoinError::BudgetExceeded {
            limit: "maxComparisons",
            observed: next,
            max,
        });
    }
    *used = next;
    Ok(())
}

fn check_cancelled(request: &AntiJoinDispatchRequest<'_>) -> Result<(), AntiJoinError> {
    if request.exec_ctx.is_cancelled() || request.contracts.cancelled.load(Ordering::SeqCst) {
        return Err(AntiJoinError::Cancelled);
    }
    Ok(())
}

fn map_provider_err(err: ExecError) -> AntiJoinError {
    match err {
        ExecError::Cancelled => AntiJoinError::Cancelled,
        other => AntiJoinError::Exec(other),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests fail loudly"
)]
mod tests {
    use super::*;
    use crate::exec::InMemoryCutProvider;

    // Regression G-14: AntiJoinBoundaryProvider::scan_side tracks left and right scans
    // independently even when left_relation == right_relation (self-anti-join).
    #[test]
    fn boundary_provider_scan_side_supports_self_anti_join_independently() {
        const CUT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
        let mut inner = InMemoryCutProvider::new();
        inner.insert(
            CUT,
            "Employee",
            vec![Row::new(BTreeMap::from([(
                "id".to_owned(),
                Value::String("E1".to_owned()),
            )]))],
        );
        let rel = RelationRef {
            layer: Layer::Silver,
            name: "Employee".to_owned(),
            schema_digest: None,
        };
        let ctx = ExecContext::with_scopes(["Employee"]);
        let cancelled = AtomicBool::new(false);

        let provider = AntiJoinBoundaryProvider {
            inner: &inner,
            expected_cut_digest: CUT,
            left_relation: "Employee",
            right_relation: "Employee",
            allow_right_scan: true,
            left_scans: AtomicUsize::new(0),
            right_scans: AtomicUsize::new(0),
            dispatch_cancelled: &cancelled,
        };

        let left_rows = provider
            .scan_side(JoinSide::Left, &rel, CUT, &ctx)
            .expect("left self-scan must succeed");
        assert_eq!(left_rows.len(), 1);
        assert_eq!(provider.left_scan_count(), 1);
        assert_eq!(provider.right_scan_count(), 0);

        let right_rows = provider
            .scan_side(JoinSide::Right, &rel, CUT, &ctx)
            .expect("right self-scan must succeed independently of left scan");
        assert_eq!(right_rows.len(), 1);
        assert_eq!(provider.left_scan_count(), 1);
        assert_eq!(provider.right_scan_count(), 1);

        // Duplicate scans on either side must still be refused.
        let dup_left = provider.scan_side(JoinSide::Left, &rel, CUT, &ctx);
        assert!(
            matches!(dup_left, Err(ExecError::TypeMismatch { ref detail }) if detail.contains("duplicate left scan")),
            "duplicate left scan must be refused, got {dup_left:?}"
        );
        let dup_right = provider.scan_side(JoinSide::Right, &rel, CUT, &ctx);
        assert!(
            matches!(dup_right, Err(ExecError::TypeMismatch { ref detail }) if detail.contains("duplicate right scan")),
            "duplicate right scan must be refused, got {dup_right:?}"
        );

        // Under zero-right-scan mode, right self-scan must still be refused while left succeeds.
        let zero_right = AntiJoinBoundaryProvider {
            inner: &inner,
            expected_cut_digest: CUT,
            left_relation: "Employee",
            right_relation: "Employee",
            allow_right_scan: false,
            left_scans: AtomicUsize::new(0),
            right_scans: AtomicUsize::new(0),
            dispatch_cancelled: &cancelled,
        };
        assert!(
            zero_right
                .scan_side(JoinSide::Left, &rel, CUT, &ctx)
                .is_ok()
        );
        let refused_right = zero_right.scan_side(JoinSide::Right, &rel, CUT, &ctx);
        assert!(
            matches!(refused_right, Err(ExecError::TypeMismatch { ref detail }) if detail.contains("zero-right-scan")),
            "right self-scan under zero-right-scan mode must be refused, got {refused_right:?}"
        );
    }
}
