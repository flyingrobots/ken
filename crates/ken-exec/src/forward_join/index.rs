//! Budgeted right-side index construction, key/grain extraction, local operand
//! filtering, runtime coverage consistency verification, and forward `Inner` / `Left`
//! probing (`V04`: `RFC-11` §J05, §J08).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;

use ken_canon::{EXACT_RATIONAL_TAG, ExactInt, decode_exact_rational};
use ken_compiler::containment::{SegmentRow, canonical_segment_rows_digest_hex};
use ken_compiler::evidence::CanonicalValue;
use ken_compiler::join_coverage::{JoinKeyScalar, JoinKeyTuple, JoinMatchCoverageMode};
use ken_compiler::{BooleanOp, CompareOp, Expr, JoinKind, JoinSide, LiteralValue, SemanticType};
use ken_numeric::{ExactBigInt, ExactBigRational, ExactTracker};
use serde_json::{Map, Value as JsonValue};

use crate::exec::{ExecContext, ExecError, Row, Value, cmp_non_null, value_debug_key};
use crate::forward_join::{
    ForwardJoinBudget, ForwardJoinDispatchRequest, ForwardJoinError, ForwardJoinOutputRow,
    ForwardJoinPhase, ForwardJoinTracer, GrainKey, GrainScalar, JoinMatchState, JoinRowLineage,
    JoinUnmatchedReason, VerifiedWitnessCommitments, check_cancelled, check_cancelled_flags,
};
use crate::like::{LikeWorkHooks, eval_sql_like_bounded};

/// Mutable resource accounting tracker enforced across filtering, indexing, probing,
/// and post-join operators.
#[derive(Debug, Clone)]
pub(crate) struct BudgetTracker {
    budget: ForwardJoinBudget,
    current_memory_bytes: usize,
    peak_memory_bytes: usize,
    comparisons: u64,
}

impl BudgetTracker {
    pub(crate) const fn new(budget: ForwardJoinBudget) -> Self {
        Self {
            budget,
            current_memory_bytes: 0,
            peak_memory_bytes: 0,
            comparisons: 0,
        }
    }

    pub(crate) const fn peak_memory_bytes(&self) -> usize {
        self.peak_memory_bytes
    }

    pub(crate) const fn comparisons(&self) -> u64 {
        self.comparisons
    }

    pub(crate) const fn remaining_memory_bytes(&self) -> usize {
        self.budget
            .max_working_memory_bytes
            .saturating_sub(self.current_memory_bytes)
    }

    pub(crate) fn charge_memory(
        &mut self,
        bytes: usize,
        phase: ForwardJoinPhase,
    ) -> Result<(), ForwardJoinError> {
        let next = self.current_memory_bytes.saturating_add(bytes);
        if next > self.budget.max_working_memory_bytes {
            return Err(ForwardJoinError::BudgetExceeded {
                limit: "maxWorkingMemoryBytes",
                phase,
                observed: next,
                max: self.budget.max_working_memory_bytes,
            });
        }
        self.current_memory_bytes = next;
        if next > self.peak_memory_bytes {
            self.peak_memory_bytes = next;
        }
        Ok(())
    }

    pub(crate) const fn release_memory(&mut self, bytes: usize) {
        self.current_memory_bytes = self.current_memory_bytes.saturating_sub(bytes);
    }

    pub(crate) fn charge_comparison(
        &mut self,
        phase: ForwardJoinPhase,
    ) -> Result<(), ForwardJoinError> {
        let next = self.comparisons.saturating_add(1);
        if next > self.budget.max_comparisons {
            let observed = usize::try_from(next).unwrap_or(usize::MAX);
            let max = usize::try_from(self.budget.max_comparisons).unwrap_or(usize::MAX);
            return Err(ForwardJoinError::BudgetExceeded {
                limit: "maxComparisons",
                phase,
                observed,
                max,
            });
        }
        self.comparisons = next;
        Ok(())
    }

    pub(crate) fn check_distinct_keys(
        &self,
        next_count: usize,
        phase: ForwardJoinPhase,
    ) -> Result<(), ForwardJoinError> {
        if next_count > self.budget.max_distinct_keys {
            return Err(ForwardJoinError::BudgetExceeded {
                limit: "maxDistinctKeys",
                phase,
                observed: next_count,
                max: self.budget.max_distinct_keys,
            });
        }
        Ok(())
    }

    pub(crate) fn check_output_rows(
        &self,
        next_count: usize,
        phase: ForwardJoinPhase,
    ) -> Result<(), ForwardJoinError> {
        if next_count > self.budget.max_output_rows {
            return Err(ForwardJoinError::BudgetExceeded {
                limit: "maxOutputRows",
                phase,
                observed: next_count,
                max: self.budget.max_output_rows,
            });
        }
        Ok(())
    }
}

/// Extracted join key status for a single row.
#[derive(Debug, Clone)]
pub(crate) enum KeyExtraction {
    /// Complete non-null ordered join key tuple.
    NonNull(JoinKeyTuple),
    /// At least one join key component was an explicit SQL `NULL`.
    NullKey { null_fields: Vec<String> },
}

/// Filtered left row carrying its extracted hidden grain, key status, and sorted evidence.
#[derive(Debug, Clone)]
pub(crate) struct PreparedLeftRow {
    pub(crate) row: Row,
    pub(crate) left_grain: GrainKey,
    pub(crate) key: KeyExtraction,
    pub(crate) left_evidence_refs: Vec<String>,
}

/// Complete filtered left batch validated against the admitted
/// [`ken_compiler::join_coverage::CheckedJoinExecutionContext`].
#[derive(Debug, Clone)]
pub(crate) struct PreparedLeftBatch {
    pub(crate) rows: Vec<PreparedLeftRow>,
}

/// Indexed qualifying right row retained in the budgeted right index.
#[derive(Debug, Clone)]
pub(crate) struct IndexedRightRow {
    pub(crate) fields: BTreeMap<String, Value>,
    pub(crate) right_grain: GrainKey,
    pub(crate) right_evidence_refs: Vec<String>,
    pub(crate) bag_digest: String,
}

/// Budgeted right-side equijoin index keyed by exact [`JoinKeyTuple`].
#[derive(Debug, Clone)]
pub(crate) struct RightIndex {
    entries: BTreeMap<JoinKeyTuple, IndexedRightRow>,
    pub(crate) filtered_row_count: usize,
}

impl RightIndex {
    pub(crate) const fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
            filtered_row_count: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn get(&self, key: &JoinKeyTuple) -> Option<&IndexedRightRow> {
        self.entries.get(key)
    }
}

/// Internal row flowing through `Join` -> `Filter` -> `Project` / `Group` -> `Sort` -> `Limit`.
#[derive(Debug, Clone)]
pub(crate) struct PipelineRow {
    pub(crate) left_fields: BTreeMap<String, Value>,
    pub(crate) right_fields: BTreeMap<String, Value>,
    pub(crate) alias_fields: BTreeMap<String, Value>,
    pub(crate) raw_join_in_scope: bool,
    pub(crate) is_grouped: bool,
    pub(crate) preserved_left_grains: Vec<GrainKey>,
    pub(crate) match_state: Option<JoinMatchState>,
    pub(crate) lineage: Vec<JoinRowLineage>,
    pub(crate) evidence_refs: Vec<String>,
}

impl PipelineRow {
    pub(crate) fn canonical_tie_key(&self) -> String {
        if self.raw_join_in_scope {
            let mut parts = Vec::with_capacity(
                self.left_fields
                    .len()
                    .saturating_add(self.right_fields.len()),
            );
            for (k, v) in &self.left_fields {
                parts.push(format!("L.{k}={}", value_debug_key(v)));
            }
            for (k, v) in &self.right_fields {
                parts.push(format!("R.{k}={}", value_debug_key(v)));
            }
            parts.join("\0")
        } else {
            let mut parts = Vec::with_capacity(self.alias_fields.len());
            for (k, v) in &self.alias_fields {
                parts.push(format!("A.{k}={}", value_debug_key(v)));
            }
            parts.join("\0")
        }
    }

    pub(crate) fn into_output_row(self) -> ForwardJoinOutputRow {
        let fields = if self.raw_join_in_scope {
            let mut merged = BTreeMap::new();
            for (k, v) in self.left_fields {
                merged.insert(format!("left.{k}"), v);
            }
            for (k, v) in self.right_fields {
                merged.insert(format!("right.{k}"), v);
            }
            merged
        } else {
            self.alias_fields
        };
        ForwardJoinOutputRow {
            fields,
            preserved_left_grains: self.preserved_left_grains,
            match_state: self.match_state,
            lineage: self.lineage,
            evidence_refs: self.evidence_refs,
        }
    }
}

/// Streaming/incremental left operand filter, grain/key extractor, and raw content verifier.
pub(crate) struct LeftScanAccumulator<'a> {
    left_filters: Vec<&'a Expr>,
    key_specs: Vec<(String, SemanticType)>,
    raw_seg_rows: Vec<SegmentRow>,
    prepared: Vec<PreparedLeftRow>,
    observed_keys: BTreeSet<JoinKeyTuple>,
    discarded_bytes: usize,
    row_idx: usize,
}

impl<'a> LeftScanAccumulator<'a> {
    pub(crate) fn new(request: &'a ForwardJoinDispatchRequest<'_>) -> Self {
        let plan = request.checked.typed_plan();
        let left_filters = request.ir.join_node().left.local_filters();
        let key_specs: Vec<(String, SemanticType)> = plan
            .resolved_key_pairs()
            .iter()
            .map(|p| (p.left_field.clone(), p.semantic_type))
            .collect();
        Self {
            left_filters,
            key_specs,
            raw_seg_rows: Vec::new(),
            prepared: Vec::new(),
            observed_keys: BTreeSet::new(),
            discarded_bytes: 0,
            row_idx: 0,
        }
    }

    /// Processes one scanned left row whose raw `row_bytes` have already been charged
    /// against `accounting` in [`ForwardJoinPhase::LeftScan`].
    pub(crate) fn push_row(
        &mut self,
        row: Row,
        row_bytes: usize,
        request: &ForwardJoinDispatchRequest<'_>,
        exact_tracker: &mut ExactTracker,
        accounting: &mut BudgetTracker,
        tracer: Option<&ForwardJoinTracer>,
    ) -> Result<(), ForwardJoinError> {
        check_cancelled(request, ForwardJoinPhase::LeftLocalFilter, tracer)?;
        let current_idx = self.row_idx;
        self.row_idx = self.row_idx.saturating_add(1);

        let mut filter_ctx = LocalEvalContext {
            request,
            exact_tracker,
            accounting,
            tracer,
            phase: ForwardJoinPhase::LeftLocalFilter,
        };
        if !eval_local_filters(&row, &self.left_filters, JoinSide::Left, &mut filter_ctx)? {
            let seg_row = row_to_segment_row(&row)?;
            self.raw_seg_rows.push(seg_row);
            self.discarded_bytes = self.discarded_bytes.saturating_add(row_bytes);
            return Ok(());
        }

        let plan = request.checked.typed_plan();
        let left_grain = extract_grain_key(
            &row,
            plan.left_grain(),
            JoinSide::Left,
            plan.left_relation(),
        )?;
        let key = extract_join_key(
            &row,
            &self.key_specs,
            JoinSide::Left,
            plan.left_relation(),
            current_idx,
        )?;
        if let KeyExtraction::NonNull(ref tuple) = key {
            if request.checked.key_multiplicity(tuple).is_none() {
                return Err(ForwardJoinError::UncoveredDemandedKey { key: tuple.clone() });
            }
            self.observed_keys.insert(tuple.clone());
        }
        let seg_row = row_to_segment_row(&row)?;
        self.raw_seg_rows.push(seg_row);

        let left_evidence_refs = canonical_evidence_refs(&row.evidence_refs);
        accounting.charge_memory(
            estimate_grain_bytes(&left_grain),
            ForwardJoinPhase::LeftLocalFilter,
        )?;
        self.prepared.push(PreparedLeftRow {
            row,
            left_grain,
            key,
            left_evidence_refs,
        });
        Ok(())
    }

    /// Verifies filtered row count, demanded key set, and raw left content digest against
    /// the admitted witness commitments before releasing discarded row memory.
    pub(crate) fn finish(
        self,
        request: &ForwardJoinDispatchRequest<'_>,
        commitments: &VerifiedWitnessCommitments,
        accounting: &mut BudgetTracker,
        tracer: Option<&ForwardJoinTracer>,
    ) -> Result<PreparedLeftBatch, ForwardJoinError> {
        let observed_count = u64::try_from(self.prepared.len()).unwrap_or(u64::MAX);
        if observed_count != request.checked.left_filtered_row_count() {
            return Err(ForwardJoinError::RuntimeDivergence {
                detail: format!(
                    "filtered left row count {observed_count} disagreed with admitted count {}",
                    request.checked.left_filtered_row_count()
                ),
            });
        }

        let observed_keys_vec: Vec<JoinKeyTuple> = self.observed_keys.into_iter().collect();
        if observed_keys_vec != request.checked.demanded_keys() {
            return Err(ForwardJoinError::RuntimeDivergence {
                detail:
                    "runtime filtered left demanded key set disagreed with admitted demanded keys"
                        .to_owned(),
            });
        }

        let (observed_left_digest, _) = canonical_segment_rows_digest_hex(&self.raw_seg_rows)
            .map_err(|err| {
                ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: err.to_string(),
                })
            })?;
        if observed_left_digest != commitments.left_input_content_digest {
            return Err(ForwardJoinError::RuntimeDivergence {
                detail: format!(
                    "runtime left input content digest {observed_left_digest} disagreed with admitted digest {}",
                    commitments.left_input_content_digest
                ),
            });
        }

        drop(self.raw_seg_rows);
        accounting.release_memory(self.discarded_bytes);

        if let Some(t) = tracer {
            t.record(
                ForwardJoinPhase::LeftLocalFilter,
                format!("retained {} filtered left rows", self.prepared.len()),
                false,
            );
        }

        Ok(PreparedLeftBatch {
            rows: self.prepared,
        })
    }
}

/// Streaming/incremental right operand filter, budgeted equijoin index builder, and
/// runtime right content commitment verifier (`RFC-11` §J04–§J05).
pub(crate) struct RightIndexBuilder<'a> {
    right_filters: Vec<&'a Expr>,
    key_specs: Vec<(String, SemanticType)>,
    is_full_right: bool,
    release_discarded_immediately: bool,
    all_right_seg_rows: Vec<SegmentRow>,
    entries: BTreeMap<JoinKeyTuple, IndexedRightRow>,
    filtered_row_count: usize,
    discarded_bytes: usize,
}

impl<'a> RightIndexBuilder<'a> {
    pub(crate) fn new(
        request: &'a ForwardJoinDispatchRequest<'_>,
        release_discarded_immediately: bool,
    ) -> Self {
        let plan = request.checked.typed_plan();
        let right_filters = request.ir.join_node().right.local_filters();
        let key_specs: Vec<(String, SemanticType)> = plan
            .resolved_key_pairs()
            .iter()
            .map(|p| (p.right_field.clone(), p.semantic_type))
            .collect();
        let is_full_right =
            request.checked.coverage_mode() == JoinMatchCoverageMode::FullRightRelation;
        Self {
            right_filters,
            key_specs,
            is_full_right,
            release_discarded_immediately,
            all_right_seg_rows: Vec::new(),
            entries: BTreeMap::new(),
            filtered_row_count: 0,
            discarded_bytes: 0,
        }
    }

    /// Processes one scanned right row whose raw `row_bytes` have already been charged
    /// against `accounting` in [`ForwardJoinPhase::RightScan`].
    pub(crate) fn push_row(
        &mut self,
        row: Row,
        row_bytes: usize,
        request: &ForwardJoinDispatchRequest<'_>,
        exact_tracker: &mut ExactTracker,
        accounting: &mut BudgetTracker,
        tracer: Option<&ForwardJoinTracer>,
    ) -> Result<(), ForwardJoinError> {
        check_cancelled(request, ForwardJoinPhase::RightLocalFilter, tracer)?;
        let mut filter_ctx = LocalEvalContext {
            request,
            exact_tracker,
            accounting,
            tracer,
            phase: ForwardJoinPhase::RightLocalFilter,
        };
        if !eval_local_filters(&row, &self.right_filters, JoinSide::Right, &mut filter_ctx)? {
            if self.is_full_right {
                let seg_row = row_to_segment_row(&row)?;
                self.all_right_seg_rows.push(seg_row);
                self.discarded_bytes = self.discarded_bytes.saturating_add(row_bytes);
            } else if self.release_discarded_immediately {
                accounting.release_memory(row_bytes);
            } else {
                self.discarded_bytes = self.discarded_bytes.saturating_add(row_bytes);
            }
            return Ok(());
        }

        let row_idx = self.filtered_row_count;
        self.filtered_row_count = self.filtered_row_count.saturating_add(1);

        check_cancelled(request, ForwardJoinPhase::RightIndexBuild, tracer)?;

        let plan = request.checked.typed_plan();
        let right_grain = extract_grain_key(
            &row,
            plan.right_grain(),
            JoinSide::Right,
            plan.right_relation(),
        )?;
        let key_tuple = match extract_join_key(
            &row,
            &self.key_specs,
            JoinSide::Right,
            plan.right_relation(),
            row_idx,
        )? {
            KeyExtraction::NonNull(tuple) => tuple,
            KeyExtraction::NullKey { null_fields } => {
                return Err(ForwardJoinError::InvalidGrain {
                    side: JoinSide::Right,
                    relation: plan.right_relation().to_owned(),
                    field_id: null_fields.join(","),
                    detail: "right target key/grain component must not be SQL NULL".to_owned(),
                });
            }
        };

        accounting.charge_comparison(ForwardJoinPhase::RightIndexBuild)?;
        if self.entries.contains_key(&key_tuple) {
            return Err(ForwardJoinError::DuplicateRightKey {
                key: key_tuple,
                observed_count: 2,
            });
        }

        let next_keys = self.entries.len().saturating_add(1);
        accounting.check_distinct_keys(next_keys, ForwardJoinPhase::RightIndexBuild)?;

        let seg_row = row_to_segment_row(&row)?;
        let (bag_digest, _) = canonical_segment_rows_digest_hex(std::slice::from_ref(&seg_row))
            .map_err(|err| {
                ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: err.to_string(),
                })
            })?;
        if self.is_full_right {
            self.all_right_seg_rows.push(seg_row);
        }

        let index_overhead =
            estimate_key_bytes(&key_tuple).saturating_add(estimate_grain_bytes(&right_grain));
        accounting.charge_memory(index_overhead, ForwardJoinPhase::RightIndexBuild)?;

        let right_evidence_refs = canonical_evidence_refs(&row.evidence_refs);
        self.entries.insert(
            key_tuple,
            IndexedRightRow {
                fields: row.fields,
                right_grain,
                right_evidence_refs,
                bag_digest,
            },
        );

        if let Some(t) = tracer {
            t.maybe_inject_cancel(
                ForwardJoinPhase::RightIndexBuild,
                self.entries.len(),
                request.exec_ctx,
            );
            check_cancelled(request, ForwardJoinPhase::RightIndexBuild, tracer)?;
        }
        Ok(())
    }

    /// Finalizes the right index, verifies per-key multiplicities, per-key right bag digests,
    /// and full right relation content digest (when `FullRightRelation`) against `commitments`,
    /// and releases discarded raw right row memory.
    pub(crate) fn finish(
        self,
        request: &ForwardJoinDispatchRequest<'_>,
        commitments: &VerifiedWitnessCommitments,
        accounting: &mut BudgetTracker,
        tracer: Option<&ForwardJoinTracer>,
    ) -> Result<RightIndex, ForwardJoinError> {
        check_cancelled(request, ForwardJoinPhase::RightIndexBuild, tracer)?;

        if let Some(t) = tracer {
            t.record(
                ForwardJoinPhase::RightLocalFilter,
                format!("retained {} qualifying right rows", self.filtered_row_count),
                false,
            );
            t.record(
                ForwardJoinPhase::RightIndexBuild,
                format!(
                    "built right index with {} distinct keys",
                    self.entries.len()
                ),
                false,
            );
        }

        let index = RightIndex {
            entries: self.entries,
            filtered_row_count: self.filtered_row_count,
        };
        verify_right_index_against_admitted(
            request,
            commitments,
            &index,
            self.is_full_right
                .then_some(self.all_right_seg_rows.as_slice()),
        )?;

        drop(self.all_right_seg_rows);
        accounting.release_memory(self.discarded_bytes);

        Ok(index)
    }
}

/// Verifies that the runtime right index agrees with the admitted witness multiplicities
/// and content commitments for every demanded key `k in K` (and the full right relation
/// digest when `FullRightRelation`).
pub(crate) fn verify_right_index_against_admitted(
    request: &ForwardJoinDispatchRequest<'_>,
    commitments: &VerifiedWitnessCommitments,
    index: &RightIndex,
    all_right_seg_rows: Option<&[SegmentRow]>,
) -> Result<(), ForwardJoinError> {
    for (demanded_key, (admitted_mult, expected_bag_digest)) in &commitments.key_bag_digests {
        if *admitted_mult > 1 {
            return Err(ForwardJoinError::DuplicateRightKey {
                key: demanded_key.clone(),
                observed_count: *admitted_mult,
            });
        }
        match (index.get(demanded_key), *admitted_mult) {
            (Some(indexed), 1) => {
                if indexed.bag_digest != *expected_bag_digest {
                    return Err(ForwardJoinError::RuntimeDivergence {
                        detail: format!(
                            "right bag content digest for key {demanded_key:?} was {}, admitted {expected_bag_digest}",
                            indexed.bag_digest
                        ),
                    });
                }
            }
            (None, 0) => {
                if commitments.empty_bag_digest != *expected_bag_digest {
                    return Err(ForwardJoinError::RuntimeDivergence {
                        detail: format!(
                            "empty right bag digest for absent key {demanded_key:?} disagreed with admitted digest {expected_bag_digest}"
                        ),
                    });
                }
            }
            (observed, expected) => {
                let observed_mult = u64::from(observed.is_some());
                return Err(ForwardJoinError::RuntimeDivergence {
                    detail: format!(
                        "right index multiplicity for key {demanded_key:?} was {observed_mult}, admitted {expected}"
                    ),
                });
            }
        }
    }

    if request.checked.coverage_mode() == JoinMatchCoverageMode::FullRightRelation
        && let Some(raw_rows) = all_right_seg_rows
    {
        let expected_digest = commitments
            .right_full_content_digest
            .as_deref()
            .ok_or_else(|| ForwardJoinError::RuntimeDivergence {
                detail: "FullRightRelation witness missing rightFullContentDigest".to_owned(),
            })?;
        let expected_total = commitments.right_total_row_count.ok_or_else(|| {
            ForwardJoinError::RuntimeDivergence {
                detail: "FullRightRelation witness missing rightTotalRowCount".to_owned(),
            }
        })?;
        let observed_total = u64::try_from(raw_rows.len()).unwrap_or(u64::MAX);
        let (observed_digest, _) = canonical_segment_rows_digest_hex(raw_rows).map_err(|err| {
            ForwardJoinError::Exec(ExecError::TypeMismatch {
                detail: err.to_string(),
            })
        })?;
        if observed_total != expected_total || observed_digest != expected_digest {
            return Err(ForwardJoinError::RuntimeDivergence {
                detail: format!(
                    "runtime full right relation (rows={observed_total}, digest={observed_digest}) disagreed with admitted witness (rows={expected_total}, digest={expected_digest})"
                ),
            });
        }
    }
    Ok(())
}

/// Probes filtered left rows against the budgeted right index for forward `Inner` or `Left`
/// joins and returns canonically sorted [`PipelineRow`]s (`RFC-11` §J05).
pub(crate) fn execute_forward_probe(
    request: &ForwardJoinDispatchRequest<'_>,
    prepared_left: PreparedLeftBatch,
    right_index: &RightIndex,
    right_columns: &BTreeSet<String>,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<Vec<PipelineRow>, ForwardJoinError> {
    let join_kind = request.checked.typed_plan().kind();
    let match_witness_digest = request.checked.match_witness_digest();
    let mut out = Vec::new();

    for (probe_idx, left_item) in prepared_left.rows.into_iter().enumerate() {
        check_cancelled(request, ForwardJoinPhase::Probe, tracer)?;

        let emitted = match left_item.key {
            KeyExtraction::NullKey { null_fields } => match join_kind {
                JoinKind::Inner => None,
                JoinKind::Left => {
                    let match_state = JoinMatchState::Unmatched {
                        reason: JoinUnmatchedReason::NullJoinKey { null_fields },
                    };
                    Some(build_unmatched_row(
                        left_item.row.fields,
                        left_item.left_grain,
                        left_item.left_evidence_refs,
                        match_state,
                        right_columns,
                    ))
                }
                JoinKind::Anti => {
                    return Err(ForwardJoinError::UnsupportedJoinMode {
                        kind: join_kind,
                        direction: request.checked.typed_plan().direction(),
                    });
                }
            },
            KeyExtraction::NonNull(key_tuple) => {
                accounting.charge_comparison(ForwardJoinPhase::Probe)?;
                if let Some(right_row) = right_index.get(&key_tuple) {
                    Some(build_matched_row(
                        left_item.row.fields,
                        left_item.left_grain,
                        left_item.left_evidence_refs,
                        right_row,
                    ))
                } else {
                    if request.checked.key_multiplicity(&key_tuple) != Some(0) {
                        return Err(ForwardJoinError::UncoveredDemandedKey { key: key_tuple });
                    }
                    match join_kind {
                        JoinKind::Inner => None,
                        JoinKind::Left => {
                            let match_state = JoinMatchState::Unmatched {
                                reason: JoinUnmatchedReason::VerifiedAbsence {
                                    demanded_key: key_tuple,
                                    match_witness_digest: match_witness_digest.to_owned(),
                                },
                            };
                            Some(build_unmatched_row(
                                left_item.row.fields,
                                left_item.left_grain,
                                left_item.left_evidence_refs,
                                match_state,
                                right_columns,
                            ))
                        }
                        JoinKind::Anti => {
                            return Err(ForwardJoinError::UnsupportedJoinMode {
                                kind: join_kind,
                                direction: request.checked.typed_plan().direction(),
                            });
                        }
                    }
                }
            }
        };

        if let Some(row) = emitted {
            let next_count = out.len().saturating_add(1);
            accounting.check_output_rows(next_count, ForwardJoinPhase::Probe)?;
            accounting.charge_memory(estimate_pipeline_row_bytes(&row), ForwardJoinPhase::Probe)?;
            out.push(row);
        }

        if let Some(t) = tracer {
            t.maybe_inject_cancel(
                ForwardJoinPhase::Probe,
                probe_idx.saturating_add(1),
                request.exec_ctx,
            );
        }
    }

    // Canonical deterministic ordering by (left_grain, match_state, tie_key).
    out.sort_by(|a, b| {
        a.preserved_left_grains
            .cmp(&b.preserved_left_grains)
            .then_with(|| a.match_state.cmp(&b.match_state))
            .then_with(|| a.canonical_tie_key().cmp(&b.canonical_tie_key()))
    });

    if let Some(t) = tracer {
        t.record(
            ForwardJoinPhase::Probe,
            format!("probed and emitted {} joined rows", out.len()),
            false,
        );
    }

    Ok(out)
}

fn build_matched_row(
    left_fields: BTreeMap<String, Value>,
    left_grain: GrainKey,
    left_evidence_refs: Vec<String>,
    right_row: &IndexedRightRow,
) -> PipelineRow {
    let match_state = JoinMatchState::Matched {
        right_grain: right_row.right_grain.clone(),
    };
    let mut merged_ev: BTreeSet<String> = left_evidence_refs.iter().cloned().collect();
    merged_ev.extend(right_row.right_evidence_refs.iter().cloned());
    let lineage_entry = JoinRowLineage {
        left_grain: left_grain.clone(),
        left_evidence_refs,
        match_state: match_state.clone(),
        right_evidence_refs: right_row.right_evidence_refs.clone(),
    };
    PipelineRow {
        left_fields,
        right_fields: right_row.fields.clone(),
        alias_fields: BTreeMap::new(),
        raw_join_in_scope: true,
        is_grouped: false,
        preserved_left_grains: vec![left_grain],
        match_state: Some(match_state),
        lineage: vec![lineage_entry],
        evidence_refs: merged_ev.into_iter().collect(),
    }
}

fn build_unmatched_row(
    left_fields: BTreeMap<String, Value>,
    left_grain: GrainKey,
    left_evidence_refs: Vec<String>,
    match_state: JoinMatchState,
    right_columns: &BTreeSet<String>,
) -> PipelineRow {
    let right_fields: BTreeMap<String, Value> = right_columns
        .iter()
        .map(|col| (col.clone(), Value::Null))
        .collect();
    let evidence_refs = left_evidence_refs.clone();
    let lineage_entry = JoinRowLineage {
        left_grain: left_grain.clone(),
        left_evidence_refs,
        match_state: match_state.clone(),
        right_evidence_refs: Vec::new(),
    };
    PipelineRow {
        left_fields,
        right_fields,
        alias_fields: BTreeMap::new(),
        raw_join_in_scope: true,
        is_grouped: false,
        preserved_left_grains: vec![left_grain],
        match_state: Some(match_state),
        lineage: vec![lineage_entry],
        evidence_refs,
    }
}

fn extract_grain_key(
    row: &Row,
    grain_fields: &[String],
    side: JoinSide,
    relation: &str,
) -> Result<GrainKey, ForwardJoinError> {
    if grain_fields.is_empty() {
        return Err(ForwardJoinError::InvalidGrain {
            side,
            relation: relation.to_owned(),
            field_id: String::new(),
            detail: "relation grain must not be empty".to_owned(),
        });
    }
    let mut values = Vec::with_capacity(grain_fields.len());
    for field_id in grain_fields {
        let Some(val) = row.fields.get(field_id) else {
            return Err(ForwardJoinError::InvalidGrain {
                side,
                relation: relation.to_owned(),
                field_id: field_id.clone(),
                detail: "grain column missing from runtime row".to_owned(),
            });
        };
        let scalar = value_to_grain_scalar(val, side, relation, field_id)?;
        values.push(scalar);
    }
    Ok(GrainKey {
        fields: grain_fields.to_vec(),
        values,
    })
}

fn value_to_grain_scalar(
    val: &Value,
    side: JoinSide,
    relation: &str,
    field_id: &str,
) -> Result<GrainScalar, ForwardJoinError> {
    match val {
        Value::Null => Err(ForwardJoinError::InvalidGrain {
            side,
            relation: relation.to_owned(),
            field_id: field_id.to_owned(),
            detail: "grain component must not be SQL NULL".to_owned(),
        }),
        Value::String(s) => {
            if s.as_bytes().contains(&0) {
                return Err(ForwardJoinError::InvalidGrain {
                    side,
                    relation: relation.to_owned(),
                    field_id: field_id.to_owned(),
                    detail: "string grain component must not contain NUL bytes".to_owned(),
                });
            }
            Ok(GrainScalar::String(s.clone()))
        }
        Value::ExactInt(i) => Ok(GrainScalar::ExactInt(i.to_canonical_string())),
        Value::Bool(b) => Ok(GrainScalar::Bool(*b)),
        Value::ExactRational(r) => Ok(GrainScalar::ExactRational {
            num: r.num_string(),
            den: r.den_string(),
        }),
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(ForwardJoinError::InvalidGrain {
                    side,
                    relation: relation.to_owned(),
                    field_id: field_id.to_owned(),
                    detail: "non-finite binary64 grain component".to_owned(),
                });
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Ok(GrainScalar::Binary64Finite(format!("{normalized}")))
        }
    }
}

fn extract_join_key(
    row: &Row,
    key_specs: &[(String, SemanticType)],
    side: JoinSide,
    relation: &str,
    row_index: usize,
) -> Result<KeyExtraction, ForwardJoinError> {
    let mut null_fields = Vec::new();
    let mut components = Vec::with_capacity(key_specs.len());

    for (field_id, expected_ty) in key_specs {
        let Some(val) = row.fields.get(field_id) else {
            return Err(ForwardJoinError::WithheldKeyField {
                side,
                relation: relation.to_owned(),
                field_id: field_id.clone(),
                row_index,
            });
        };
        if matches!(val, Value::Null) {
            null_fields.push(field_id.clone());
            continue;
        }
        let scalar =
            match (expected_ty, val) {
                (SemanticType::String, Value::String(s)) => JoinKeyScalar::string(s.clone())
                    .map_err(|err| ForwardJoinError::InvalidKeyType {
                        side,
                        relation: relation.to_owned(),
                        field_id: field_id.clone(),
                        detail: err.to_string(),
                    })?,
                (SemanticType::ExactInt, Value::ExactInt(i)) => {
                    JoinKeyScalar::ExactInt(i.to_canonical_string())
                }
                (expected, other) => {
                    return Err(ForwardJoinError::InvalidKeyType {
                        side,
                        relation: relation.to_owned(),
                        field_id: field_id.clone(),
                        detail: format!("expected exact key type {expected:?}, found {other:?}"),
                    });
                }
            };
        components.push(scalar);
    }

    if !null_fields.is_empty() {
        return Ok(KeyExtraction::NullKey { null_fields });
    }
    let tuple = JoinKeyTuple::new(components).map_err(|err| ForwardJoinError::InvalidKeyType {
        side,
        relation: relation.to_owned(),
        field_id: String::new(),
        detail: err.to_string(),
    })?;
    Ok(KeyExtraction::NonNull(tuple))
}

struct LocalEvalContext<'a, 'req> {
    request: &'a ForwardJoinDispatchRequest<'req>,
    exact_tracker: &'a mut ExactTracker,
    accounting: &'a mut BudgetTracker,
    tracer: Option<&'a ForwardJoinTracer>,
    phase: ForwardJoinPhase,
}

fn eval_local_filters(
    row: &Row,
    filters: &[&Expr],
    side: JoinSide,
    ctx: &mut LocalEvalContext<'_, '_>,
) -> Result<bool, ForwardJoinError> {
    for expr in filters {
        match eval_local_expr(expr, row, side, ctx)? {
            Value::Bool(true) => {}
            Value::Bool(false) | Value::Null => return Ok(false),
            other => {
                return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("expected boolean local filter predicate, found {other:?}"),
                }));
            }
        }
    }
    Ok(true)
}

fn eval_local_expr(
    expr: &Expr,
    row: &Row,
    side: JoinSide,
    ctx: &mut LocalEvalContext<'_, '_>,
) -> Result<Value, ForwardJoinError> {
    match expr {
        Expr::Field { field_id, .. } => {
            row.fields
                .get(field_id)
                .cloned()
                .ok_or_else(|| ForwardJoinError::MissingField {
                    side: Some(side),
                    field_id: field_id.clone(),
                })
        }
        Expr::Literal { value } => eval_literal_value(value, ctx.exact_tracker),
        Expr::Compare { cmp, left, right } => {
            let l = eval_local_expr(left, row, side, ctx)?;
            let r = eval_local_expr(right, row, side, ctx)?;
            ctx.accounting.charge_comparison(ctx.phase)?;
            if matches!(l, Value::Null) || matches!(r, Value::Null) {
                return Ok(Value::Null);
            }
            let ord = cmp_non_null(&l, &r)?;
            Ok(Value::Bool(apply_compare_op(*cmp, ord)))
        }
        Expr::Boolean { bool_op, args } => eval_local_boolean(*bool_op, args, row, side, ctx),
        Expr::IsNull { input, negated } => {
            let val = eval_local_expr(input, row, side, ctx)?;
            let is_null = matches!(val, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::In {
            input,
            values,
            negated,
        } => {
            let target = eval_local_expr(input, row, side, ctx)?;
            if matches!(target, Value::Null) {
                return Ok(Value::Null);
            }
            let mut saw_null = false;
            for v in values {
                let item = eval_local_expr(v, row, side, ctx)?;
                ctx.accounting.charge_comparison(ctx.phase)?;
                if matches!(item, Value::Null) {
                    saw_null = true;
                    continue;
                }
                if cmp_non_null(&target, &item)? == Ordering::Equal {
                    return Ok(Value::Bool(!*negated));
                }
            }
            Ok(if saw_null {
                Value::Null
            } else {
                Value::Bool(*negated)
            })
        }
        Expr::Like {
            input,
            pattern,
            case_insensitive,
            negated,
        } => {
            if *case_insensitive {
                return Err(ForwardJoinError::UnsupportedExpression {
                    detail:
                        "case-insensitive LIKE (locale folding) is forbidden in v2 join filters"
                            .to_owned(),
                });
            }
            let val = eval_local_expr(input, row, side, ctx)?;
            match val {
                Value::Null => {
                    ctx.accounting.charge_comparison(ctx.phase)?;
                    Ok(Value::Null)
                }
                Value::String(text) => {
                    let matched = sql_like_exact(
                        &text,
                        pattern,
                        ctx.request,
                        ctx.accounting,
                        ctx.phase,
                        ctx.tracer,
                    )?;
                    Ok(Value::Bool(if *negated { !matched } else { matched }))
                }
                other => Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("LIKE expects string operand, found {other:?}"),
                })),
            }
        }
        Expr::AggregateRef { .. } => Err(ForwardJoinError::UnsupportedExpression {
            detail: "aggregate references are forbidden in local join operand filters".to_owned(),
        }),
    }
}

fn eval_local_boolean(
    op: BooleanOp,
    args: &[Expr],
    row: &Row,
    side: JoinSide,
    ctx: &mut LocalEvalContext<'_, '_>,
) -> Result<Value, ForwardJoinError> {
    match op {
        BooleanOp::Not => {
            let Some(first) = args.first() else {
                return Err(ForwardJoinError::UnsupportedExpression {
                    detail: "NOT requires one operand".to_owned(),
                });
            };
            match eval_local_expr(first, row, side, ctx)? {
                Value::Bool(b) => Ok(Value::Bool(!b)),
                Value::Null => Ok(Value::Null),
                other => Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: format!("NOT expected boolean, found {other:?}"),
                })),
            }
        }
        BooleanOp::And => {
            let mut saw_null = false;
            for arg in args {
                match eval_local_expr(arg, row, side, ctx)? {
                    Value::Bool(false) => return Ok(Value::Bool(false)),
                    Value::Bool(true) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                            detail: format!("AND expected boolean, found {other:?}"),
                        }));
                    }
                }
            }
            Ok(if saw_null {
                Value::Null
            } else {
                Value::Bool(true)
            })
        }
        BooleanOp::Or => {
            let mut saw_null = false;
            for arg in args {
                match eval_local_expr(arg, row, side, ctx)? {
                    Value::Bool(true) => return Ok(Value::Bool(true)),
                    Value::Bool(false) => {}
                    Value::Null => saw_null = true,
                    other => {
                        return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
                            detail: format!("OR expected boolean, found {other:?}"),
                        }));
                    }
                }
            }
            Ok(if saw_null {
                Value::Null
            } else {
                Value::Bool(false)
            })
        }
    }
}

pub(crate) fn eval_literal_value(
    lit: &LiteralValue,
    tracker: &mut ExactTracker,
) -> Result<Value, ForwardJoinError> {
    match lit {
        LiteralValue::Null => Ok(Value::Null),
        LiteralValue::Bool(b) => Ok(Value::Bool(*b)),
        LiteralValue::String(s) => Ok(Value::String(s.clone())),
        LiteralValue::ExactInt(s) => Ok(Value::ExactInt(
            ExactBigInt::parse_str(s, tracker).map_err(ExecError::from)?,
        )),
        LiteralValue::ExactRational(s) => {
            let (num, den) = s.split_once('/').ok_or_else(|| {
                ForwardJoinError::Exec(ExecError::TypeMismatch {
                    detail: "invalid exact rational literal".to_owned(),
                })
            })?;
            let n = ExactBigInt::parse_str(num, tracker).map_err(ExecError::from)?;
            let d = ExactBigInt::parse_str(den, tracker).map_err(ExecError::from)?;
            Ok(Value::ExactRational(
                ExactBigRational::from_ints(&n, &d, tracker).map_err(ExecError::from)?,
            ))
        }
        LiteralValue::Binary64Finite(v) => {
            if !v.is_finite() {
                return Err(ForwardJoinError::Exec(ExecError::NonFinite));
            }
            let normalized = if *v == 0.0 { 0.0 } else { *v };
            Ok(Value::Binary64Finite(normalized))
        }
    }
}

pub(crate) const fn apply_compare_op(cmp: CompareOp, ord: Ordering) -> bool {
    match cmp {
        CompareOp::Eq => matches!(ord, Ordering::Equal),
        CompareOp::Ne => !matches!(ord, Ordering::Equal),
        CompareOp::Lt => matches!(ord, Ordering::Less),
        CompareOp::Lte => !matches!(ord, Ordering::Greater),
        CompareOp::Gt => matches!(ord, Ordering::Greater),
        CompareOp::Gte => !matches!(ord, Ordering::Less),
    }
}

struct ForwardLikeHooks<'a> {
    exec_ctx: &'a ExecContext,
    dispatch_cancelled: &'a AtomicBool,
    accounting: &'a mut BudgetTracker,
    phase: ForwardJoinPhase,
    tracer: Option<&'a ForwardJoinTracer>,
}

impl LikeWorkHooks for ForwardLikeHooks<'_> {
    type Error = ForwardJoinError;

    fn check_cancelled(&self) -> Result<(), Self::Error> {
        check_cancelled_flags(
            self.exec_ctx,
            self.dispatch_cancelled,
            self.phase,
            self.tracer,
        )
    }

    fn charge_comparison(&mut self) -> Result<(), Self::Error> {
        self.accounting.charge_comparison(self.phase)
    }

    fn charge_memory(&mut self, bytes: usize) -> Result<(), Self::Error> {
        self.accounting.charge_memory(bytes, self.phase)
    }

    fn release_memory(&mut self, bytes: usize) {
        self.accounting.release_memory(bytes);
    }
}

/// Evaluates case-sensitive SQL `LIKE` (`%` = 0+ chars, `_` = 1 char) with bounded KMP
/// matching, comparison and working-memory accounting, and cooperative cancellation.
pub(crate) fn sql_like_exact(
    text: &str,
    pattern: &str,
    request: &ForwardJoinDispatchRequest<'_>,
    accounting: &mut BudgetTracker,
    phase: ForwardJoinPhase,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<bool, ForwardJoinError> {
    sql_like_exact_with_flags(
        text,
        pattern,
        request.exec_ctx,
        request.contracts.cancelled,
        accounting,
        phase,
        tracer,
    )
}

fn sql_like_exact_with_flags(
    text: &str,
    pattern: &str,
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
    accounting: &mut BudgetTracker,
    phase: ForwardJoinPhase,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<bool, ForwardJoinError> {
    let mut hooks = ForwardLikeHooks {
        exec_ctx,
        dispatch_cancelled,
        accounting,
        phase,
        tracer,
    };
    eval_sql_like_bounded(text, pattern, &mut hooks)
}

fn row_to_segment_row(row: &Row) -> Result<SegmentRow, ForwardJoinError> {
    let mut values = BTreeMap::new();
    for (k, v) in &row.fields {
        values.insert(k.clone(), exec_value_to_canonical(v)?);
    }
    Ok(SegmentRow { values })
}

fn exec_value_to_canonical(value: &Value) -> Result<CanonicalValue, ForwardJoinError> {
    match value {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        Value::String(s) => {
            if s.as_bytes().contains(&0) {
                return Err(ForwardJoinError::Exec(ExecError::TypeMismatch {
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
                return Err(ForwardJoinError::Exec(ExecError::NonFinite));
            }
            Ok(CanonicalValue::Binary64Finite(if *f == 0.0 {
                0.0
            } else {
                *f
            }))
        }
    }
}

fn canonical_evidence_refs(refs: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = refs.iter().cloned().collect();
    set.into_iter().collect()
}

pub(crate) fn estimate_value_bytes(val: &Value) -> usize {
    match val {
        Value::Null | Value::Bool(_) | Value::Binary64Finite(_) => 16,
        Value::String(s) => 24usize.saturating_add(s.len()),
        Value::ExactInt(i) => 24usize.saturating_add(i.to_canonical_string().len()),
        Value::ExactRational(r) => 32usize
            .saturating_add(r.num_string().len())
            .saturating_add(r.den_string().len()),
    }
}

fn estimate_fields_bytes(fields: &BTreeMap<String, Value>) -> usize {
    fields.iter().fold(32usize, |acc, (k, v)| {
        acc.saturating_add(k.len())
            .saturating_add(estimate_value_bytes(v))
    })
}

pub(crate) fn estimate_row_bytes(row: &Row) -> usize {
    let ev_bytes = row.evidence_refs.iter().fold(0usize, |acc, r| {
        acc.saturating_add(r.len()).saturating_add(8)
    });
    estimate_fields_bytes(&row.fields).saturating_add(ev_bytes)
}

fn estimate_grain_bytes(grain: &GrainKey) -> usize {
    let field_bytes = grain
        .fields
        .iter()
        .fold(16usize, |acc, f| acc.saturating_add(f.len()));
    let val_bytes = grain.values.iter().fold(0usize, |acc, v| {
        let len = match v {
            GrainScalar::String(s) | GrainScalar::ExactInt(s) | GrainScalar::Binary64Finite(s) => {
                s.len()
            }
            GrainScalar::Bool(_) => 1,
            GrainScalar::ExactRational { num, den } => num.len().saturating_add(den.len()),
        };
        acc.saturating_add(len).saturating_add(8)
    });
    field_bytes.saturating_add(val_bytes)
}

fn estimate_key_bytes(key: &JoinKeyTuple) -> usize {
    key.components.iter().fold(16usize, |acc, c| {
        let len = match c {
            JoinKeyScalar::String(s) | JoinKeyScalar::ExactInt(s) => s.len(),
        };
        acc.saturating_add(len).saturating_add(16)
    })
}

pub(crate) fn estimate_pipeline_row_bytes(row: &PipelineRow) -> usize {
    let base = estimate_fields_bytes(&row.left_fields)
        .saturating_add(estimate_fields_bytes(&row.right_fields))
        .saturating_add(estimate_fields_bytes(&row.alias_fields));
    let grain_bytes = row
        .preserved_left_grains
        .iter()
        .fold(0usize, |acc, g| acc.saturating_add(estimate_grain_bytes(g)));
    let ev_bytes = row.evidence_refs.iter().fold(0usize, |acc, r| {
        acc.saturating_add(r.len()).saturating_add(8)
    });
    base.saturating_add(grain_bytes).saturating_add(ev_bytes)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests fail loudly"
)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::{BudgetTracker, sql_like_exact_with_flags};
    use crate::exec::ExecContext;
    use crate::forward_join::{ForwardJoinBudget, ForwardJoinError, ForwardJoinPhase};

    fn eval_default(text: &str, pattern: &str) -> bool {
        let exec_ctx = ExecContext::with_scopes(["Order"]);
        let cancelled = AtomicBool::new(false);
        let mut accounting = BudgetTracker::new(ForwardJoinBudget::DEFAULT);
        sql_like_exact_with_flags(
            text,
            pattern,
            &exec_ctx,
            &cancelled,
            &mut accounting,
            ForwardJoinPhase::LeftLocalFilter,
            None,
        )
        .expect("default budget LIKE must succeed")
    }

    #[test]
    fn cr14_sql_like_exact_handles_percent_wildcard_before_literal_equality() {
        assert!(eval_default("%abc", "%"));
        assert!(eval_default("%", "%"));
        assert!(eval_default("%%", "%"));
        assert!(eval_default("%", "%_"));
        assert!(!eval_default("", "%_"));
        assert!(eval_default("%abc", "%c"));
        assert!(eval_default("%xa", "%a"));
        assert!(eval_default("%abc", "%b%"));
        assert!(!eval_default("%abc", "%d"));
        assert!(eval_default("abc", "%"));
        assert!(eval_default("", "%"));
        assert!(eval_default("_", "_"));
        assert!(!eval_default("%a", "_"));
    }

    #[test]
    fn cr16_sql_like_exact_enforces_budget_memory_and_cancellation() {
        let exec_ctx = ExecContext::with_scopes(["Order"]);
        let cancelled = AtomicBool::new(false);
        let text = "a".repeat(2_000);
        let mid_pat = format!("%{}b%", "a".repeat(1_000));

        // 1. Tight comparison budget fails closed during internal KMP steps.
        let mut tight_cmp = BudgetTracker::new(ForwardJoinBudget {
            max_comparisons: 50,
            ..ForwardJoinBudget::DEFAULT
        });
        let cmp_err = sql_like_exact_with_flags(
            &text,
            &mid_pat,
            &exec_ctx,
            &cancelled,
            &mut tight_cmp,
            ForwardJoinPhase::LeftLocalFilter,
            None,
        );
        assert!(matches!(
            cmp_err,
            Err(ForwardJoinError::BudgetExceeded {
                limit: "maxComparisons",
                phase: ForwardJoinPhase::LeftLocalFilter,
                max: 50,
                ..
            })
        ));

        // 2. Tight working memory fails closed on KMP LPS allocation.
        let mut tight_mem = BudgetTracker::new(ForwardJoinBudget {
            max_working_memory_bytes: 64,
            ..ForwardJoinBudget::DEFAULT
        });
        let mem_err = sql_like_exact_with_flags(
            &text,
            &mid_pat,
            &exec_ctx,
            &cancelled,
            &mut tight_mem,
            ForwardJoinPhase::PostJoinEval,
            None,
        );
        assert!(matches!(
            mem_err,
            Err(ForwardJoinError::BudgetExceeded {
                limit: "maxWorkingMemoryBytes",
                phase: ForwardJoinPhase::PostJoinEval,
                max: 64,
                ..
            })
        ));

        // 3. Cooperative cancellation flag interrupts immediately.
        let cancel_flag = AtomicBool::new(true);
        let mut cancel_acc = BudgetTracker::new(ForwardJoinBudget::DEFAULT);
        let cancel_err = sql_like_exact_with_flags(
            &text,
            &mid_pat,
            &exec_ctx,
            &cancel_flag,
            &mut cancel_acc,
            ForwardJoinPhase::PostJoinEval,
            None,
        );
        assert!(matches!(
            cancel_err,
            Err(ForwardJoinError::Cancelled {
                phase: ForwardJoinPhase::PostJoinEval,
            })
        ));
    }
}
