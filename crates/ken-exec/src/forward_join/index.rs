//! Budgeted right-side index construction, key/grain extraction, local operand
//! filtering, runtime coverage consistency verification, and forward `Inner` / `Left`
//! probing (`V04`: `RFC-11` §J05, §J08).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::join_coverage::{CheckedJoinExecutionContext, JoinKeyScalar, JoinKeyTuple};
use ken_compiler::{BooleanOp, CompareOp, Expr, JoinKind, JoinSide, LiteralValue, SemanticType};
use ken_numeric::{ExactBigInt, ExactBigRational, ExactTracker};

use crate::exec::{ExecError, Row, Value, cmp_non_null, value_debug_key};
use crate::forward_join::{
    ForwardJoinBudget, ForwardJoinDispatchRequest, ForwardJoinError, ForwardJoinOutputRow,
    ForwardJoinPhase, ForwardJoinTracer, GrainKey, GrainScalar, JoinMatchState, JoinRowLineage,
    JoinUnmatchedReason, check_cancelled,
};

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

    pub(crate) const fn max_output_rows(&self) -> usize {
        self.budget.max_output_rows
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

/// Complete filtered left batch validated against the admitted [`CheckedJoinExecutionContext`].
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
}

/// Budgeted right-side equijoin index keyed by exact [`JoinKeyTuple`].
#[derive(Debug, Clone)]
pub(crate) struct RightIndex {
    entries: BTreeMap<JoinKeyTuple, IndexedRightRow>,
    pub(crate) filtered_row_count: usize,
    pub(crate) observed_right_columns: BTreeSet<String>,
}

impl RightIndex {
    pub(crate) const fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
            filtered_row_count: 0,
            observed_right_columns: BTreeSet::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn get(&self, key: &JoinKeyTuple) -> Option<&IndexedRightRow> {
        self.entries.get(key)
    }

    pub(crate) fn contains_key(&self, key: &JoinKeyTuple) -> bool {
        self.entries.contains_key(key)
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

/// Applies local left filters, extracts hidden left grains and join keys, and verifies
/// runtime left consistency against `request.checked`.
pub(crate) fn prepare_filtered_left(
    request: &ForwardJoinDispatchRequest<'_>,
    left_raw_rows: Vec<Row>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<PreparedLeftBatch, ForwardJoinError> {
    let plan = request.checked.typed_plan();
    let left_filters = request.ir.join_node().left.local_filters();
    let key_specs: Vec<(String, SemanticType)> = plan
        .resolved_key_pairs()
        .iter()
        .map(|p| (p.left_field.clone(), p.semantic_type))
        .collect();

    let mut prepared = Vec::new();
    let mut observed_keys: BTreeSet<JoinKeyTuple> = BTreeSet::new();

    for (row_idx, row) in left_raw_rows.into_iter().enumerate() {
        check_cancelled(request, ForwardJoinPhase::LeftLocalFilter, tracer)?;
        if !eval_local_filters(
            &row,
            &left_filters,
            JoinSide::Left,
            exact_tracker,
            accounting,
            ForwardJoinPhase::LeftLocalFilter,
        )? {
            continue;
        }
        let left_grain = extract_grain_key(
            &row,
            plan.left_grain(),
            JoinSide::Left,
            plan.left_relation(),
        )?;
        let key = extract_join_key(
            &row,
            &key_specs,
            JoinSide::Left,
            plan.left_relation(),
            row_idx,
        )?;
        if let KeyExtraction::NonNull(ref tuple) = key {
            if request.checked.key_multiplicity(tuple).is_none() {
                return Err(ForwardJoinError::UncoveredDemandedKey { key: tuple.clone() });
            }
            observed_keys.insert(tuple.clone());
        }
        let left_evidence_refs = canonical_evidence_refs(&row.evidence_refs);
        accounting.charge_memory(
            estimate_row_bytes(&row).saturating_add(estimate_grain_bytes(&left_grain)),
            ForwardJoinPhase::LeftLocalFilter,
        )?;
        prepared.push(PreparedLeftRow {
            row,
            left_grain,
            key,
            left_evidence_refs,
        });
    }

    let observed_count = u64::try_from(prepared.len()).unwrap_or(u64::MAX);
    if observed_count != request.checked.left_filtered_row_count() {
        return Err(ForwardJoinError::RuntimeDivergence {
            detail: format!(
                "filtered left row count {observed_count} disagreed with admitted count {}",
                request.checked.left_filtered_row_count()
            ),
        });
    }

    let observed_keys_vec: Vec<JoinKeyTuple> = observed_keys.into_iter().collect();
    if observed_keys_vec != request.checked.demanded_keys() {
        return Err(ForwardJoinError::RuntimeDivergence {
            detail: "runtime filtered left demanded key set disagreed with admitted demanded keys"
                .to_owned(),
        });
    }

    if let Some(t) = tracer {
        t.record(
            ForwardJoinPhase::LeftLocalFilter,
            format!("retained {} filtered left rows", prepared.len()),
            false,
        );
    }

    Ok(PreparedLeftBatch { rows: prepared })
}

/// Applies local right filters and builds the budgeted right-side equijoin index,
/// refusing duplicate right target keys before probing or aggregation (`RFC-11` §J05).
pub(crate) fn build_right_index(
    request: &ForwardJoinDispatchRequest<'_>,
    right_raw_rows: Vec<Row>,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    tracer: Option<&ForwardJoinTracer>,
) -> Result<RightIndex, ForwardJoinError> {
    let plan = request.checked.typed_plan();
    let right_filters = request.ir.join_node().right.local_filters();
    let key_specs: Vec<(String, SemanticType)> = plan
        .resolved_key_pairs()
        .iter()
        .map(|p| (p.right_field.clone(), p.semantic_type))
        .collect();

    let mut observed_right_columns: BTreeSet<String> = BTreeSet::new();
    let mut qualifying = Vec::new();
    for row in right_raw_rows {
        check_cancelled(request, ForwardJoinPhase::RightLocalFilter, tracer)?;
        observed_right_columns.extend(row.fields.keys().cloned());
        if eval_local_filters(
            &row,
            &right_filters,
            JoinSide::Right,
            exact_tracker,
            accounting,
            ForwardJoinPhase::RightLocalFilter,
        )? {
            qualifying.push(row);
        }
    }
    let filtered_row_count = qualifying.len();
    if let Some(t) = tracer {
        t.record(
            ForwardJoinPhase::RightLocalFilter,
            format!("retained {filtered_row_count} qualifying right rows"),
            false,
        );
    }

    let mut entries: BTreeMap<JoinKeyTuple, IndexedRightRow> = BTreeMap::new();
    for (row_idx, row) in qualifying.into_iter().enumerate() {
        check_cancelled(request, ForwardJoinPhase::RightIndexBuild, tracer)?;

        let right_grain = extract_grain_key(
            &row,
            plan.right_grain(),
            JoinSide::Right,
            plan.right_relation(),
        )?;
        let key_tuple = match extract_join_key(
            &row,
            &key_specs,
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
        if entries.contains_key(&key_tuple) {
            return Err(ForwardJoinError::DuplicateRightKey {
                key: key_tuple,
                observed_count: 2,
            });
        }

        let next_keys = entries.len().saturating_add(1);
        accounting.check_distinct_keys(next_keys, ForwardJoinPhase::RightIndexBuild)?;
        let entry_bytes = estimate_key_bytes(&key_tuple)
            .saturating_add(estimate_row_bytes(&row))
            .saturating_add(estimate_grain_bytes(&right_grain));
        accounting.charge_memory(entry_bytes, ForwardJoinPhase::RightIndexBuild)?;

        let right_evidence_refs = canonical_evidence_refs(&row.evidence_refs);
        entries.insert(
            key_tuple,
            IndexedRightRow {
                fields: row.fields,
                right_grain,
                right_evidence_refs,
            },
        );

        if let Some(t) = tracer {
            t.maybe_inject_cancel(
                ForwardJoinPhase::RightIndexBuild,
                entries.len(),
                request.exec_ctx,
            );
        }
    }

    check_cancelled(request, ForwardJoinPhase::RightIndexBuild, tracer)?;
    if let Some(t) = tracer {
        t.record(
            ForwardJoinPhase::RightIndexBuild,
            format!("built right index with {} distinct keys", entries.len()),
            false,
        );
    }

    Ok(RightIndex {
        entries,
        filtered_row_count,
        observed_right_columns,
    })
}

/// Verifies that the runtime right index agrees with the admitted witness multiplicities
/// for every demanded key `k in K`.
pub(crate) fn verify_right_index_against_admitted(
    checked: &CheckedJoinExecutionContext,
    index: &RightIndex,
) -> Result<(), ForwardJoinError> {
    for (demanded_key, &admitted_mult) in checked.key_multiplicities() {
        if admitted_mult > 1 {
            return Err(ForwardJoinError::DuplicateRightKey {
                key: demanded_key.clone(),
                observed_count: admitted_mult,
            });
        }
        let observed_mult = u64::from(index.contains_key(demanded_key));
        if observed_mult != admitted_mult {
            return Err(ForwardJoinError::RuntimeDivergence {
                detail: format!(
                    "right index multiplicity for key {demanded_key:?} was {observed_mult}, admitted {admitted_mult}"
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
                        &right_index.observed_right_columns,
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
                                &right_index.observed_right_columns,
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
    observed_right_columns: &BTreeSet<String>,
) -> PipelineRow {
    let right_fields: BTreeMap<String, Value> = observed_right_columns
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

fn eval_local_filters(
    row: &Row,
    filters: &[&Expr],
    side: JoinSide,
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    phase: ForwardJoinPhase,
) -> Result<bool, ForwardJoinError> {
    for expr in filters {
        match eval_local_expr(expr, row, side, exact_tracker, accounting, phase)? {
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
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    phase: ForwardJoinPhase,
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
        Expr::Literal { value } => eval_literal_value(value, exact_tracker),
        Expr::Compare { cmp, left, right } => {
            let l = eval_local_expr(left, row, side, exact_tracker, accounting, phase)?;
            let r = eval_local_expr(right, row, side, exact_tracker, accounting, phase)?;
            accounting.charge_comparison(phase)?;
            if matches!(l, Value::Null) || matches!(r, Value::Null) {
                return Ok(Value::Null);
            }
            let ord = cmp_non_null(&l, &r)?;
            Ok(Value::Bool(apply_compare_op(*cmp, ord)))
        }
        Expr::Boolean { bool_op, args } => {
            eval_local_boolean(*bool_op, args, row, side, exact_tracker, accounting, phase)
        }
        Expr::IsNull { input, negated } => {
            let val = eval_local_expr(input, row, side, exact_tracker, accounting, phase)?;
            let is_null = matches!(val, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::In {
            input,
            values,
            negated,
        } => {
            let target = eval_local_expr(input, row, side, exact_tracker, accounting, phase)?;
            if matches!(target, Value::Null) {
                return Ok(Value::Null);
            }
            let mut saw_null = false;
            for v in values {
                let item = eval_local_expr(v, row, side, exact_tracker, accounting, phase)?;
                accounting.charge_comparison(phase)?;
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
            let val = eval_local_expr(input, row, side, exact_tracker, accounting, phase)?;
            accounting.charge_comparison(phase)?;
            match val {
                Value::Null => Ok(Value::Null),
                Value::String(text) => {
                    let matched = sql_like_exact(&text, pattern);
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
    exact_tracker: &mut ExactTracker,
    accounting: &mut BudgetTracker,
    phase: ForwardJoinPhase,
) -> Result<Value, ForwardJoinError> {
    match op {
        BooleanOp::Not => {
            let Some(first) = args.first() else {
                return Err(ForwardJoinError::UnsupportedExpression {
                    detail: "NOT requires one operand".to_owned(),
                });
            };
            match eval_local_expr(first, row, side, exact_tracker, accounting, phase)? {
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
                match eval_local_expr(arg, row, side, exact_tracker, accounting, phase)? {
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
                match eval_local_expr(arg, row, side, exact_tracker, accounting, phase)? {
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

pub(crate) fn sql_like_exact(text: &str, pattern: &str) -> bool {
    let tb: Vec<char> = text.chars().collect();
    let pb: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut match_ti) = (None, 0usize);
    while ti < tb.len() {
        if pi < pb.len() && (pb.get(pi) == Some(&'_') || pb.get(pi) == tb.get(ti)) {
            ti = ti.saturating_add(1);
            pi = pi.saturating_add(1);
        } else if pb.get(pi) == Some(&'%') {
            star_pi = Some(pi);
            match_ti = ti;
            pi = pi.saturating_add(1);
        } else if let Some(sp) = star_pi {
            pi = sp.saturating_add(1);
            match_ti = match_ti.saturating_add(1);
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pb.get(pi) == Some(&'%') {
        pi = pi.saturating_add(1);
    }
    pi == pb.len()
}

fn canonical_evidence_refs(refs: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = refs.iter().cloned().collect();
    set.into_iter().collect()
}

fn estimate_value_bytes(val: &Value) -> usize {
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

fn estimate_row_bytes(row: &Row) -> usize {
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
