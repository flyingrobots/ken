//! Branch-local dual-operand provider ([`JoinBranchProvider`]), branch-keyed witness
//! store ([`JoinBranchWitnessStore`]), and typed Silver-to-Segment decoding for gated
//! v2 join branches (`RFC-11` §J07; `V07`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use ken_canon::{EXACT_RATIONAL_TAG, ExactInt, decode_exact_rational};
use ken_compiler::containment::SegmentRow;
use ken_compiler::evidence::CanonicalValue;
use ken_compiler::join_coverage::{
    JoinEvidenceProvider, JoinProviderError, JoinProviderScanMode, JoinProviderScanRequest,
    JoinSubjectBinding, ProducedJoinEvidence, extract_key_tuple,
};
use ken_compiler::{JoinSide, Layer, RelationRef};
use ken_history::SilverRow;
use ken_numeric::ExactTracker;

use crate::branch::{BranchExecError, BranchRelationSchema, decode_silver_rows};
use crate::exec::{CutProvider, ExecContext, ExecError, Row, Value};
use crate::join_branch::types::{
    JoinBranchExecError, JoinBranchWitnessLookupEvent, JoinBranchWitnessLookupKey,
};

/// Decodes resolved Parley-vous [`SilverRow`]s into paired execution [`Row`]s (carrying
/// canonical native `parley:` lineage refs) and canonical [`SegmentRow`]s (used by V03
/// demand reconstruction and coverage admission) (`RFC-11` §J07).
///
/// # Errors
///
/// Returns [`JoinBranchExecError`] on cancellation, invalid schema, missing/ill-typed
/// fields, exact numeric budget exceedance, or non-canonical values.
pub fn decode_join_operand_rows(
    silver_rows: &[SilverRow],
    schema: &BranchRelationSchema,
    tracker: &mut ExactTracker,
    ctx: &ExecContext,
) -> Result<(Vec<Row>, Vec<SegmentRow>), JoinBranchExecError> {
    let rows = decode_silver_rows(silver_rows, schema, tracker, ctx).map_err(|err| match err {
        BranchExecError::Cancelled => JoinBranchExecError::Cancelled,
        BranchExecError::InvalidSchema { detail } => JoinBranchExecError::InvalidSchema { detail },
        BranchExecError::RowDecode {
            fact_id,
            field_id,
            detail,
        } => JoinBranchExecError::RowDecode {
            relation: schema.relation.clone(),
            fact_id,
            field_id,
            detail,
        },
        BranchExecError::Exec(exec_err) => JoinBranchExecError::RowDecode {
            relation: schema.relation.clone(),
            fact_id: "<budget>".to_owned(),
            field_id: "<exact>".to_owned(),
            detail: exec_err.to_string(),
        },
    })?;

    let mut segments = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        if ctx.is_cancelled() {
            return Err(JoinBranchExecError::Cancelled);
        }
        let fact_id = silver_rows
            .get(idx)
            .map_or("<unknown>", |sr| sr.fact_id.as_str());
        let seg = row_to_segment_row(&schema.relation, fact_id, row)?;
        segments.push(seg);
    }
    Ok((rows, segments))
}

fn row_to_segment_row(
    relation: &str,
    fact_id: &str,
    row: &Row,
) -> Result<SegmentRow, JoinBranchExecError> {
    let mut values = BTreeMap::new();
    for (field_id, val) in &row.fields {
        let canonical = value_to_canonical_value(relation, fact_id, field_id, val)?;
        values.insert(field_id.clone(), canonical);
    }
    Ok(SegmentRow { values })
}

fn value_to_canonical_value(
    relation: &str,
    fact_id: &str,
    field_id: &str,
    value: &Value,
) -> Result<CanonicalValue, JoinBranchExecError> {
    let decode_err = |detail: String| JoinBranchExecError::RowDecode {
        relation: relation.to_owned(),
        fact_id: fact_id.to_owned(),
        field_id: field_id.to_owned(),
        detail,
    };
    match value {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        Value::String(s) => {
            if s.contains('\0') {
                return Err(decode_err("string value must not contain NUL".to_owned()));
            }
            Ok(CanonicalValue::String(s.clone()))
        }
        Value::ExactInt(i) => {
            let parsed = ExactInt::parse(&i.to_canonical_string())
                .map_err(|err| decode_err(format!("invalid exact integer: {err}")))?;
            Ok(CanonicalValue::ExactInt(parsed))
        }
        Value::ExactRational(r) => {
            let wire = serde_json::json!({
                "$type": EXACT_RATIONAL_TAG,
                "num": r.num_string(),
                "den": r.den_string(),
            });
            let rat = decode_exact_rational(&wire)
                .map_err(|err| decode_err(format!("invalid exact rational: {err}")))?;
            Ok(CanonicalValue::ExactRational(rat))
        }
        Value::Binary64Finite(f) => {
            if !f.is_finite() {
                return Err(decode_err("non-finite binary64 value".to_owned()));
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            Ok(CanonicalValue::Binary64Finite(normalized))
        }
    }
}

/// Branch-local, dual-operand in-memory provider permanently pinned to ONE
/// `(base_cut_id, branch_id)` pair (`RFC-11` §J07).
///
/// Implements both [`JoinEvidenceProvider`] (for `produce_join_evidence`) and
/// [`CutProvider`] (for `execute_forward_join` / `execute_anti_join`) over the exact
/// re-resolved left and right operand bags of a single observed baseline or hypothetical
/// scenario branch — ensuring no execution index or scan cache is ever keyed solely by
/// `native_cut_digest`.
#[derive(Debug)]
pub struct JoinBranchProvider {
    left_subject: JoinSubjectBinding,
    right_subject: JoinSubjectBinding,
    scenario_binding: Option<(String, String, String)>,
    left_rows: Vec<Row>,
    right_rows: Vec<Row>,
    left_segments: Vec<SegmentRow>,
    right_segments: Vec<SegmentRow>,
    evidence_left_scans: AtomicUsize,
    evidence_right_scans: AtomicUsize,
    exec_left_scans: AtomicUsize,
    exec_right_scans: AtomicUsize,
}

impl JoinBranchProvider {
    fn validate_subject_pair(
        left_subject: &JoinSubjectBinding,
        right_subject: &JoinSubjectBinding,
    ) -> Result<(), JoinBranchExecError> {
        if left_subject.branch_id != right_subject.branch_id {
            return Err(JoinBranchExecError::InvalidIdentity {
                detail: format!(
                    "left and right subjects must share the same branchId ({:?} != {:?})",
                    left_subject.branch_id, right_subject.branch_id
                ),
            });
        }
        if left_subject.native_cut_digest != right_subject.native_cut_digest {
            return Err(JoinBranchExecError::InvalidIdentity {
                detail: format!(
                    "left and right subjects must share the same nativeCutDigest ({:?} != {:?})",
                    left_subject.native_cut_digest, right_subject.native_cut_digest
                ),
            });
        }
        if left_subject.relation == right_subject.relation {
            return Err(JoinBranchExecError::InvalidIdentity {
                detail: format!(
                    "left and right subjects must reference distinct relations, both were {:?}",
                    left_subject.relation
                ),
            });
        }
        Ok(())
    }

    /// Constructs a branch-local provider serving observed baseline operands.
    ///
    /// # Errors
    ///
    /// Returns [`JoinBranchExecError::InvalidIdentity`] if `left_subject` and `right_subject`
    /// disagree on `branch_id` or `native_cut_digest`, or reference the same relation.
    pub fn for_observed_baseline(
        left_subject: JoinSubjectBinding,
        right_subject: JoinSubjectBinding,
        left_rows: Vec<Row>,
        right_rows: Vec<Row>,
        left_segments: Vec<SegmentRow>,
        right_segments: Vec<SegmentRow>,
    ) -> Result<Self, JoinBranchExecError> {
        Self::validate_subject_pair(&left_subject, &right_subject)?;
        Ok(Self {
            left_subject,
            right_subject,
            scenario_binding: None,
            left_rows,
            right_rows,
            left_segments,
            right_segments,
            evidence_left_scans: AtomicUsize::new(0),
            evidence_right_scans: AtomicUsize::new(0),
            exec_left_scans: AtomicUsize::new(0),
            exec_right_scans: AtomicUsize::new(0),
        })
    }

    /// Constructs a branch-local provider serving hypothetical scenario operands bound
    /// to `(scenario_id, scenario_digest, overlay_digest)` without minting an observed cut.
    ///
    /// # Errors
    ///
    /// Returns [`JoinBranchExecError::InvalidIdentity`] if `left_subject` and `right_subject`
    /// disagree on `branch_id` or `native_cut_digest`, or reference the same relation.
    #[allow(clippy::too_many_arguments)]
    pub fn for_counterfactual_branch(
        left_subject: JoinSubjectBinding,
        right_subject: JoinSubjectBinding,
        scenario_id: impl Into<String>,
        scenario_digest: impl Into<String>,
        overlay_digest: impl Into<String>,
        left_rows: Vec<Row>,
        right_rows: Vec<Row>,
        left_segments: Vec<SegmentRow>,
        right_segments: Vec<SegmentRow>,
    ) -> Result<Self, JoinBranchExecError> {
        Self::validate_subject_pair(&left_subject, &right_subject)?;
        Ok(Self {
            left_subject,
            right_subject,
            scenario_binding: Some((
                scenario_id.into(),
                scenario_digest.into(),
                overlay_digest.into(),
            )),
            left_rows,
            right_rows,
            left_segments,
            right_segments,
            evidence_left_scans: AtomicUsize::new(0),
            evidence_right_scans: AtomicUsize::new(0),
            exec_left_scans: AtomicUsize::new(0),
            exec_right_scans: AtomicUsize::new(0),
        })
    }

    /// Returns `true` iff this provider serves counterfactual branch rows.
    #[must_use]
    pub const fn is_counterfactual(&self) -> bool {
        self.scenario_binding.is_some()
    }

    /// Returns the bound `branch_id` shared by both join operands.
    #[must_use]
    pub fn branch_id(&self) -> &str {
        &self.left_subject.branch_id
    }

    /// Returns the immutable observed `native_cut_digest` shared by both join operands.
    #[must_use]
    pub fn base_cut_id(&self) -> &str {
        &self.left_subject.native_cut_digest
    }

    /// Returns `(scenario_id, scenario_digest, overlay_digest)` when counterfactual.
    #[must_use]
    pub fn scenario_binding(&self) -> Option<(&str, &str, &str)> {
        self.scenario_binding
            .as_ref()
            .map(|(sid, sdig, odig)| (sid.as_str(), sdig.as_str(), odig.as_str()))
    }

    /// Returns number of left-operand scans observed via [`JoinEvidenceProvider`].
    #[must_use]
    pub fn evidence_left_scans(&self) -> usize {
        self.evidence_left_scans.load(Ordering::SeqCst)
    }

    /// Returns number of right-operand scans observed via [`JoinEvidenceProvider`].
    #[must_use]
    pub fn evidence_right_scans(&self) -> usize {
        self.evidence_right_scans.load(Ordering::SeqCst)
    }

    /// Returns number of left-operand scans observed via [`CutProvider`].
    #[must_use]
    pub fn exec_left_scans(&self) -> usize {
        self.exec_left_scans.load(Ordering::SeqCst)
    }

    /// Returns number of right-operand scans observed via [`CutProvider`].
    #[must_use]
    pub fn exec_right_scans(&self) -> usize {
        self.exec_right_scans.load(Ordering::SeqCst)
    }

    fn verify_expected_subject(
        expected: &JoinSubjectBinding,
        observed: &JoinSubjectBinding,
    ) -> Result<(), JoinProviderError> {
        if observed.layer != Layer::Silver {
            return Err(JoinProviderError::SubjectMismatch {
                field: "layer",
                expected: "silver".to_owned(),
                observed: format!("{:?}", observed.layer),
            });
        }
        check_subj_eq(
            "providerKind",
            &expected.provider_kind,
            &observed.provider_kind,
        )?;
        check_subj_eq("namespace", &expected.namespace, &observed.namespace)?;
        check_subj_eq(
            "nativeCutDigest",
            &expected.native_cut_digest,
            &observed.native_cut_digest,
        )?;
        check_subj_eq(
            "cutTimestamp",
            &expected.cut_timestamp.to_canonical_string(),
            &observed.cut_timestamp.to_canonical_string(),
        )?;
        check_subj_eq(
            "resolverVersion",
            &expected.resolver_version,
            &observed.resolver_version,
        )?;
        check_subj_eq("branchId", &expected.branch_id, &observed.branch_id)?;
        Ok(())
    }
}

fn check_subj_eq(
    field: &'static str,
    expected: &str,
    observed: &str,
) -> Result<(), JoinProviderError> {
    if expected != observed {
        return Err(JoinProviderError::SubjectMismatch {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}

impl JoinEvidenceProvider for JoinBranchProvider {
    fn scan_relation(
        &self,
        request: &JoinProviderScanRequest<'_>,
    ) -> Result<Vec<SegmentRow>, JoinProviderError> {
        if request.cancelled.load(Ordering::SeqCst) {
            return Err(JoinProviderError::Cancelled);
        }
        if !request
            .authorized_relations
            .contains(&request.subject.relation)
        {
            return Err(JoinProviderError::UnauthorizedScope {
                relation: request.subject.relation.clone(),
            });
        }

        let (expected_subj, segments, counter) =
            if request.subject.relation == self.left_subject.relation {
                (
                    &self.left_subject,
                    &self.left_segments,
                    &self.evidence_left_scans,
                )
            } else if request.subject.relation == self.right_subject.relation {
                (
                    &self.right_subject,
                    &self.right_segments,
                    &self.evidence_right_scans,
                )
            } else {
                return Err(JoinProviderError::HistoryUnavailable {
                    relation: request.subject.relation.clone(),
                    cut_digest: request.subject.native_cut_digest.clone(),
                });
            };

        Self::verify_expected_subject(expected_subj, request.subject)?;
        if counter
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(JoinProviderError::HistoryUnavailable {
                relation: request.subject.relation.clone(),
                cut_digest: request.subject.native_cut_digest.clone(),
            });
        }

        let mut out = Vec::new();
        for (idx, row) in segments.iter().enumerate() {
            if request.cancelled.load(Ordering::SeqCst) {
                return Err(JoinProviderError::Cancelled);
            }
            if idx >= request.max_rows {
                return Err(JoinProviderError::RowLimitExceeded {
                    relation: request.subject.relation.clone(),
                    observed: idx.saturating_add(1),
                    max: request.max_rows,
                });
            }
            let include = match request.mode {
                JoinProviderScanMode::FullRelation => true,
                JoinProviderScanMode::KeyScoped { key_specs, keys } => {
                    match extract_key_tuple(
                        row,
                        key_specs,
                        JoinSide::Right,
                        &request.subject.relation,
                        idx,
                    ) {
                        Ok(Some(tuple)) => keys.contains(&tuple),
                        Ok(None) => false,
                        Err(_) => {
                            return Err(JoinProviderError::HistoryUnavailable {
                                relation: request.subject.relation.clone(),
                                cut_digest: request.subject.native_cut_digest.clone(),
                            });
                        }
                    }
                }
            };
            if include {
                if out.len() >= request.max_rows {
                    return Err(JoinProviderError::RowLimitExceeded {
                        relation: request.subject.relation.clone(),
                        observed: out.len().saturating_add(1),
                        max: request.max_rows,
                    });
                }
                out.push(row.clone());
            }
        }
        Ok(out)
    }
}

impl CutProvider for JoinBranchProvider {
    fn scan(
        &self,
        relation: &RelationRef,
        cut_digest: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<Row>, ExecError> {
        ctx.check_cancelled()?;
        ctx.require_scope(&relation.name)?;
        if relation.layer != Layer::Silver {
            return Err(ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            });
        }
        if relation.name == self.left_subject.relation {
            if cut_digest != self.left_subject.native_cut_digest {
                return Err(ExecError::HistoryUnavailable {
                    cut_digest: cut_digest.to_owned(),
                    relation: relation.name.clone(),
                });
            }
            if self
                .exec_left_scans
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return Err(ExecError::HistoryUnavailable {
                    cut_digest: cut_digest.to_owned(),
                    relation: relation.name.clone(),
                });
            }
            Ok(self.left_rows.clone())
        } else if relation.name == self.right_subject.relation {
            if cut_digest != self.right_subject.native_cut_digest {
                return Err(ExecError::HistoryUnavailable {
                    cut_digest: cut_digest.to_owned(),
                    relation: relation.name.clone(),
                });
            }
            if self
                .exec_right_scans
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return Err(ExecError::HistoryUnavailable {
                    cut_digest: cut_digest.to_owned(),
                    relation: relation.name.clone(),
                });
            }
            Ok(self.right_rows.clone())
        } else {
            Err(ExecError::HistoryUnavailable {
                cut_digest: cut_digest.to_owned(),
                relation: relation.name.clone(),
            })
        }
    }
}

/// Branch- and demand-keyed witness store that records every lookup key so callers and
/// tests can audit sibling-branch isolation and verify zero stale cut-only caching
/// (`RFC-11` §J07; `flyingrobots/ken#126`).
#[derive(Debug, Default)]
pub struct JoinBranchWitnessStore {
    entries: BTreeMap<JoinBranchWitnessLookupKey, ProducedJoinEvidence>,
    events: Vec<JoinBranchWitnessLookupEvent>,
}

impl JoinBranchWitnessStore {
    /// Creates an empty branch-keyed witness store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    /// Inserts a verified branch evidence bundle strictly under its full
    /// [`JoinBranchWitnessLookupKey`].
    pub fn insert(
        &mut self,
        key: JoinBranchWitnessLookupKey,
        evidence: ProducedJoinEvidence,
        source_label: &'static str,
    ) {
        self.events.push(JoinBranchWitnessLookupEvent {
            key: key.clone(),
            hit: false,
            source_label,
        });
        self.entries.insert(key, evidence);
    }

    /// Looks up cached evidence under the exact [`JoinBranchWitnessLookupKey`], recording
    /// a [`JoinBranchWitnessLookupEvent`] on both hits and misses.
    pub fn lookup(&mut self, key: &JoinBranchWitnessLookupKey) -> Option<&ProducedJoinEvidence> {
        let hit = self.entries.contains_key(key);
        self.events.push(JoinBranchWitnessLookupEvent {
            key: key.clone(),
            hit,
            source_label: "store_lookup",
        });
        self.entries.get(key)
    }

    /// Records a supplied-witness lookup observation without mutating cached entries.
    pub fn record_supplied_lookup(&mut self, key: JoinBranchWitnessLookupKey) {
        self.events.push(JoinBranchWitnessLookupEvent {
            key,
            hit: false,
            source_label: "supplied",
        });
    }

    /// Returns all recorded lookup events in chronological order.
    #[must_use]
    pub fn lookup_events(&self) -> &[JoinBranchWitnessLookupEvent] {
        &self.events
    }

    /// Returns the number of distinct `(cut, branch, query, demand)` entries stored.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}
