//! Workbench operation-specific coverage request adapter and independent per-operation
//! status badges (`F08`: `EF07`).
//!
//! Ensures the workbench never collapses value queries, `WHY`, `EXPLAIN DELTA`, and
//! counterfactual `SourceRehearsal` behind a single artifact-wide green badge, keeps
//! private refusal details out of redacted diagnostics, and explicitly flags any
//! attempt to reuse a value-only success token for source replay.
//!
//! Legacy [`crate::inspect_lineage`], [`crate::build_explain_delta_view`], and
//! [`crate::SqlTabSession`] remain intact without elevated claims.

use std::collections::{BTreeMap, BTreeSet};

use ken_compiler::evidence::{CoverageDecisionStatus, OperationKind};
use ken_compiler::operations::{
    OperationAdmissionOutcome, OperationAdmissionRequest, OperationAdmissionToken,
    OperationCoverageMatrix, OperationRefusalReason, evaluate_operation_matrix,
};
use ken_compiler::trust::EvidenceVerifier;
use ken_compiler::{CheckedExecutionContext, ConsumerDiagnostic};
use ken_delta::{CheckedDeltaError, explain_checked_silver_delta};
use ken_exec::{CheckedExecutionReceipt, Row};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::inspector::{DeltaTransitionView, ExplainDeltaView, REDACTED_EVIDENCE};

/// Typed errors returned by workbench operation-specific coverage adapters (`F08`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkbenchOperationError {
    /// Flagged an illegal attempt to reuse a value-only token for source replay or another operation.
    #[error("value-only token rejected for {target:?}: {detail}")]
    ValueOnlyTokenRejectedForReplay {
        /// Target operation that refused the value-only token.
        target: OperationKind,
        /// Actionable diagnostic detail.
        detail: String,
    },
    /// Supplied operation token did not match the expected operation or scenario digest.
    #[error("operation token rejected for {expected:?}: {detail}")]
    TokenRejected {
        /// Expected operation discriminant.
        expected: OperationKind,
        /// Actionable diagnostic detail.
        detail: String,
    },
    /// Underlying checked `EXPLAIN DELTA` verification or diff failed.
    #[error(transparent)]
    CheckedDelta(#[from] CheckedDeltaError),
}

/// Independent per-operation coverage badge rendered in the workbench (`EF07`).
///
/// Distinct operations never share a single aggregate green badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkbenchOperationBadge {
    /// Exact analytical operation covered by this badge.
    pub operation: OperationKind,
    /// Stable user-facing label distinguishing the operation.
    pub label: String,
    /// Independent RFC 10 coverage verdict for this operation.
    pub status: CoverageDecisionStatus,
    /// Consumer-safe diagnostic obeying `DiagnosticDisclosurePolicy`.
    pub diagnostic: ConsumerDiagnostic,
    /// Primary `ken.coverage-decision/v1` digest when available.
    pub decision_digest: Option<String>,
    /// Distinct `ken.operation-admission-token/v1` binding digest (present only when `Established`).
    pub token_binding_digest: Option<String>,
}

/// Workbench view holding independent badges for every evaluated operation (`EF07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkbenchOperationMatrixView {
    /// Independent per-operation badges in submission order.
    pub badges: Vec<WorkbenchOperationBadge>,
}

impl WorkbenchOperationMatrixView {
    /// Returns the independent badge for `operation`, if evaluated.
    #[must_use]
    pub fn badge_for(&self, operation: OperationKind) -> Option<&WorkbenchOperationBadge> {
        self.badges.iter().find(|b| b.operation == operation)
    }

    /// Returns `true` iff every admitted badge carries a `token_binding_digest` and no two
    /// distinct operations share a `token_binding_digest` (repeated identical requests for
    /// the same [`OperationKind`] are permitted).
    #[must_use]
    pub fn has_distinct_admitted_tokens(&self) -> bool {
        let mut seen: BTreeMap<&str, OperationKind> = BTreeMap::new();
        for badge in &self.badges {
            if badge.status == CoverageDecisionStatus::Established {
                let Some(tok) = badge.token_binding_digest.as_deref() else {
                    return false;
                };
                if let Some(&prev_op) = seen.get(tok) {
                    if prev_op != badge.operation {
                        return false;
                    }
                } else {
                    seen.insert(tok, badge.operation);
                }
            }
        }
        true
    }
}

/// Combined workbench matrix result pairing consumer-safe badges with the underlying
/// [`OperationCoverageMatrix`].
#[derive(Debug, Clone, PartialEq)]
pub struct WorkbenchOperationMatrixResult {
    /// Per-operation UI badges (never collapsed into one artifact-wide green badge).
    pub view: WorkbenchOperationMatrixView,
    /// Underlying independent operation admission outcomes and tokens.
    pub matrix: OperationCoverageMatrix,
}

/// Coverage-checked workbench `EXPLAIN DELTA` view binding authorized/redacted evidence
/// transitions to an admitted two-subject [`OperationAdmissionToken`] (`F08`: `EF07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedExplainDeltaView {
    /// Canonical `ken.operation-admission-token/v1` binding digest.
    pub token_binding_digest: String,
    /// Canonical two-subject `ken.evidence-footprint/v1` digest.
    pub footprint_digest: String,
    /// Ordered `[before, after]` `ken.coverage-decision/v1` digests.
    pub decision_digests: Vec<String>,
    /// Explanation version bound by admission and diff (`ken.explain-delta/v1`).
    pub explanation_version: String,
    /// Authorized / evidence-redacted workbench delta view.
    pub view: ExplainDeltaView,
}

/// Returns the canonical human-readable workbench label for `operation`.
#[must_use]
pub const fn operation_label(operation: OperationKind) -> &'static str {
    match operation {
        OperationKind::Query => "Query values",
        OperationKind::Why => "Explain WHY",
        OperationKind::ExplainDelta => "Explain delta",
        OperationKind::SourceRehearsal => "Retract source assertion",
        OperationKind::Join => "Joined query",
    }
}

/// Builds an independent [`WorkbenchOperationBadge`] from one [`OperationAdmissionOutcome`].
#[must_use]
pub fn badge_from_outcome(outcome: &OperationAdmissionOutcome) -> WorkbenchOperationBadge {
    let operation = outcome.operation();
    WorkbenchOperationBadge {
        operation,
        label: operation_label(operation).to_owned(),
        status: outcome.status(),
        diagnostic: outcome.consumer_diagnostic(),
        decision_digest: outcome.decision_digest().map(str::to_owned),
        token_binding_digest: outcome.as_admitted().map(|t| t.binding_digest().to_owned()),
    }
}

/// Evaluates an independent matrix of workbench operation requests without ever invoking
/// a `CutProvider`, returning separate per-operation badges and isolated admission tokens.
#[must_use]
pub fn evaluate_workbench_operation_matrix(
    requests: &[OperationAdmissionRequest<'_>],
    verifier: &dyn EvidenceVerifier,
) -> WorkbenchOperationMatrixResult {
    let matrix = evaluate_operation_matrix(requests, verifier);
    let badges = matrix
        .entries
        .iter()
        .map(|entry| badge_from_outcome(&entry.outcome))
        .collect();
    WorkbenchOperationMatrixResult {
        view: WorkbenchOperationMatrixView { badges },
        matrix,
    }
}

/// Guards a workbench source-retraction replay boundary, explicitly flagging any
/// value-only (`OperationKind::Query`) token or mismatched scenario digest (`F08` Risk gate).
///
/// # Errors
///
/// Returns [`WorkbenchOperationError::ValueOnlyTokenRejectedForReplay`] if `token` was
/// minted for `OperationKind::Query`, or [`WorkbenchOperationError::TokenRejected`] for any
/// other operation or scenario mismatch.
pub fn guard_workbench_source_replay_token(
    token: &OperationAdmissionToken,
    expected_scenario_digest: &str,
) -> Result<(), WorkbenchOperationError> {
    match token.verify_for_source_rehearsal(expected_scenario_digest) {
        Ok(()) => Ok(()),
        Err(OperationRefusalReason::OperationTokenMismatch {
            observed: OperationKind::Query,
            detail,
            ..
        }) => Err(WorkbenchOperationError::ValueOnlyTokenRejectedForReplay {
            target: OperationKind::SourceRehearsal,
            detail,
        }),
        Err(other) => Err(WorkbenchOperationError::TokenRejected {
            expected: OperationKind::SourceRehearsal,
            detail: format!("{} ({:?})", other.code(), other),
        }),
    }
}

/// Explicitly flags any attempt to pass a value-query [`CheckedExecutionContext`]
/// into a non-`Query` workbench operation (e.g. `SourceRehearsal`, `Why`, or `ExplainDelta`).
#[must_use]
pub fn guard_workbench_value_context_not_used_for_replay(
    ctx: &CheckedExecutionContext,
    target_operation: OperationKind,
) -> WorkbenchOperationError {
    let reason = OperationAdmissionToken::reject_value_token_for_operation(ctx, target_operation);
    WorkbenchOperationError::ValueOnlyTokenRejectedForReplay {
        target: target_operation,
        detail: format!("{} ({:?})", reason.code(), reason),
    }
}

/// Builds a coverage-checked workbench [`CheckedExplainDeltaView`] bound to an admitted
/// two-subject `ExplainDelta` token while redacting unauthorized evidence references (`E23`, `EF07`).
///
/// # Errors
///
/// Returns [`WorkbenchOperationError::CheckedDelta`] if token revalidation or per-grain diff fails.
pub fn build_checked_explain_delta_view(
    token: &OperationAdmissionToken,
    from: &CheckedExecutionReceipt,
    from_rows: &[Row],
    to: &CheckedExecutionReceipt,
    to_rows: &[Row],
    grain_fields: &[&str],
    authorized_evidence: &BTreeSet<String>,
) -> Result<CheckedExplainDeltaView, WorkbenchOperationError> {
    let checked = explain_checked_silver_delta(token, from, from_rows, to, to_rows, grain_fields)?;
    let transitions = checked
        .report
        .transitions
        .into_iter()
        .map(|t| DeltaTransitionView {
            grain_key: t.grain_key,
            kind: t.kind,
            before_evidence: filter_evidence(&t.before_evidence, authorized_evidence),
            after_evidence: filter_evidence(&t.after_evidence, authorized_evidence),
        })
        .collect();
    let view = ExplainDeltaView {
        delta_digest: checked.report.delta_digest,
        from_cut_digest: checked.report.from_cut_digest,
        to_cut_digest: checked.report.to_cut_digest,
        is_zero_delta: checked.report.is_zero_delta,
        transitions,
    };
    Ok(CheckedExplainDeltaView {
        token_binding_digest: checked.token_binding_digest,
        footprint_digest: checked.footprint_digest,
        decision_digests: checked.decision_digests,
        explanation_version: checked.explanation_version,
        view,
    })
}

fn filter_evidence(refs: &[String], authorized: &BTreeSet<String>) -> Vec<String> {
    refs.iter()
        .map(|ev| {
            if authorized.contains(ev) {
                ev.clone()
            } else {
                REDACTED_EVIDENCE.to_owned()
            }
        })
        .collect()
}
