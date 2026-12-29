//! Authorized lineage inspector and `EXPLAIN DELTA` workbench view (`G6c`: `W01`, `Q10`, `E23`).
//!
//! Ensures every transition in an `EXPLAIN DELTA` view and every row in the
//! lineage inspector links only to authorized native evidence references.
//! Unauthorized references are explicitly redacted and never leaked (`E23`).

use std::collections::BTreeSet;

use ken_delta::{DeltaError, TransitionKind, explain_silver_delta};
use ken_exec::{DerivationReceipt, Row};
use thiserror::Error;

/// Placeholder replacing unauthorized evidence references so private IDs never leak (`E23`).
pub const REDACTED_EVIDENCE: &str = "<unauthorized>";

/// Errors returned by the workbench lineage inspector and delta view builder.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum InspectorError {
    /// Caller lacked authorization to inspect lineage (`E23`).
    #[error("lineage access denied: unauthorized evidence reference requested")]
    UnauthorizedLineage,
    /// Underlying `EXPLAIN DELTA` contract or diff failed.
    #[error(transparent)]
    Delta(#[from] DeltaError),
}

/// Authorized lineage link entry displayed in the workbench inspector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageLink {
    /// Native evidence reference if authorized, otherwise [`REDACTED_EVIDENCE`].
    pub evidence_ref: String,
    /// True if caller held authorization for this evidence reference.
    pub authorized: bool,
}

/// Lineage inspection view for a single result row (`W01`, `E23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageInspectionView {
    /// Index of the inspected row in the result set.
    pub row_index: usize,
    /// Pinned cut digest where the row was observed.
    pub cut_digest: String,
    /// Ordered lineage links (authorized or redacted).
    pub links: Vec<LineageLink>,
    /// True iff every evidence reference on this row was authorized.
    pub all_authorized: bool,
}

/// Single transition row rendered inside the workbench `EXPLAIN DELTA` view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaTransitionView {
    /// Canonical Silver grain key.
    pub grain_key: String,
    /// Transition classification (`AbsentToPresent`, `PresentToAbsent`, etc.).
    pub kind: TransitionKind,
    /// Authorized (or redacted) evidence references on the `from` cut.
    pub before_evidence: Vec<String>,
    /// Authorized (or redacted) evidence references on the `to` cut.
    pub after_evidence: Vec<String>,
}

/// Workbench view wrapping an [`EXPLAIN DELTA`](ken_delta::DeltaReport) with
/// per-reference evidence authorization (`W01`, `E23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainDeltaView {
    /// Canonical delta digest binding both derivations and transitions.
    pub delta_digest: String,
    /// Cut digest on the `from` side.
    pub from_cut_digest: String,
    /// Cut digest on the `to` side.
    pub to_cut_digest: String,
    /// True when zero transitions exist between the two cuts.
    pub is_zero_delta: bool,
    /// Ordered per-grain transition views.
    pub transitions: Vec<DeltaTransitionView>,
}

/// Inspects a row's lineage references under `authorized_evidence` (`W01`, `E23`).
///
/// If `require_all_authorized` is true and any reference is unauthorized, returns
/// [`InspectorError::UnauthorizedLineage`] rather than returning partial links.
///
/// # Errors
///
/// Returns [`InspectorError::UnauthorizedLineage`] if `require_all_authorized` is
/// true and at least one evidence reference is not in `authorized_evidence`.
pub fn inspect_lineage(
    cut_digest: &str,
    row_index: usize,
    row: &Row,
    authorized_evidence: &BTreeSet<String>,
    require_all_authorized: bool,
) -> Result<LineageInspectionView, InspectorError> {
    let mut links = Vec::with_capacity(row.evidence_refs.len());
    let mut all_authorized = true;
    for ev in &row.evidence_refs {
        let allowed = authorized_evidence.contains(ev);
        if !allowed {
            all_authorized = false;
            if require_all_authorized {
                return Err(InspectorError::UnauthorizedLineage);
            }
        }
        links.push(LineageLink {
            evidence_ref: if allowed {
                ev.clone()
            } else {
                REDACTED_EVIDENCE.to_owned()
            },
            authorized: allowed,
        });
    }
    Ok(LineageInspectionView {
        row_index,
        cut_digest: cut_digest.to_owned(),
        links,
        all_authorized,
    })
}

/// Builds an authorized workbench [`ExplainDeltaView`] across two cuts (`W01`, `E23`).
///
/// Every transition's `before_evidence` and `after_evidence` references are checked
/// against `authorized_evidence`; unauthorized IDs are replaced with
/// [`REDACTED_EVIDENCE`] so private evidence never leaks.
///
/// # Errors
///
/// Returns [`InspectorError::Delta`] if the delta contract fails or rows have
/// missing/duplicate grains.
pub fn build_explain_delta_view(
    from: &DerivationReceipt,
    from_rows: &[Row],
    to: &DerivationReceipt,
    to_rows: &[Row],
    grain_fields: &[&str],
    authorized_evidence: &BTreeSet<String>,
) -> Result<ExplainDeltaView, InspectorError> {
    let report = explain_silver_delta(from, from_rows, to, to_rows, grain_fields)?;
    let transitions = report
        .transitions
        .into_iter()
        .map(|t| DeltaTransitionView {
            grain_key: t.grain_key,
            kind: t.kind,
            before_evidence: filter_evidence(&t.before_evidence, authorized_evidence),
            after_evidence: filter_evidence(&t.after_evidence, authorized_evidence),
        })
        .collect();
    Ok(ExplainDeltaView {
        delta_digest: report.delta_digest,
        from_cut_digest: report.from_cut_digest,
        to_cut_digest: report.to_cut_digest,
        is_zero_delta: report.is_zero_delta,
        transitions,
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
