//! Authorized, cancellable, budgeted SQL tab model and semantic diagnostics for KEN's
//! workbench (`G6b`: `W01`, `Q10`, `E22`–`E23`).
//!
//! Enforces:
//! - Catalog autocomplete over relations and qualified fields.
//! - Zero-I/O semantic diagnostics via [`ken_compiler::admit_query`] before any scan.
//! - Active cut/catalog/profile identities surfaced on every outcome.
//! - Cooperative cancellation and enforced resource budgets.
//! - Explicit incomplete preview truncation state (`E22`); previews are never labeled
//!   complete derivations.
//! - Independent reauthorization for lineage inspection and export (`E23`).
//! - Rejection of `OFFSET` in v1 (`RFC-06`).

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod inspector;
pub mod sql_tab;

pub use inspector::{
    DeltaTransitionView, ExplainDeltaView, InspectorError, LineageInspectionView, LineageLink,
    REDACTED_EVIDENCE, build_explain_delta_view, inspect_lineage,
};
pub use sql_tab::{
    CatalogSuggestion, DiagnosticSeverity, PreviewStatus, ResultPreview, SemanticDiagnostic,
    SqlTabError, SqlTabOutcome, SqlTabRequest, SqlTabSession, SuggestionKind, WorkbenchIdentities,
    autocomplete_catalog,
};
