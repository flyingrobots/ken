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
//!
//! # Examples
//!
//! ```
//! use ken_catalog::load_catalog_v2_json;
//! use ken_workbench::{SuggestionKind, autocomplete_catalog};
//!
//! let raw = include_str!("../../../vectors/catalog_v2_valid.json");
//! let catalog = load_catalog_v2_json(raw)?;
//! let suggestions = autocomplete_catalog(&catalog, "repo_");
//! assert!(suggestions.iter().any(|s| s.kind == SuggestionKind::Relation));
//! # Ok::<(), ken_catalog::CatalogError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod inspector;
pub mod managed_publish;
pub mod operation_adapter;
pub mod sql_tab;

pub use inspector::{
    DeltaTransitionView, ExplainDeltaView, InspectorError, LineageInspectionView, LineageLink,
    REDACTED_EVIDENCE, build_explain_delta_view, inspect_lineage,
};
pub use managed_publish::{
    ManagedWorkbenchPublisher, WorkbenchExportAction, WorkbenchManagedPublishRequest,
    WorkbenchPublishOutcome,
};
pub use operation_adapter::{
    CheckedExplainDeltaView, WorkbenchOperationBadge, WorkbenchOperationError,
    WorkbenchOperationMatrixResult, WorkbenchOperationMatrixView, badge_from_outcome,
    build_checked_explain_delta_view, evaluate_workbench_operation_matrix,
    guard_workbench_source_replay_token, guard_workbench_value_context_not_used_for_replay,
    operation_label,
};
pub use sql_tab::{
    CatalogSuggestion, DiagnosticSeverity, PreviewStatus, ResultPreview, SemanticDiagnostic,
    SqlTabError, SqlTabOutcome, SqlTabRequest, SqlTabSession, SuggestionKind, WorkbenchIdentities,
    autocomplete_catalog,
};
