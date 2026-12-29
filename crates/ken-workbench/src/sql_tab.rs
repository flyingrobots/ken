//! Workbench SQL tab state machine, catalog autocomplete, semantic diagnostics,
//! preview capping, and independent lineage/export authorization (`W01`, `Q10`, `E22`–`E23`).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::canonicalize_value_jcs;
use ken_catalog::{CatalogV2, RelationLayer};
use ken_compiler::{
    AdmissionError, AdmissionOutcome, Obligation, ObligationEvidence, ObligationKind,
    ObligationStatus, QueryIr, RelationMeta, admit_query,
};
use ken_exec::{CutProvider, ExecContext, ExecError, Row, execute_with_budget};
use ken_numeric::ExactBudget;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Committed cut, catalog, profile, and query identities displayed by the SQL tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkbenchIdentities {
    /// Active committed provider cut digest.
    pub cut_digest: String,
    /// Active `wesley-data-catalog/v2` digest.
    pub catalog_digest: String,
    /// Active numerical profile ID (e.g. `bunny.exact/v1`).
    pub numeric_profile: String,
    /// Active execution profile ID.
    pub execution_profile: String,
    /// Canonical `data-query-ir/v1` digest once validated/admitted.
    pub query_ir_digest: Option<String>,
}

/// Kind of catalog autocomplete suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionKind {
    /// A catalog relation (`Bronze`, `Silver`, or `Gold`).
    Relation,
    /// A qualified field (`<relation>.<field>`).
    Field,
}

/// One deterministic autocomplete suggestion derived from a [`CatalogV2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogSuggestion {
    /// Completion text inserted into the SQL tab.
    pub label: String,
    /// Relation or qualified field.
    pub kind: SuggestionKind,
    /// Relation layer when applicable.
    pub layer: Option<String>,
    /// Concise semantic annotation (quantity kind / unit).
    pub detail: String,
}

/// Severity of a semantic diagnostic shown before scanning history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    /// Statically unlawful or rejected query.
    Error,
    /// Data-dependent obligation requiring cut/catalog-bound evidence.
    Warning,
}

/// Structured compile-time or admission diagnostic rendered in the SQL tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDiagnostic {
    /// Stable obligation or diagnostic code.
    pub code: String,
    /// Severity level.
    pub severity: DiagnosticSeverity,
    /// Human-readable explanation.
    pub message: String,
}

/// Preview completeness status enforcing `E22`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PreviewStatus {
    /// All result rows fit within the configured preview cap.
    Complete {
        /// Total rows returned by execution.
        total_rows: usize,
    },
    /// Output exceeded `preview_cap`; explicitly marked incomplete (`E22`).
    Incomplete {
        /// Number of rows included in the truncated preview.
        shown_rows: usize,
        /// Total rows produced before preview truncation.
        total_rows: usize,
        /// Configured maximum preview rows.
        cap: usize,
        /// Explicit UI notice stating that this preview is not a complete derivation.
        notice: String,
    },
}

impl PreviewStatus {
    /// Returns `true` only when the result was not truncated by the preview cap.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete { .. })
    }
}

/// Result preview payload returned by the SQL tab.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultPreview {
    /// Preview completeness indicator (`E22`).
    pub status: PreviewStatus,
    /// Rows visible in the preview (length `<= preview_cap`).
    pub rows: Vec<Row>,
}

/// Query execution request submitted from the workbench SQL tab.
#[derive(Debug, Clone)]
pub struct SqlTabRequest {
    /// Logical query IR to admit and execute.
    pub ir: QueryIr,
    /// Maximum number of rows displayed in the preview (`E22`).
    pub preview_cap: usize,
    /// Rejected in v1 per `RFC-06` ("No OFFSET in v1").
    pub offset: Option<u64>,
    /// Resource budget enforced during execution (`E21`).
    pub budget: ExactBudget,
    /// Cut- and catalog-bound evidence records for data-dependent obligations.
    pub evidence: Vec<ObligationEvidence>,
    /// Fields requiring disjointness evidence during admission.
    pub required_disjointness_fields: BTreeSet<String>,
}

/// Structured outcome rendered by the workbench SQL tab.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlTabOutcome {
    /// Query was admitted and executed (check `preview.status` for `E22` truncation).
    Completed {
        /// Active identities bound to this execution.
        identities: WorkbenchIdentities,
        /// Canonical RFC 8785 JCS JSON string of the typed query IR.
        typed_ir_jcs: String,
        /// Preview rows and explicit truncation metadata.
        preview: ResultPreview,
        /// `false` when preview truncation occurred (`E22`).
        is_complete_derivation: bool,
    },
    /// Compile/admission failed **before** any provider scan was performed.
    Diagnostics {
        /// Active identities bound to this diagnostic check.
        identities: WorkbenchIdentities,
        /// Semantic diagnostics explaining why the query was refused.
        diagnostics: Vec<SemanticDiagnostic>,
    },
    /// Query was cancelled cooperatively before or during execution.
    Cancelled {
        /// Active identities.
        identities: WorkbenchIdentities,
        /// Cancellation message.
        reason: String,
    },
    /// Authorization refused access to the requested relation scope (`E23`).
    Denied {
        /// Active identities.
        identities: WorkbenchIdentities,
        /// Relation or scope that was denied.
        scope: String,
    },
    /// Historical cut data was unavailable (never silently empty).
    Unavailable {
        /// Active identities.
        identities: WorkbenchIdentities,
        /// Description of the unavailable history.
        detail: String,
    },
    /// Resource budget was exhausted mid-query (`E21`); no complete result returned.
    BudgetExhausted {
        /// Active identities.
        identities: WorkbenchIdentities,
        /// Budget error detail.
        detail: String,
    },
}

/// Typed errors for workbench SQL tab boundary violations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SqlTabError {
    /// `OFFSET` is explicitly unsupported in v1 (`RFC-06`).
    #[error("OFFSET is not supported in workbench v1")]
    OffsetNotSupported,

    /// Admission input validation failed (e.g., structurally invalid IR or empty digest).
    #[error(transparent)]
    Admission(#[from] AdmissionError),

    /// Underlying executor error not mapped to a first-class UI outcome.
    #[error("execution error: {0}")]
    Execution(String),

    /// Independent lineage inspection was refused (`E23`).
    #[error("unauthorized lineage access: {reason}")]
    UnauthorizedLineage {
        /// Reason lineage access was denied.
        reason: String,
    },

    /// Independent export request was refused (`E23`).
    #[error("unauthorized export: {reason}")]
    UnauthorizedExport {
        /// Reason export was denied.
        reason: String,
    },

    /// Operation was cooperatively cancelled.
    #[error("workbench operation cancelled")]
    Cancelled,

    /// Canonical serialization failed.
    #[error("serialization error: {0}")]
    Serialize(String),
}

/// Workbench SQL tab session binding active cut/catalog identities and authorization policy.
#[derive(Debug, Clone)]
pub struct SqlTabSession {
    /// Active cut, catalog, and profile identities.
    pub identities: WorkbenchIdentities,
    /// Compiler relation metadata used for zero-I/O admission.
    pub relations_meta: BTreeMap<String, RelationMeta>,
    /// Scopes authorized to inspect underlying row lineage (`E23`).
    pub lineage_authorized_scopes: BTreeSet<String>,
    /// Whether this session may export results or bundles (`E23`).
    pub export_authorized: bool,
}

impl SqlTabSession {
    /// Executes an authorized, cancellable, budgeted SQL tab request.
    ///
    /// Admission and semantic diagnostics run **before** any call into `provider`.
    /// Preview truncation beyond `req.preview_cap` emits an explicit
    /// [`PreviewStatus::Incomplete`] state and marks `is_complete_derivation = false` (`E22`).
    ///
    /// # Errors
    ///
    /// Returns [`SqlTabError`] for unsupported v1 features (`OFFSET`), malformed IR/digests,
    /// or unexpected execution/serialization failures.
    pub fn execute_sql_tab(
        &self,
        req: &SqlTabRequest,
        provider: &dyn CutProvider,
        ctx: &ExecContext,
    ) -> Result<SqlTabOutcome, SqlTabError> {
        if req.offset.is_some() {
            return Err(SqlTabError::OffsetNotSupported);
        }

        let mut identities = self.identities.clone();
        identities
            .numeric_profile
            .clone_from(&req.ir.numeric_profile);
        identities
            .execution_profile
            .clone_from(&req.ir.execution_profile);

        // Zero-I/O semantic check and admission gate MUST run before any provider scan.
        let plan = match admit_query(
            &req.ir,
            &self.relations_meta,
            &identities.cut_digest,
            &identities.catalog_digest,
            &req.evidence,
            &req.required_disjointness_fields,
        )? {
            AdmissionOutcome::Admitted(plan) => plan,
            AdmissionOutcome::Refused { obligations, .. } => {
                return Ok(SqlTabOutcome::Diagnostics {
                    identities,
                    diagnostics: obligations.iter().map(obligation_to_diagnostic).collect(),
                });
            }
        };

        identities.query_ir_digest = Some(plan.query_ir_digest.clone());

        if ctx.is_cancelled() {
            return Ok(SqlTabOutcome::Cancelled {
                identities,
                reason: "query cancelled before scan".to_owned(),
            });
        }

        let rows = match execute_with_budget(&plan, &req.ir, provider, ctx, req.budget) {
            Ok(rows) => rows,
            Err(ExecError::Cancelled) => {
                return Ok(SqlTabOutcome::Cancelled {
                    identities,
                    reason: "query cancelled during execution".to_owned(),
                });
            }
            Err(ExecError::ScopeDenied { relation }) => {
                return Ok(SqlTabOutcome::Denied {
                    identities,
                    scope: relation,
                });
            }
            Err(ExecError::HistoryUnavailable {
                cut_digest,
                relation,
            }) => {
                return Ok(SqlTabOutcome::Unavailable {
                    identities,
                    detail: format!(
                        "history unavailable for cut `{cut_digest}`, relation `{relation}`"
                    ),
                });
            }
            Err(ExecError::Exact(err)) => {
                return Ok(SqlTabOutcome::BudgetExhausted {
                    identities,
                    detail: err.to_string(),
                });
            }
            Err(other) => return Err(SqlTabError::Execution(other.to_string())),
        };

        let typed_ir_val =
            serde_json::to_value(&req.ir).map_err(|e| SqlTabError::Serialize(e.to_string()))?;
        let typed_ir_bytes = canonicalize_value_jcs(&typed_ir_val)
            .map_err(|e| SqlTabError::Serialize(e.to_string()))?;
        let typed_ir_jcs =
            String::from_utf8(typed_ir_bytes).map_err(|e| SqlTabError::Serialize(e.to_string()))?;

        let total_rows = rows.len();
        let preview = if total_rows > req.preview_cap {
            let shown_rows = req.preview_cap;
            let truncated = rows.into_iter().take(shown_rows).collect();
            ResultPreview {
                status: PreviewStatus::Incomplete {
                    shown_rows,
                    total_rows,
                    cap: req.preview_cap,
                    notice: format!(
                        "incomplete preview: showing {shown_rows} of {total_rows} rows (cap {cap}); preview is not a complete derivation",
                        cap = req.preview_cap
                    ),
                },
                rows: truncated,
            }
        } else {
            ResultPreview {
                status: PreviewStatus::Complete { total_rows },
                rows,
            }
        };

        let is_complete_derivation = preview.status.is_complete();
        Ok(SqlTabOutcome::Completed {
            identities,
            typed_ir_jcs,
            preview,
            is_complete_derivation,
        })
    }

    /// Reauthorizes lineage access for a visible result row (`E23`).
    ///
    /// Never exposes private evidence references merely because a result row is visible.
    ///
    /// # Errors
    ///
    /// Returns [`SqlTabError::Cancelled`] if cancelled, or
    /// [`SqlTabError::UnauthorizedLineage`] if the caller lacks lineage authorization.
    pub fn inspect_lineage(
        &self,
        row: &Row,
        scope: &str,
        ctx: &ExecContext,
    ) -> Result<Vec<String>, SqlTabError> {
        if ctx.is_cancelled() {
            return Err(SqlTabError::Cancelled);
        }
        if !self.lineage_authorized_scopes.contains(scope) || !ctx.authorized_scopes.contains(scope)
        {
            return Err(SqlTabError::UnauthorizedLineage {
                reason: format!("scope `{scope}` is not authorized for lineage inspection"),
            });
        }
        Ok(row.evidence_refs.clone())
    }

    /// Independently authorizes an export request (`E23`).
    ///
    /// # Errors
    ///
    /// Returns [`SqlTabError::Cancelled`] if cancelled, or
    /// [`SqlTabError::UnauthorizedExport`] if export is not permitted for this session.
    pub fn authorize_export(&self, ctx: &ExecContext) -> Result<(), SqlTabError> {
        if ctx.is_cancelled() {
            return Err(SqlTabError::Cancelled);
        }
        if !self.export_authorized {
            return Err(SqlTabError::UnauthorizedExport {
                reason: "session is not authorized to export derivations or evidence".to_owned(),
            });
        }
        Ok(())
    }
}

/// Returns deterministic catalog autocomplete suggestions matching `prefix`
/// (case-insensitive) over relation names and qualified `relation.field` entries.
#[must_use]
pub fn autocomplete_catalog(catalog: &CatalogV2, prefix: &str) -> Vec<CatalogSuggestion> {
    let needle = prefix.to_ascii_lowercase();
    let mut suggestions = Vec::new();

    for relation in &catalog.relations {
        let layer_label = match relation.layer {
            RelationLayer::Bronze => "bronze",
            RelationLayer::Silver => "silver",
            RelationLayer::Gold => "gold",
        };
        if needle.is_empty() || relation.name.to_ascii_lowercase().starts_with(&needle) {
            suggestions.push(CatalogSuggestion {
                label: relation.name.clone(),
                kind: SuggestionKind::Relation,
                layer: Some(layer_label.to_owned()),
                detail: format!(
                    "{layer_label} relation (grain: {})",
                    relation.grain.join(", ")
                ),
            });
        }

        for field in &relation.fields {
            let qualified = format!("{}.{}", relation.name, field.id);
            if needle.is_empty()
                || qualified.to_ascii_lowercase().starts_with(&needle)
                || field.id.to_ascii_lowercase().starts_with(&needle)
            {
                let unit = field.semantic_type.unit.as_str();
                let qkind = field.semantic_type.quantity_kind.as_str();
                suggestions.push(CatalogSuggestion {
                    label: qualified,
                    kind: SuggestionKind::Field,
                    layer: Some(layer_label.to_owned()),
                    detail: format!("{qkind} ({unit})"),
                });
            }
        }
    }

    suggestions.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.kind.cmp(&b.kind)));
    suggestions
}

fn obligation_to_diagnostic(ob: &Obligation) -> SemanticDiagnostic {
    let severity = match ob.status {
        ObligationStatus::Rejected => DiagnosticSeverity::Error,
        ObligationStatus::RequiresEvidence | ObligationStatus::Established => {
            DiagnosticSeverity::Warning
        }
    };
    let code = match &ob.kind {
        ObligationKind::StaticRejection { .. } => "SEMANTIC_REJECTED".to_owned(),
        ObligationKind::Disjointness { .. } => "DISJOINTNESS_EVIDENCE_REQUIRED".to_owned(),
    };
    SemanticDiagnostic {
        code,
        severity,
        message: ob.reason.clone(),
    }
}
