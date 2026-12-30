//! Operation-specific footprint variants, source-history role coverage, and independent
//! checked admission for value queries, `WHY`, `EXPLAIN DELTA`, and source rehearsal (`F08`: `EF07`).
//!
//! Each analytical operation derives its own canonical `ken.evidence-footprint/v1` record
//! binding ordered subjects, selectors, explanation versions, competing facts, and
//! source retraction targets, and is admitted independently so:
//! - Silver-only coverage can establish a value total while `WHY`, per-grain `EXPLAIN DELTA`,
//!   and counterfactual `SourceRehearsal` independently request additional evidence;
//! - Equal aggregate totals with different lineage still require verified coverage on both
//!   ordered subjects for per-grain comparison;
//! - Redacted source testimony is never silently treated as absent;
//! - A value-only success token (`OperationKind::Query` / [`crate::CheckedExecutionContext`])
//!   can never authorize `WHY`, `EXPLAIN DELTA`, or `SourceRehearsal`.

pub mod admit;
pub mod spec;

pub use admit::{
    AdmittedSubjectCoverageBinding, OPERATION_ADMISSION_TOKEN_DOMAIN, OperationAdmissionOutcome,
    OperationAdmissionRequest, OperationAdmissionToken, OperationCoverageMatrix,
    OperationEvidenceBundle, OperationMatrixEntry, OperationRefusalReason, SubjectEvidenceInput,
    admit_operation, evaluate_operation_matrix,
};
pub use spec::{
    DEFAULT_DELTA_EXPLANATION_VERSION, DEFAULT_SOURCE_REHEARSAL_VERSION,
    DEFAULT_WHY_EXPLANATION_VERSION, DELTA_COMPARISON_SPEC_DOMAIN, DeltaComparisonSpec,
    DeltaSubjectSlot, MAX_COMPETING_FACTS, MAX_RETRACTION_TARGETS, MAX_SELECTOR_FACT_IDS,
    MAX_SELECTOR_KEYS, MAX_SOURCE_ROLES_ENTRIES, NativeAssertionRef, OPERATION_BINDING_DOMAIN,
    OperationError, OperationFootprintAnalysis, OperationFootprintVariant,
    SOURCE_HISTORY_INVENTORY_DOMAIN, SOURCE_REHEARSAL_SPEC_DOMAIN, SourceHistoryInventory,
    SourceHistoryRole, SourceRehearsalSpec, SourceRetractionTarget, SourceRoleCoverageState,
    SourceRoleEntry, WHY_SELECTOR_DOMAIN, WhySelector, check_delta_subject_compatibility,
    derive_operation_footprint,
};
