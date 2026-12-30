//! Typed errors for bounded v2 anti-join evaluation (`RFC-11` §J06; `V05`).

use ken_compiler::{
    ConsumerDiagnostic, DiagnosticDisclosurePolicy, JoinDispatchError, JoinKeyTuple, JoinKind,
    JoinSide,
};
use thiserror::Error;

use crate::exec::ExecError;

/// Typed fail-closed errors returned by [`crate::execute_anti_join`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AntiJoinError {
    /// Cooperative cancellation interrupted pre-scan checks, scanning, or evaluation.
    #[error("anti-join execution cancelled")]
    Cancelled,
    /// Query plan or admitted context was not an `anti` join (refused with zero scans).
    #[error("anti-join evaluator only accepts anti joins, found {found:?}")]
    UnsupportedJoinKind {
        /// Join kind found on the plan.
        found: JoinKind,
    },
    /// Admitted join context contained unestablished obligations (refused with zero scans).
    #[error("anti-join execution refused: admitted context has unestablished obligations")]
    UnestablishedObligations,
    /// Pre-scan dispatch revalidation failed (cut, policy, audience, scope, predicate, window, plan).
    #[error("anti-join dispatch refused: {0}")]
    Dispatch(#[from] JoinDispatchError),
    /// Presented match witness failed validation or disagreed with admitted digest/bindings.
    #[error("anti-join absence witness verification failed: {reason}")]
    TamperedAbsenceWitness {
        /// Diagnostic detail explaining the witness mismatch.
        reason: String,
    },
    /// A non-null left key lacked an established zero-match witness entry.
    #[error("missing verified absence witness for demanded key {key:?}")]
    MissingKeyAbsenceWitness {
        /// Demanded key lacking verified zero-match evidence.
        key: JoinKeyTuple,
    },
    /// A join key column was absent/redacted from a row (unavailable evidence is never SQL NULL).
    #[error("withheld or missing {side} join key column {relation}.{field_id} at row {row_index}")]
    WithheldKeyField {
        /// Join side (`left` or `right`).
        side: JoinSide,
        /// Silver relation name.
        relation: String,
        /// Missing key field identifier.
        field_id: String,
        /// Zero-based row index in the scanned input.
        row_index: usize,
    },
    /// A declared left Silver grain column was absent or SQL `NULL`.
    #[error("invalid left grain column {relation}.{field_id} at row {row_index}: {reason}")]
    InvalidLeftGrain {
        /// Left Silver relation name.
        relation: String,
        /// Grain field identifier.
        field_id: String,
        /// Zero-based row index.
        row_index: usize,
        /// Reason the grain component failed validation.
        reason: &'static str,
    },
    /// A declared right Silver target key/grain column was SQL `NULL` in a forward `MANY_TO_ONE` anti-join.
    #[error("invalid right grain column {relation}.{field_id} at row {row_index}: {reason}")]
    InvalidRightGrain {
        /// Right Silver relation name.
        relation: String,
        /// Grain/key field identifier(s).
        field_id: String,
        /// Zero-based row index.
        row_index: usize,
        /// Reason the grain component failed validation.
        reason: &'static str,
    },
    /// Two left Silver rows shared the exact same grain tuple.
    #[error("duplicate left grain {grain_key:?} in Silver relation {relation:?}")]
    DuplicateLeftGrain {
        /// Left Silver relation name.
        relation: String,
        /// Canonical rendering of the duplicated grain.
        grain_key: String,
    },
    /// Forward `MANY_TO_ONE` anti-join encountered a right key with multiplicity `>= 2`.
    #[error(
        "forward anti-join multiplicity violation for key {key:?}: observed {observed_multiplicity} right matches (max 1)"
    )]
    ForwardMultiplicityViolation {
        /// Violating join key tuple.
        key: JoinKeyTuple,
        /// Observed qualifying right match count (`>= 2`).
        observed_multiplicity: u64,
    },
    /// Runtime scanned Silver relation content disagreed with the verified witness digest.
    #[error(
        "runtime {side} content digest mismatch on {relation:?}: expected {expected_digest}, observed {observed_digest}"
    )]
    RuntimeContentMismatch {
        /// Join side (`left` or `right`).
        side: JoinSide,
        /// Silver relation name.
        relation: String,
        /// Canonical `ken.segment-rows/v1` digest committed by the verified witness.
        expected_digest: String,
        /// Canonical `ken.segment-rows/v1` digest computed over runtime scanned rows.
        observed_digest: String,
    },
    /// Runtime filtered left population or demanded key set disagreed with the admitted context.
    #[error("runtime left demand diverged from admitted context: {detail}")]
    RuntimeDemandMismatch {
        /// Diagnostic explanation of the divergence.
        detail: String,
    },
    /// Runtime right match count for a demanded key disagreed with the verified witness.
    #[error(
        "runtime right bag count mismatch for key {key:?}: expected {expected_count}, observed {observed_count}"
    )]
    RuntimeBagCountMismatch {
        /// Demanded key tuple whose right count drifted.
        key: JoinKeyTuple,
        /// Verified match count committed by the admitted witness.
        expected_count: u64,
        /// Runtime match count observed from the provider scan.
        observed_count: u64,
    },
    /// Runtime right bag canonical digest for a demanded key disagreed with the verified witness.
    #[error(
        "runtime right bag digest mismatch for key {key:?}: expected {expected_digest}, observed {observed_digest}"
    )]
    RuntimeBagDigestMismatch {
        /// Demanded key tuple whose right bag content drifted.
        key: JoinKeyTuple,
        /// Verified `ken.segment-rows/v1` digest committed by the witness.
        expected_digest: String,
        /// Runtime `ken.segment-rows/v1` digest observed from the provider scan.
        observed_digest: String,
    },
    /// Post-join expression attempted to access a right-side column after an anti-join.
    #[error("right-side field {field_id:?} is unavailable after an anti-join")]
    RightFieldUnavailableInAntiJoin {
        /// Disallowed right-side field identifier.
        field_id: String,
    },
    /// Explicit anti-join resource budget was exceeded (zero partial success).
    #[error("anti-join {limit} budget exceeded: observed {observed}, max {max}")]
    BudgetExceeded {
        /// Name of the exceeded resource cap.
        limit: &'static str,
        /// Observed count.
        observed: usize,
        /// Configured cap.
        max: usize,
    },
    /// Runtime scan multiplicity or boundary invariant was violated.
    #[error("anti-join runtime boundary divergence: {detail}")]
    RuntimeDivergence {
        /// Diagnostic detail.
        detail: String,
    },
    /// Underlying execution, expression, arithmetic, or canonical encoding error.
    #[error("anti-join execution error: {0}")]
    Exec(#[from] ExecError),
}

impl AntiJoinError {
    /// Returns the stable machine-readable error code for this refusal or failure.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedJoinKind { .. } => "UNSUPPORTED_JOIN_KIND",
            Self::UnestablishedObligations => "UNESTABLISHED_OBLIGATIONS",
            Self::Dispatch(_) => "DISPATCH_REFUSED",
            Self::TamperedAbsenceWitness { .. } => "TAMPERED_ABSENCE_WITNESS",
            Self::MissingKeyAbsenceWitness { .. } => "MISSING_KEY_ABSENCE_WITNESS",
            Self::WithheldKeyField { .. } => "WITHHELD_KEY_FIELD",
            Self::InvalidLeftGrain { .. } => "INVALID_LEFT_GRAIN",
            Self::InvalidRightGrain { .. } => "INVALID_RIGHT_GRAIN",
            Self::DuplicateLeftGrain { .. } => "DUPLICATE_LEFT_GRAIN",
            Self::ForwardMultiplicityViolation { .. } => "FORWARD_MULTIPLICITY_VIOLATION",
            Self::RuntimeContentMismatch { .. } => "RUNTIME_CONTENT_MISMATCH",
            Self::RuntimeDemandMismatch { .. } => "RUNTIME_DEMAND_MISMATCH",
            Self::RuntimeBagCountMismatch { .. } => "RUNTIME_BAG_COUNT_MISMATCH",
            Self::RuntimeBagDigestMismatch { .. } => "RUNTIME_BAG_DIGEST_MISMATCH",
            Self::RightFieldUnavailableInAntiJoin { .. } => "RIGHT_FIELD_UNAVAILABLE",
            Self::BudgetExceeded { .. } => "BUDGET_EXCEEDED",
            Self::RuntimeDivergence { .. } => "RUNTIME_DIVERGENCE",
            Self::Exec(_) => "EXEC_ERROR",
        }
    }

    /// Formats a consumer-facing diagnostic obeying [`DiagnosticDisclosurePolicy`].
    ///
    /// Under [`DiagnosticDisclosurePolicy::RedactedGeneric`], returns a generic
    /// unavailable diagnostic without revealing keys, counts, or witness details.
    #[must_use]
    pub fn consumer_diagnostic(&self, policy: DiagnosticDisclosurePolicy) -> ConsumerDiagnostic {
        match policy {
            DiagnosticDisclosurePolicy::RedactedGeneric => {
                ConsumerDiagnostic::redacted_unavailable()
            }
            DiagnosticDisclosurePolicy::FullInternal => {
                ConsumerDiagnostic::internal(self.error_code(), self.to_string())
            }
        }
    }
}
