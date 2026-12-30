//! Typed errors for counterfactual branch attribution, encoding, and verification (`RFC 13 §3`, `T04`).

use ken_canon::CanonError;
use ken_exec::ExecError;
use ken_history::OverlayError;
use thiserror::Error;

use crate::diff::DeltaError;

/// Fail-closed error returned when encoding, attributing, or verifying
/// `ken.scenario/v1`, `ken.branch-trace/v1`, `ken.branch-lineage/v1`,
/// `ken.branch-delta/v1`, or `ken.branch-receipt/v1` commitments.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum BranchReceiptError {
    /// Wire version tag did not match the expected contract version.
    #[error("unsupported {domain} version {found:?}; expected {expected:?}")]
    UnsupportedVersion {
        /// Contract domain being checked.
        domain: &'static str,
        /// Observed wire version string.
        found: String,
        /// Required wire version string.
        expected: &'static str,
    },

    /// A required field failed structural, format, ordering, uniqueness, or nullability validation.
    #[error("structural violation on `{field}`: {reason}")]
    StructuralViolation {
        /// Failing field path.
        field: String,
        /// Actionable explanation of the violated invariant.
        reason: String,
    },

    /// A bound commitment disagreed with an independently verified input or execution artifact.
    #[error("branch binding mismatch on `{field}`: expected {expected:?}, observed {observed:?}")]
    BindingMismatch {
        /// Mismatched semantic field.
        field: &'static str,
        /// Independently computed or expected value.
        expected: String,
        /// Value observed on the branch receipt or artifact.
        observed: String,
    },

    /// An identity cycle or self-reference was detected (for example an explanation
    /// referencing its own branch receipt or a scenario masquerading as a provider cut).
    #[error("identity cycle detected on `{field}`: {reason}")]
    CycleDetected {
        /// Field involved in the cycle.
        field: &'static str,
        /// Specific cycle violation.
        reason: String,
    },

    /// F08 operation admission token did not authorize `SourceRehearsal` for this scenario.
    #[error("operation admission token rejected: {detail}")]
    OperationTokenRejected {
        /// Actionable token verification failure detail.
        detail: String,
    },

    /// Observed baseline receipt failed independent verification against baseline rows.
    #[error("baseline derivation receipt invalid: {detail}")]
    BaselineReceiptInvalid {
        /// Underlying baseline verification detail.
        detail: String,
    },

    /// Computed canonical digest disagreed with the expected digest for a domain.
    #[error("digest mismatch for `{domain}`: expected {expected:?}, computed {computed:?}")]
    DigestMismatch {
        /// Contract domain whose digest failed comparison.
        domain: &'static str,
        /// Expected digest value.
        expected: String,
        /// Independently computed digest value.
        computed: String,
    },

    /// Strict JSON decoding or canonical serialization failed.
    #[error("branch receipt codec error: {detail}")]
    Codec {
        /// Underlying codec detail.
        detail: String,
    },

    /// Underlying `ken-delta` reconciliation or diff error.
    #[error(transparent)]
    Delta(#[from] DeltaError),

    /// Underlying `ken-exec` canonical result or receipt error.
    #[error(transparent)]
    Exec(#[from] ExecError),

    /// Underlying `ken-canon` G0 framing error.
    #[error(transparent)]
    Canon(#[from] CanonError),

    /// Underlying `ken-history` overlay digest or sequence validation error.
    #[error(transparent)]
    Overlay(#[from] OverlayError),
}
