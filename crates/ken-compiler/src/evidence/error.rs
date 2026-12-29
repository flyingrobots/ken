//! Typed error boundary for RFC 10 evidence record decoding, validation, and canonicalization.

use ken_canon::CanonError;
use thiserror::Error;

/// Errors produced when decoding, validating, or canonicalizing RFC 10 evidence records.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    /// Strict JSON decoding or canonical JCS framing failed.
    #[error("canonical evidence encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// JSON deserialization failed (including unknown fields, invalid enums, or missing fields).
    #[error("invalid evidence record shape: {0}")]
    InvalidShape(String),
    /// Input exceeded a pinned pre-allocation or validation limit.
    #[error("evidence limit {limit} exceeded at {context}: observed {observed}, max {max}")]
    LimitExceeded {
        /// Limit name (camelCase matching schema documentation).
        limit: &'static str,
        /// Path or record field that violated the limit.
        context: String,
        /// Observed size, count, depth, or work units.
        observed: usize,
        /// Maximum permitted value.
        max: usize,
    },
    /// Record `format` tag did not match the expected RFC 10 domain.
    #[error("unsupported evidence format {found:?}; expected {expected:?}")]
    UnsupportedFormat {
        /// Format tag found in the document.
        found: String,
        /// Expected format tag for this record type.
        expected: &'static str,
    },
    /// Required identifier was empty, whitespace-only, or contained NUL.
    #[error("identifier at {context} must not be empty")]
    EmptyIdentifier {
        /// Field path describing the invalid identifier.
        context: String,
    },
    /// Digest string was not a lowercase 64-character hexadecimal SHA-256 value.
    #[error("invalid sha-256 hex digest at {context}: {value:?}")]
    InvalidDigestHex {
        /// Field path containing the invalid digest.
        context: String,
        /// Observed invalid digest value.
        value: String,
    },
    /// Currency code was not a 3-letter uppercase ASCII ISO-4217 code.
    #[error("invalid currency code {currency:?} at {context}")]
    InvalidCurrency {
        /// Field path containing the invalid currency code.
        context: String,
        /// Observed currency string.
        currency: String,
    },
    /// Numeric profile identifier is not a ratified KEN profile.
    #[error("unsupported numeric profile {found:?} at {context}")]
    UnsupportedNumericProfile {
        /// Field path containing the unsupported profile.
        context: String,
        /// Observed profile identifier.
        found: String,
    },
    /// Duplicate identifier or member appeared in a set or unique sequence.
    #[error("duplicate {kind} {id:?} in {context}")]
    DuplicateId {
        /// Category of duplicate element.
        kind: &'static str,
        /// Duplicated identifier or canonical member.
        id: String,
        /// Enclosing field path.
        context: String,
    },
    /// Cross-field reference named a requirement or segment that does not exist.
    #[error("unknown {kind} reference {reference:?} in {context}")]
    UnknownReference {
        /// Target kind (`requirement` or `segment`).
        kind: &'static str,
        /// Missing referenced identifier.
        reference: String,
        /// Enclosing field path.
        context: String,
    },
    /// Record carried a self-digest or requirement ID that disagreed with its canonical content.
    #[error("self-digest mismatch at {context}: claimed {claimed:?}, expected {expected:?}")]
    SelfDigestMismatch {
        /// Field path carrying the mismatched digest.
        context: String,
        /// Digest claimed on the wire.
        claimed: String,
        /// Digest recomputed from canonical content.
        expected: String,
    },
    /// Population domain or interval definition was contradictory or malformed.
    #[error("invalid population domain at {context}: {reason}")]
    InvalidDomain {
        /// Field path of the domain.
        context: String,
        /// Explanation of the domain violation.
        reason: &'static str,
    },
    /// Scalar value violated safe integer, finite float, or schema type/nullability rules.
    #[error("invalid value at {context}: {reason}")]
    InvalidValue {
        /// Field path of the invalid value.
        context: String,
        /// Explanation of why the value was rejected.
        reason: String,
    },
    /// Observed row width did not match the declared output schema column count.
    #[error("observed row {row_index} has {found} values; schema declares {expected}")]
    InvalidRowArity {
        /// Zero-based index of the offending row.
        row_index: usize,
        /// Number of values in the row.
        found: usize,
        /// Number of columns in `schema`.
        expected: usize,
    },
    /// Observed row multiplicity was zero or exceeded `MAX_SAFE_INT`.
    #[error("invalid row multiplicity {multiplicity} at row {row_index}")]
    InvalidMultiplicity {
        /// Zero-based index of the offending row.
        row_index: usize,
        /// Invalid multiplicity value.
        multiplicity: u64,
    },
    /// Coverage decision status conflicted with `selectedAlternativeId` or obligation states.
    #[error("inconsistent coverage decision: {reason}")]
    InconsistentDecision {
        /// Explanation of the inconsistency.
        reason: &'static str,
    },
    /// Coverage claim asserted local reconstruction or attestation without required evidence.
    #[error("unestablished coverage claim {claim_id:?}: {reason}")]
    UnestablishedClaim {
        /// Identifier of the offending claim.
        claim_id: String,
        /// Explanation of why the claim cannot be admitted structurally.
        reason: &'static str,
    },
}
