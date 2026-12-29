//! Typed error boundary for trust snapshots, UTC timestamps, catalog pair bindings,
//! and offline verifier configuration (`F05`: `EF04`).

use ken_canon::CanonError;
use thiserror::Error;

use crate::evidence::EvidenceError;

/// Errors returned when decoding, validating, or constructing trust snapshot and
/// verifier configuration artifacts.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TrustError {
    /// Canonical JCS or strict JSON decoding failed.
    #[error("canonical trust encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Underlying RFC 10 evidence record validation failed.
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    /// JSON deserialization failed (unknown fields, missing fields, or invalid enum variants).
    #[error("invalid trust snapshot shape: {0}")]
    InvalidShape(String),
    /// Record `format` tag did not match the expected trust domain.
    #[error("unsupported trust format {found:?}; expected {expected:?}")]
    UnsupportedFormat {
        /// Observed format string.
        found: String,
        /// Expected format string.
        expected: &'static str,
    },
    /// Timestamp was not a valid canonical ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    #[error("invalid utc timestamp at {context}: {value:?}")]
    InvalidTimestamp {
        /// Field path containing the invalid timestamp.
        context: String,
        /// Observed invalid string.
        value: String,
    },
    /// Validity window had `validFrom >= validUntil`.
    #[error(
        "invalid validity window at {context}: validFrom {valid_from:?} must precede validUntil {valid_until:?}"
    )]
    InvalidValidityWindow {
        /// Field path of the validity window.
        context: String,
        /// Lower inclusive bound.
        valid_from: String,
        /// Upper exclusive bound.
        valid_until: String,
    },
    /// Required identifier was empty, whitespace-only, or contained NUL.
    #[error("identifier at {context} must not be empty")]
    EmptyIdentifier {
        /// Field path of the invalid identifier.
        context: String,
    },
    /// Digest string was not a lowercase 64-character hexadecimal SHA-256 value.
    #[error("invalid sha-256 hex digest at {context}: {value:?}")]
    InvalidDigestHex {
        /// Field path containing the invalid digest.
        context: String,
        /// Observed invalid value.
        value: String,
    },
    /// Duplicate identifier appeared in a trust named set.
    #[error("duplicate {kind} {id:?} in {context}")]
    DuplicateId {
        /// Category of duplicate identifier.
        kind: &'static str,
        /// Duplicated identifier value.
        id: String,
        /// Enclosing field path.
        context: String,
    },
    /// Claimed self-digest disagreed with the recomputed canonical digest.
    #[error("self-digest mismatch at {context}: claimed {claimed:?}, expected {expected:?}")]
    SelfDigestMismatch {
        /// Field path carrying the claimed digest.
        context: String,
        /// Claimed digest value.
        claimed: String,
        /// Expected canonical digest value.
        expected: String,
    },
    /// Required deny-by-default authority scope set was empty.
    #[error("authority scope set at {context} must not be empty")]
    EmptyScopeSet {
        /// Field path of the empty scope set.
        context: String,
    },
    /// An authority permitting `Attested` claims did not pin any signing keys.
    #[error("attested authority {issuer_id:?} must pin at least one verification key")]
    MissingPinnedKeys {
        /// Issuer identifier lacking pinned keys.
        issuer_id: String,
    },
    /// Input exceeded a pinned pre-allocation or cardinality bound.
    #[error("trust limit {limit} exceeded at {context}: observed {observed}, max {max}")]
    LimitExceeded {
        /// Limit name.
        limit: &'static str,
        /// Path that violated the limit.
        context: String,
        /// Observed size or count.
        observed: usize,
        /// Maximum allowed value.
        max: usize,
    },
}
