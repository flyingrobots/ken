//! Error types for canonical decoding, JCS serialization, and exact wire values.

use thiserror::Error;

/// Errors returned by `ken-canon` operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CanonError {
    /// Input bytes were not valid UTF-8.
    #[error("invalid UTF-8 input: {detail}")]
    InvalidUtf8 {
        /// Parser detail.
        detail: String,
    },
    /// JSON syntax or nesting error.
    #[error("invalid JSON at {path}: {detail}")]
    InvalidJson {
        /// JSONPath-like location.
        path: String,
        /// Parser detail.
        detail: String,
    },
    /// Duplicate key detected in a JSON object.
    #[error("duplicate object key {key:?} at {path}")]
    DuplicateKey {
        /// Parent object path.
        path: String,
        /// Repeated key name.
        key: String,
    },
    /// String contained a disallowed character (for example NUL or lone surrogate).
    #[error("invalid string at {path}: {detail}")]
    InvalidString {
        /// Location path.
        path: String,
        /// Reason the string was rejected.
        detail: String,
    },
    /// Untagged integer fell outside IEEE-754 safe integer bounds.
    #[error("unsafe untagged integer {raw} at {path}; use tagged exact integer encoding")]
    UnsafeInteger {
        /// Parent path.
        path: String,
        /// Raw integer token.
        raw: String,
    },
    /// Nonfinite or unsupported numeric value encountered.
    #[error("unsupported number at {path}: {detail}")]
    InvalidNumber {
        /// Location path.
        path: String,
        /// Reason the number was rejected.
        detail: String,
    },
    /// Domain separator string was empty or contained NUL.
    #[error("invalid digest domain: {detail}")]
    InvalidDomain {
        /// Reason the domain was rejected.
        detail: String,
    },
    /// Tagged exact integer or rational object violated canonical wire rules.
    #[error("invalid exact value: {detail}")]
    InvalidExactValue {
        /// Reason the value was rejected.
        detail: String,
    },
}
