//! Typed errors for versioned `ken.join-receipt/v1` encoding, emission, and verification (`V06`).

use thiserror::Error;

/// Typed errors returned by `ken.join-receipt/v1` codec, emitter, verifier, and comparator (`V06`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JoinReceiptError {
    /// Receipt wire version is unsupported (for example, a v1 `ken.derivation-receipt/v1` receipt).
    #[error("unsupported join receipt version {found:?}; expected {expected:?}")]
    UnsupportedVersion {
        /// Version tag observed on the receipt.
        found: String,
        /// Expected version tag (`ken.join-receipt/v1`).
        expected: &'static str,
    },
    /// Strict G0 JSON decoding or canonical JCS framing failed.
    #[error("join receipt canonical codec failure: {detail}")]
    Codec {
        /// Diagnostic detail.
        detail: String,
    },
    /// A structural, digest format, sorting, uniqueness, profile, or domain invariant failed.
    #[error("invalid join receipt field {field}: {reason}")]
    StructuralViolation {
        /// Dotted field path that violated an invariant.
        field: String,
        /// Human-readable cause.
        reason: String,
    },
    /// Rebuilt membership, coverage, witness, or absence evidence contradicted the receipt.
    #[error("join receipt evidence mismatch on {field}: {reason}")]
    EvidenceMismatch {
        /// Dotted field path or evidence surface that disagreed.
        field: String,
        /// Human-readable cause.
        reason: String,
    },
    /// Recomputed `resultDigest`, `lineageDigest`, or `receiptDigest` disagreed with the receipt.
    #[error("join receipt {digest_kind} mismatch: expected {expected}, found {found}")]
    DigestMismatch {
        /// Digest name (`"resultDigest"`, `"lineageDigest"`, or `"receiptDigest"`).
        digest_kind: &'static str,
        /// Independently recomputed lowercase 64-hex SHA-256 digest.
        expected: String,
        /// Digest recorded on the receipt.
        found: String,
    },
    /// Emission inputs disagreed with each other before receipt sealing.
    #[error("join receipt emission mismatch: {detail}")]
    EmissionMismatch {
        /// Human-readable cause.
        detail: String,
    },
}

impl JoinReceiptError {
    /// Returns the stable machine-readable error code for this refusal or failure.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion { .. } => "UNSUPPORTED_VERSION",
            Self::Codec { .. } => "CODEC_ERROR",
            Self::StructuralViolation { .. } => "STRUCTURAL_VIOLATION",
            Self::EvidenceMismatch { .. } => "EVIDENCE_MISMATCH",
            Self::DigestMismatch { .. } => "DIGEST_MISMATCH",
            Self::EmissionMismatch { .. } => "EMISSION_MISMATCH",
        }
    }
}
