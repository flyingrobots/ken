//! Canonical primitives for KEN (`G1`: `G01`–`G06`, `I03`).
//!
//! Provides:
//! - Strict JSON decoding rejecting duplicate object keys, invalid UTF-8,
//!   control NUL characters, non-canonical/float tokens where forbidden, and
//!   unsafe untagged integers outside IEEE-754 safe range (`±(2^53 - 1)`).
//! - RFC 8785 JSON Canonicalization Scheme (JCS) serialization with UTF-16
//!   code-unit object-key sorting and no Unicode normalization.
//! - Domain-separated SHA-256 framing:
//!   `SHA256(UTF8(domain) || 0x00 || JCS(payload))`.
//! - Tagged exact integer and reduced rational canonical wire encoding.

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod decode;
pub mod error;
pub mod exact;
pub mod jcs;

pub use decode::{MAX_SAFE_INT, MIN_SAFE_INT, decode_strict_json};
pub use error::CanonError;
pub use exact::{
    EXACT_INT_TAG, EXACT_RATIONAL_TAG, ExactInt, ExactRational, decode_exact_int,
    decode_exact_rational, encode_exact_int, encode_exact_rational,
};
pub use jcs::{canonicalize_value_jcs, domain_digest_hex, domain_framed_bytes};
