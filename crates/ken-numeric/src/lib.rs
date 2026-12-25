//! Numerical profile adapters and enforcement for KEN.
//!
//! Integrates published Bunny crates from crates.io (no sibling path/git deps).
//! Currently implements `G2A-1` (`N02`): finite IEEE-754 binary64 backed by
//! `bunny-num` (`bunny.binary64.finite/v1`).

#![forbid(unsafe_code)]

pub mod binary64;

pub use binary64::{
    BackendCapabilities, Binary64Error, KEN_BINARY64_PROFILE_ID, add, div, from_f64_normalized,
    mul, normalize_zero, parse_literal, require_strict_backend, sub, sum_canonical,
};
pub use bunny_num::{
    BINARY64_FINITE_PROFILE_ID, Binary64Finite, ConversionError, ConversionOutcome,
    ConversionPolicy,
};
