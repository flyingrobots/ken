//! Finite IEEE-754 binary64 semantics (`N02`) over `bunny_num::Binary64Finite`.
//!
//! Guarantees:
//! - Lossless decimal literal parsing via `bunny-num` (`bunny.binary64.finite/v1`).
//! - Explicit canonical left-to-right traversal (no parallel reduction).
//! - Round-to-nearest ties-to-even (standard IEEE-754 scalar ops).
//! - No implicit fused multiply-add (separate `mul` and `add` steps).
//! - Nonfinite intermediate/result values (`NaN`, `±Infinity`) rejected.
//! - Negative zero (`-0.0`) normalized to positive zero (`+0.0`).
//! - Backends unable to guarantee required order or non-FMA execution are refused.

use bunny_num::{Binary64Finite, ConversionError, ConversionOutcome, ConversionPolicy};
use thiserror::Error;

/// KEN wrapper profile identifier binding `bunny.binary64.finite/v1` with `-0.0` normalization.
pub const KEN_BINARY64_PROFILE_ID: &str = "ken.binary64.finite/v1";

/// Capabilities advertised by an execution backend for `N02` compliance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// Backend preserves exact declared operation traversal order.
    pub preserves_operation_order: bool,
    /// Backend disables implicit fused multiply-add contractions.
    pub disables_implicit_fma: bool,
    /// Backend uses IEEE-754 round-to-nearest ties-to-even.
    pub round_nearest_ties_even: bool,
}

/// Errors produced by `ken-numeric` finite binary64 operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Binary64Error {
    /// Literal parsing or conversion refused by `bunny-num`.
    #[error("literal conversion failed: {0}")]
    Conversion(#[from] ConversionError),
    /// Intermediate or final value was nonfinite (`NaN` or `±Infinity`).
    #[error("nonfinite binary64 result in {op}")]
    NonFinite {
        /// Operation name that produced a nonfinite result.
        op: &'static str,
    },
    /// Execution backend cannot uphold `N02` invariants.
    #[error("backend refused for {KEN_BINARY64_PROFILE_ID}: {reason}")]
    BackendRefused {
        /// Missing guarantee.
        reason: &'static str,
    },
}

/// Verifies that a backend satisfies all `N02` execution guarantees.
///
/// # Errors
///
/// Returns [`Binary64Error::BackendRefused`] if any required guarantee is false.
pub const fn require_strict_backend(caps: BackendCapabilities) -> Result<(), Binary64Error> {
    if !caps.preserves_operation_order {
        return Err(Binary64Error::BackendRefused {
            reason: "backend may reorder operations (parallel/reassociated reduction forbidden)",
        });
    }
    if !caps.disables_implicit_fma {
        return Err(Binary64Error::BackendRefused {
            reason: "backend allows implicit fused multiply-add",
        });
    }
    if !caps.round_nearest_ties_even {
        return Err(Binary64Error::BackendRefused {
            reason: "backend does not guarantee round-to-nearest ties-to-even",
        });
    }
    Ok(())
}

/// Normalizes `-0.0` to `+0.0`, leaving all other finite values unchanged.
#[must_use]
pub const fn normalize_zero(value: Binary64Finite) -> Binary64Finite {
    if value.is_zero() {
        Binary64Finite::POSITIVE_ZERO
    } else {
        value
    }
}

/// Converts a native `f64` into a normalized finite [`Binary64Finite`].
///
/// # Errors
///
/// Returns [`Binary64Error::NonFinite`] for `NaN`, `+Infinity`, and `-Infinity`.
pub const fn from_f64_normalized(
    value: f64,
    op: &'static str,
) -> Result<Binary64Finite, Binary64Error> {
    match Binary64Finite::try_from_f64(value) {
        Some(finite) => Ok(normalize_zero(finite)),
        None => Err(Binary64Error::NonFinite { op }),
    }
}

/// Parses a decimal literal using `bunny-num` under `policy` and normalizes `-0.0` to `+0.0`.
///
/// # Errors
///
/// Returns [`Binary64Error::Conversion`] if `bunny-num` rejects the literal.
pub fn parse_literal(
    raw: &str,
    policy: ConversionPolicy,
) -> Result<ConversionOutcome<Binary64Finite>, Binary64Error> {
    let outcome = Binary64Finite::parse_str(raw, policy)?;
    Ok(match outcome {
        ConversionOutcome::Exact(v) => ConversionOutcome::Exact(normalize_zero(v)),
        ConversionOutcome::Rounded(v) => ConversionOutcome::Rounded(normalize_zero(v)),
    })
}

/// Finite binary64 addition with `-0.0` normalization.
///
/// # Errors
///
/// Returns [`Binary64Error::NonFinite`] on overflow or invalid operands.
pub const fn add(
    lhs: Binary64Finite,
    rhs: Binary64Finite,
) -> Result<Binary64Finite, Binary64Error> {
    from_f64_normalized(lhs.to_f64() + rhs.to_f64(), "add")
}

/// Finite binary64 subtraction with `-0.0` normalization.
///
/// # Errors
///
/// Returns [`Binary64Error::NonFinite`] on overflow or invalid operands.
pub const fn sub(
    lhs: Binary64Finite,
    rhs: Binary64Finite,
) -> Result<Binary64Finite, Binary64Error> {
    from_f64_normalized(lhs.to_f64() - rhs.to_f64(), "sub")
}

/// Finite binary64 multiplication with `-0.0` normalization.
///
/// # Errors
///
/// Returns [`Binary64Error::NonFinite`] on overflow or invalid operands.
pub const fn mul(
    lhs: Binary64Finite,
    rhs: Binary64Finite,
) -> Result<Binary64Finite, Binary64Error> {
    from_f64_normalized(lhs.to_f64() * rhs.to_f64(), "mul")
}

/// Finite binary64 division with `-0.0` normalization.
///
/// # Errors
///
/// Returns [`Binary64Error::NonFinite`] on division by zero, overflow, or invalid operands.
pub const fn div(
    lhs: Binary64Finite,
    rhs: Binary64Finite,
) -> Result<Binary64Finite, Binary64Error> {
    from_f64_normalized(lhs.to_f64() / rhs.to_f64(), "div")
}

/// Sums a slice in explicit canonical left-to-right order, rejecting nonfinite intermediates.
///
/// # Errors
///
/// Returns [`Binary64Error::NonFinite`] if any intermediate or final sum overflows.
pub fn sum_canonical(values: &[Binary64Finite]) -> Result<Binary64Finite, Binary64Error> {
    let mut acc = Binary64Finite::POSITIVE_ZERO;
    for &value in values {
        acc = add(acc, value)?;
    }
    Ok(normalize_zero(acc))
}
