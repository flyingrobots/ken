//! Numerical profile adapters and enforcement for KEN.
//!
//! Integrates published Bunny crates from crates.io (no sibling path/git deps).
//! - `G2A-1` (`N02`): finite IEEE-754 binary64 backed by `bunny-num` (`bunny.binary64.finite/v1`).
//! - `G2A-2` (`N01`): budgeted arbitrary-precision integer and reduced rational arithmetic (`bunny.exact/v1`).
//! - `G2A-3` (`N03`): versioned profile identity digests and unsupported statistic refusal.
//!
//! # Examples
//!
//! ```
//! use ken_numeric::{ExactBigInt, ExactBudget, ExactTracker};
//!
//! let mut tracker = ExactTracker::new(ExactBudget::default());
//! let a = ExactBigInt::parse_str("9007199254740993", &mut tracker)?;
//! let b = ExactBigInt::parse_str("2", &mut tracker)?;
//! let sum = a.add(&b, &mut tracker)?;
//! assert_eq!(sum.to_canonical_string(), "9007199254740995");
//! # Ok::<(), ken_numeric::ExactError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod binary64;
pub mod exact;
pub mod profile;

pub use binary64::{
    BackendCapabilities, Binary64Error, KEN_BINARY64_PROFILE_ID, add, div, from_f64_normalized,
    mul, normalize_zero, parse_literal, require_strict_backend, sub, sum_canonical,
};
pub use bunny_num::{
    BINARY64_FINITE_PROFILE_ID, Binary64Finite, ConversionError, ConversionOutcome,
    ConversionPolicy,
};
pub use exact::{
    EXACT_PROFILE_ID, ExactBigInt, ExactBigRational, ExactBudget, ExactError, ExactTracker,
    avg_ints, even_median_ints,
};
pub use profile::{
    NUMERIC_PROFILE_DOMAIN, NumericProfile, ProfileError, StatisticOp, bind_derivation_identity,
    profile_digest_hex, require_supported_statistic,
};
