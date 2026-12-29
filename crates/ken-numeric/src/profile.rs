//! Profile identity digests and v1 statistic capability gating (`N03`).
//!
//! Profile identity commits to the normative algorithm/version and canonical
//! wire representation, never crate version alone. Changing the selected profile
//! changes derivation identity. Unratified statistics fail closed.

use ken_canon::{CanonError, domain_digest_hex};
use serde_json::json;
use thiserror::Error;

use crate::{BINARY64_FINITE_PROFILE_ID, EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};

/// Domain separator for canonical numeric profile identity digests.
pub const NUMERIC_PROFILE_DOMAIN: &str = "ken.numeric-profile/v1";

/// Domain separator for derivation identity binding inputs (non-circular, excludes result).
const DERIVATION_INPUT_DOMAIN: &str = "ken.derivation-input/v1";

/// Ratified v1 numeric profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NumericProfile {
    /// Arbitrary-precision signed integers and reduced rationals (`bunny.exact/v1`).
    ExactV1,
    /// Finite IEEE-754 binary64 with canonical left-to-right order (`ken.binary64.finite/v1`).
    Binary64FiniteV1,
}

impl NumericProfile {
    /// Returns the stable identifier string for this profile.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::ExactV1 => EXACT_PROFILE_ID,
            Self::Binary64FiniteV1 => KEN_BINARY64_PROFILE_ID,
        }
    }
}

/// Statistical operations recognized by the capability gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatisticOp {
    /// Additive sum.
    Sum,
    /// Row or non-null value count.
    Count,
    /// Arithmetic mean.
    Avg,
    /// Minimum.
    Min,
    /// Maximum.
    Max,
    /// Exact median.
    Median,
    /// Correlation (unratified in v1).
    Correlation,
    /// Linear or nonlinear regression (unratified in v1).
    Regression,
    /// Non-negative least squares (unratified in v1).
    Nnls,
    /// Arbitrary quantiles (unratified in v1).
    Quantile,
    /// Approximate sketches such as HLL/t-digest (unratified in v1).
    Sketch,
}

impl StatisticOp {
    /// Returns the stable name of the operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sum => "SUM",
            Self::Count => "COUNT",
            Self::Avg => "AVG",
            Self::Min => "MIN",
            Self::Max => "MAX",
            Self::Median => "MEDIAN",
            Self::Correlation => "CORRELATION",
            Self::Regression => "REGRESSION",
            Self::Nnls => "NNLS",
            Self::Quantile => "QUANTILE",
            Self::Sketch => "SKETCH",
        }
    }
}

/// Errors returned by profile identity and capability checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// Canonical hashing failed.
    #[error("canonical profile encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Requested statistic lacks a ratified v1 algorithm and determinism contract.
    #[error(
        "unsupported v1 statistic {op}: requires separately ratified algorithm and tie-breaking contract"
    )]
    UnsupportedStatistic {
        /// Rejected operation name.
        op: &'static str,
    },
}

/// Computes the canonical SHA-256 digest of a ratified [`NumericProfile`].
///
/// Commits to the normative algorithm/version and canonical representation, not crate version.
///
/// # Errors
///
/// Returns [`ProfileError::Canon`] if JCS framing fails.
pub fn profile_digest_hex(profile: NumericProfile) -> Result<String, ProfileError> {
    let spec = match profile {
        NumericProfile::ExactV1 => json!({
            "profile": EXACT_PROFILE_ID,
            "kind": "exact",
            "integer": "ken.int/v1",
            "rational": "ken.rational/v1",
            "zeroNormalized": true,
            "divisionByZero": "error",
            "avgAndEvenMedian": "rational"
        }),
        NumericProfile::Binary64FiniteV1 => json!({
            "profile": KEN_BINARY64_PROFILE_ID,
            "baseProfile": BINARY64_FINITE_PROFILE_ID,
            "kind": "ieee754-binary64-finite",
            "rounding": "round-nearest-ties-to-even",
            "implicitFma": false,
            "nonfinite": "reject",
            "negativeZero": "normalize-positive",
            "reductionOrder": "canonical-left-to-right"
        }),
    };
    Ok(domain_digest_hex(NUMERIC_PROFILE_DOMAIN, &spec)?)
}

/// Binds a derivation's non-circular input identity to the selected numeric profile digest.
///
/// Changing `profile` always changes the returned digest even when query, cut, and catalog
/// remain identical.
///
/// # Errors
///
/// Returns [`ProfileError::Canon`] if JCS framing fails.
pub fn bind_derivation_identity(
    query_ir_digest: &str,
    cut_digest: &str,
    catalog_digest: &str,
    profile: NumericProfile,
) -> Result<String, ProfileError> {
    let profile_digest = profile_digest_hex(profile)?;
    let payload = json!({
        "catalogDigest": catalog_digest,
        "cutDigest": cut_digest,
        "numericProfileDigest": profile_digest,
        "numericProfileId": profile.id(),
        "queryIrDigest": query_ir_digest
    });
    Ok(domain_digest_hex(DERIVATION_INPUT_DOMAIN, &payload)?)
}

/// Enforces that `op` is a ratified v1 statistic.
///
/// # Errors
///
/// Returns [`ProfileError::UnsupportedStatistic`] for correlation, regression,
/// NNLS, quantiles, and sketches.
pub const fn require_supported_statistic(op: StatisticOp) -> Result<(), ProfileError> {
    match op {
        StatisticOp::Sum
        | StatisticOp::Count
        | StatisticOp::Avg
        | StatisticOp::Min
        | StatisticOp::Max
        | StatisticOp::Median => Ok(()),
        StatisticOp::Correlation
        | StatisticOp::Regression
        | StatisticOp::Nnls
        | StatisticOp::Quantile
        | StatisticOp::Sketch => Err(ProfileError::UnsupportedStatistic { op: op.name() }),
    }
}
