//! Budgeted arbitrary-precision integer and reduced rational arithmetic (`bunny.exact/v1`, `N01`).
//!
//! Guarantees:
//! - Signed arbitrary-precision integers with canonical decimal representation (no `-0`, no leading zeros).
//! - Reduced rationals with strictly positive denominator (`gcd(|num|, den) == 1`).
//! - Exact comparisons and `add`, `sub`, `mul`, `div` without passing through IEEE-754 float.
//! - Division by zero is a typed error at primitive level.
//! - Explicit resource budgets for integer bit length, rational bit length, operation count,
//!   and retained exact values.

use std::cmp::Ordering;
use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{Signed, Zero};
use thiserror::Error;

/// Stable profile identifier for exact arbitrary-precision arithmetic.
pub const EXACT_PROFILE_ID: &str = "bunny.exact/v1";

/// Resource limits enforced across `bunny.exact/v1` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactBudget {
    /// Maximum allowed bit length of an exact integer magnitude.
    pub max_int_bits: u64,
    /// Maximum allowed bit length of either rational numerator or denominator magnitude.
    pub max_rational_bits: u64,
    /// Maximum allowed primitive arithmetic operations in one tracker scope.
    pub max_ops: u64,
    /// Maximum allowed retained exact values in one tracker scope.
    pub max_retained_values: u64,
}

impl Default for ExactBudget {
    fn default() -> Self {
        Self {
            max_int_bits: 4_096,
            max_rational_bits: 4_096,
            max_ops: 1_000_000,
            max_retained_values: 100_000,
        }
    }
}

/// Stateful budget tracker for a single query or computation scope.
#[derive(Debug, Clone)]
pub struct ExactTracker {
    budget: ExactBudget,
    ops: u64,
    retained: u64,
}

impl ExactTracker {
    /// Creates a new tracker enforcing `budget`.
    #[must_use]
    pub const fn new(budget: ExactBudget) -> Self {
        Self {
            budget,
            ops: 0,
            retained: 0,
        }
    }

    /// Returns the number of operations charged so far.
    #[must_use]
    pub const fn ops(&self) -> u64 {
        self.ops
    }

    /// Returns the number of retained exact values charged so far.
    #[must_use]
    pub const fn retained(&self) -> u64 {
        self.retained
    }

    /// Charges one primitive operation against the operation budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`] if `max_ops` would be exceeded.
    pub fn charge_op(&mut self) -> Result<(), ExactError> {
        let next = self.ops.saturating_add(1);
        if next > self.budget.max_ops {
            return Err(ExactError::BudgetExceeded {
                kind: "ops",
                limit: self.budget.max_ops,
                actual: next,
            });
        }
        self.ops = next;
        Ok(())
    }

    /// Charges one retained exact value against the retention budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`] if `max_retained_values` would be exceeded.
    pub fn charge_retained(&mut self) -> Result<(), ExactError> {
        let next = self.retained.saturating_add(1);
        if next > self.budget.max_retained_values {
            return Err(ExactError::BudgetExceeded {
                kind: "retained_values",
                limit: self.budget.max_retained_values,
                actual: next,
            });
        }
        self.retained = next;
        Ok(())
    }

    fn check_int_bits(&self, value: &BigInt) -> Result<(), ExactError> {
        let bits = value.bits();
        if bits > self.budget.max_int_bits {
            return Err(ExactError::BudgetExceeded {
                kind: "int_bits",
                limit: self.budget.max_int_bits,
                actual: bits,
            });
        }
        Ok(())
    }

    fn check_rational_bits(&self, num: &BigInt, den: &BigInt) -> Result<(), ExactError> {
        let bits = num.bits().max(den.bits());
        if bits > self.budget.max_rational_bits {
            return Err(ExactError::BudgetExceeded {
                kind: "rational_bits",
                limit: self.budget.max_rational_bits,
                actual: bits,
            });
        }
        Ok(())
    }
}

/// Errors produced by `bunny.exact/v1` operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ExactError {
    /// Numeric literal was malformed or unsupported in exact mode.
    #[error("invalid exact numeric literal {raw:?}: {reason}")]
    InvalidLiteral {
        /// Original token text.
        raw: String,
        /// Rejection reason.
        reason: &'static str,
    },
    /// Division or rational construction with zero denominator.
    #[error("division by zero in {EXACT_PROFILE_ID}")]
    DivisionByZero,
    /// Resource budget exceeded prior to committing result.
    #[error("exact budget exceeded for {kind}: limit {limit}, actual {actual}")]
    BudgetExceeded {
        /// Budget dimension (`int_bits`, `rational_bits`, `ops`, `retained_values`).
        kind: &'static str,
        /// Configured limit.
        limit: u64,
        /// Observed or required amount.
        actual: u64,
    },
}

/// Arbitrary-precision signed integer conforming to `bunny.exact/v1`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExactBigInt(BigInt);

impl ExactBigInt {
    /// Zero (`0`).
    #[must_use]
    pub fn zero() -> Self {
        Self(BigInt::zero())
    }

    /// Parses a strict signed base-10 integer literal (no whitespace, `+`, float, or exponent).
    ///
    /// Normalizes `-0` and leading zeros to canonical decimal form.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::InvalidLiteral`] on malformed tokens or
    /// [`ExactError::BudgetExceeded`] if bit length exceeds `tracker`.
    pub fn parse_str(raw: &str, tracker: &mut ExactTracker) -> Result<Self, ExactError> {
        let (is_negative, digits) = match raw.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, raw),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ExactError::InvalidLiteral {
                raw: raw.to_owned(),
                reason: "expected optional '-' followed by ASCII digits only",
            });
        }
        let significant = digits.trim_start_matches('0');
        if significant.is_empty() {
            return Ok(Self(BigInt::zero()));
        }
        // Any positive integer with `d >= 1` significant decimal digits satisfies
        // `n >= 10^(d - 1) >= 8^(d - 1) = 2^(3 * (d - 1))`, so its magnitude
        // requires at least `3 * (d - 1) + 1` bits. Reject before calling
        // `BigInt::from_str` (whose base-10 conversion is quadratic in digit count).
        let digit_count = u64::try_from(significant.len()).unwrap_or(u64::MAX);
        let min_bits = digit_count
            .saturating_sub(1)
            .saturating_mul(3)
            .saturating_add(1);
        if min_bits > tracker.budget.max_int_bits {
            return Err(ExactError::BudgetExceeded {
                kind: "int_bits",
                limit: tracker.budget.max_int_bits,
                actual: min_bits,
            });
        }
        let magnitude = BigInt::from_str(significant).map_err(|_| ExactError::InvalidLiteral {
            raw: raw.to_owned(),
            reason: "failed to parse exact integer",
        })?;
        let parsed = if is_negative { -magnitude } else { magnitude };
        tracker.check_int_bits(&parsed)?;
        Ok(Self(parsed))
    }

    /// Constructs from an `i128`, checking bit budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`] if bit length exceeds `tracker`.
    pub fn from_i128(value: i128, tracker: &ExactTracker) -> Result<Self, ExactError> {
        let v = BigInt::from(value);
        tracker.check_int_bits(&v)?;
        Ok(Self(v))
    }

    /// Returns the bit length of the magnitude (`0` for zero).
    #[must_use]
    pub fn bits(&self) -> u64 {
        self.0.bits()
    }

    /// Returns true if the integer is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    /// Canonical decimal string (no leading zeros, no `-0`).
    #[must_use]
    pub fn to_canonical_string(&self) -> String {
        if self.0.is_zero() {
            "0".to_owned()
        } else {
            self.0.to_string()
        }
    }

    /// Exact addition under budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`] if ops or bit budget is exceeded.
    pub fn add(&self, rhs: &Self, tracker: &mut ExactTracker) -> Result<Self, ExactError> {
        tracker.charge_op()?;
        let out = &self.0 + &rhs.0;
        tracker.check_int_bits(&out)?;
        Ok(Self(out))
    }

    /// Exact subtraction under budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`] if ops or bit budget is exceeded.
    pub fn sub(&self, rhs: &Self, tracker: &mut ExactTracker) -> Result<Self, ExactError> {
        tracker.charge_op()?;
        let out = &self.0 - &rhs.0;
        tracker.check_int_bits(&out)?;
        Ok(Self(out))
    }

    /// Exact multiplication under budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`] if ops or bit budget is exceeded.
    pub fn mul(&self, rhs: &Self, tracker: &mut ExactTracker) -> Result<Self, ExactError> {
        tracker.charge_op()?;
        let est_bits = self.0.bits().saturating_add(rhs.0.bits());
        if !self.0.is_zero()
            && !rhs.0.is_zero()
            && est_bits > tracker.budget.max_int_bits.saturating_add(1)
        {
            return Err(ExactError::BudgetExceeded {
                kind: "int_bits",
                limit: tracker.budget.max_int_bits,
                actual: est_bits,
            });
        }
        let out = &self.0 * &rhs.0;
        tracker.check_int_bits(&out)?;
        Ok(Self(out))
    }

    /// Exact integer division yielding a reduced [`ExactBigRational`].
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::DivisionByZero`] when `rhs == 0`, or [`ExactError::BudgetExceeded`].
    pub fn div_rational(
        &self,
        rhs: &Self,
        tracker: &mut ExactTracker,
    ) -> Result<ExactBigRational, ExactError> {
        tracker.charge_op()?;
        ExactBigRational::new(self.0.clone(), rhs.0.clone(), tracker)
    }
}

impl Display for ExactBigInt {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

/// Reduced arbitrary-precision rational with strictly positive denominator (`bunny.exact/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExactBigRational {
    num: BigInt,
    den: BigInt,
}

impl ExactBigRational {
    /// Constructs a reduced rational `num / den` with `den > 0` and signed zero normalized to `0/1`.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::DivisionByZero`] if `den == 0`, or [`ExactError::BudgetExceeded`].
    pub fn new(
        mut num: BigInt,
        mut den: BigInt,
        tracker: &ExactTracker,
    ) -> Result<Self, ExactError> {
        if den.is_zero() {
            return Err(ExactError::DivisionByZero);
        }
        if num.is_zero() {
            return Ok(Self {
                num: BigInt::zero(),
                den: BigInt::from(1),
            });
        }
        if den.is_negative() {
            num = -num;
            den = -den;
        }
        let g = num.abs().gcd(&den);
        num /= &g;
        den /= &g;
        tracker.check_rational_bits(&num, &den)?;
        Ok(Self { num, den })
    }

    /// Constructs from [`ExactBigInt`] numerator and denominator.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::DivisionByZero`] or [`ExactError::BudgetExceeded`].
    pub fn from_ints(
        num: &ExactBigInt,
        den: &ExactBigInt,
        tracker: &ExactTracker,
    ) -> Result<Self, ExactError> {
        Self::new(num.0.clone(), den.0.clone(), tracker)
    }

    /// Canonical numerator decimal string.
    #[must_use]
    pub fn num_string(&self) -> String {
        if self.num.is_zero() {
            "0".to_owned()
        } else {
            self.num.to_string()
        }
    }

    /// Canonical positive denominator decimal string.
    #[must_use]
    pub fn den_string(&self) -> String {
        self.den.to_string()
    }

    /// Exact rational addition under budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`].
    pub fn add(&self, rhs: &Self, tracker: &mut ExactTracker) -> Result<Self, ExactError> {
        tracker.charge_op()?;
        let num = &self.num * &rhs.den + &rhs.num * &self.den;
        let den = &self.den * &rhs.den;
        Self::new(num, den, tracker)
    }

    /// Exact rational subtraction under budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`].
    pub fn sub(&self, rhs: &Self, tracker: &mut ExactTracker) -> Result<Self, ExactError> {
        tracker.charge_op()?;
        let num = &self.num * &rhs.den - &rhs.num * &self.den;
        let den = &self.den * &rhs.den;
        Self::new(num, den, tracker)
    }

    /// Exact rational multiplication under budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::BudgetExceeded`].
    pub fn mul(&self, rhs: &Self, tracker: &mut ExactTracker) -> Result<Self, ExactError> {
        tracker.charge_op()?;
        let num = &self.num * &rhs.num;
        let den = &self.den * &rhs.den;
        Self::new(num, den, tracker)
    }

    /// Exact rational division under budget.
    ///
    /// # Errors
    ///
    /// Returns [`ExactError::DivisionByZero`] when `rhs == 0`, or [`ExactError::BudgetExceeded`].
    pub fn div(&self, rhs: &Self, tracker: &mut ExactTracker) -> Result<Self, ExactError> {
        tracker.charge_op()?;
        if rhs.num.is_zero() {
            return Err(ExactError::DivisionByZero);
        }
        let num = &self.num * &rhs.den;
        let den = &self.den * &rhs.num;
        Self::new(num, den, tracker)
    }
}

impl Ord for ExactBigRational {
    fn cmp(&self, other: &Self) -> Ordering {
        (&self.num * &other.den).cmp(&(&other.num * &self.den))
    }
}

impl PartialOrd for ExactBigRational {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Display for ExactBigRational {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.num_string(), self.den_string())
    }
}

/// Exact integer average yielding a reduced [`ExactBigRational`] (`E14`: `AVG(1, 2) = 3/2`).
///
/// # Errors
///
/// Returns [`ExactError::DivisionByZero`] if `values` is empty, or [`ExactError::BudgetExceeded`].
pub fn avg_ints(
    values: &[ExactBigInt],
    tracker: &mut ExactTracker,
) -> Result<ExactBigRational, ExactError> {
    if values.is_empty() {
        return Err(ExactError::DivisionByZero);
    }
    let mut sum = ExactBigInt::zero();
    for v in values {
        sum = sum.add(v, tracker)?;
    }
    let count = ExactBigInt(BigInt::from(values.len()));
    sum.div_rational(&count, tracker)
}

/// Exact median of the two middle integers of an even-length slice, yielding a reduced rational.
///
/// # Errors
///
/// Returns [`ExactError::BudgetExceeded`].
pub fn even_median_ints(
    low_mid: &ExactBigInt,
    high_mid: &ExactBigInt,
    tracker: &mut ExactTracker,
) -> Result<ExactBigRational, ExactError> {
    let sum = low_mid.add(high_mid, tracker)?;
    let two = ExactBigInt(BigInt::from(2));
    sum.div_rational(&two, tracker)
}
