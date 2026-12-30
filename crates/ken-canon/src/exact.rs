//! Tagged exact integer and reduced rational canonical wire encoding.
//!
//! Avoids IEEE-754 precision loss for values outside `±(2^53 - 1)` and exact
//! ratios (such as integer `AVG` and even `MEDIAN`).

use std::cmp::Ordering;
use std::fmt::Write as _;

use serde_json::{Map, Value};

use crate::CanonError;

/// Canonical wire tag for arbitrary-precision signed decimal integers.
pub const EXACT_INT_TAG: &str = "ken.int/v1";
/// Canonical wire tag for reduced exact rationals with positive denominator.
pub const EXACT_RATIONAL_TAG: &str = "ken.rational/v1";
/// Maximum allowed magnitude bit length for exact rational numerators and denominators.
///
/// Accommodates `ken-numeric`'s default 4096-bit budget (and up to 8192-bit
/// configurations) while rejecting pathological inputs before allocation.
pub const MAX_RATIONAL_BITS: usize = 8_192;

/// Maximum decimal digit count for an unsigned integer fitting within [`MAX_RATIONAL_BITS`]
/// (`floor(8192 * log10(2)) + 1 = 2467`).
const MAX_RATIONAL_DECIMAL_DIGITS: usize = 2_467;
/// Number of base-10 digits packed per `u32` decimal chunk (`10^9 < 2^32`).
const DEC_CHUNK_DIGITS: usize = 9;
/// Base-10 chunk multiplier (`10^9`).
const DEC_CHUNK_BASE: u32 = 1_000_000_000;

/// Canonical signed integer stored as normalized decimal text (no leading zeros, no `-0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactInt {
    value: String,
}

impl ExactInt {
    /// Parses and normalizes a signed base-10 integer string.
    ///
    /// # Errors
    ///
    /// Returns [`CanonError::InvalidExactValue`] if empty, contains non-digits,
    /// or has a malformed sign.
    pub fn parse(raw: &str) -> Result<Self, CanonError> {
        let (neg, digits) = if let Some(rest) = raw.strip_prefix('-') {
            (true, rest)
        } else {
            (false, raw)
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CanonError::InvalidExactValue {
                detail: format!("invalid exact integer literal {raw:?}"),
            });
        }
        let trimmed = digits.trim_start_matches('0');
        if trimmed.is_empty() {
            Ok(Self {
                value: "0".to_owned(),
            })
        } else if neg {
            Ok(Self {
                value: format!("-{trimmed}"),
            })
        } else {
            Ok(Self {
                value: trimmed.to_owned(),
            })
        }
    }

    /// Returns the canonical decimal representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

/// Canonical reduced rational `num / den` with `den > 0` and `gcd(|num|, den) == 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactRational {
    num: String,
    den: String,
}

impl ExactRational {
    /// Constructs a canonical rational from signed `i128` numerator and denominator.
    ///
    /// # Errors
    ///
    /// Returns [`CanonError::InvalidExactValue`] when `den == 0`.
    pub fn from_i128(num: i128, den: i128) -> Result<Self, CanonError> {
        if den == 0 {
            return Err(CanonError::InvalidExactValue {
                detail: "rational denominator must not be zero".to_owned(),
            });
        }
        let neg = (num < 0) ^ (den < 0);
        let n_abs = num.unsigned_abs();
        let d_abs = den.unsigned_abs();
        let g = gcd_u128(n_abs, d_abs);
        let rn = n_abs / g;
        let rd = d_abs / g;
        let num_str = if rn == 0 {
            "0".to_owned()
        } else if neg {
            format!("-{rn}")
        } else {
            rn.to_string()
        };
        Ok(Self {
            num: num_str,
            den: rd.to_string(),
        })
    }

    /// Constructs a canonical reduced rational from arbitrary-precision signed
    /// decimal strings within [`MAX_RATIONAL_BITS`].
    ///
    /// Normalizes sign onto the numerator, maps zero to `0/1`, and reduces by
    /// `gcd(|num|, den)`.
    ///
    /// # Errors
    ///
    /// Returns [`CanonError::InvalidExactValue`] if either string is malformed,
    /// if `den == 0`, or if either magnitude exceeds [`MAX_RATIONAL_BITS`] bits.
    pub fn from_decimal_strings(num: &str, den: &str) -> Result<Self, CanonError> {
        let num_int = ExactInt::parse(num)?;
        let den_int = ExactInt::parse(den)?;
        if den_int.as_str() == "0" {
            return Err(CanonError::InvalidExactValue {
                detail: "rational denominator must not be zero".to_owned(),
            });
        }
        let (num_neg, num_digits) = split_sign(num_int.as_str());
        let (den_neg, den_digits) = split_sign(den_int.as_str());
        let n_abs = BigUint::from_decimal_digits(num_digits, "num")?;
        let d_abs = BigUint::from_decimal_digits(den_digits, "den")?;
        if n_abs.is_zero() {
            return Ok(Self {
                num: "0".to_owned(),
                den: "1".to_owned(),
            });
        }
        let neg = num_neg ^ den_neg;
        let g = BigUint::gcd(n_abs.clone(), d_abs.clone());
        let (reduced_num, reduced_den) = if g.is_one() {
            (num_digits.to_owned(), den_digits.to_owned())
        } else {
            let num_q = n_abs
                .div_exact(&g)
                .ok_or_else(|| CanonError::InvalidExactValue {
                    detail: "rational numerator reduction failed".to_owned(),
                })?;
            let den_q = d_abs
                .div_exact(&g)
                .ok_or_else(|| CanonError::InvalidExactValue {
                    detail: "rational denominator reduction failed".to_owned(),
                })?;
            (num_q.to_decimal_string(), den_q.to_decimal_string())
        };
        let canonical_num = if neg {
            format!("-{reduced_num}")
        } else {
            reduced_num
        };
        Ok(Self {
            num: canonical_num,
            den: reduced_den,
        })
    }

    /// Returns the canonical signed numerator string.
    #[must_use]
    pub fn num(&self) -> &str {
        &self.num
    }

    /// Returns the canonical positive denominator string.
    #[must_use]
    pub fn den(&self) -> &str {
        &self.den
    }
}

/// Encodes an [`ExactInt`] as `{"$type":"ken.int/v1","value":"..."}`.
#[must_use]
pub fn encode_exact_int(value: &ExactInt) -> Value {
    let mut map = Map::new();
    map.insert("$type".to_owned(), Value::String(EXACT_INT_TAG.to_owned()));
    map.insert("value".to_owned(), Value::String(value.value.clone()));
    Value::Object(map)
}

/// Decodes a tagged exact integer, rejecting extra fields, non-canonical text, or wrong tags.
///
/// # Errors
///
/// Returns [`CanonError::InvalidExactValue`] on any wire mismatch.
pub fn decode_exact_int(value: &Value) -> Result<ExactInt, CanonError> {
    let obj = value
        .as_object()
        .ok_or_else(|| CanonError::InvalidExactValue {
            detail: "exact integer must be a JSON object".to_owned(),
        })?;
    if obj.len() != 2 {
        return Err(CanonError::InvalidExactValue {
            detail: "exact integer object must have exactly $type and value".to_owned(),
        });
    }
    if obj.get("$type").and_then(Value::as_str) != Some(EXACT_INT_TAG) {
        return Err(CanonError::InvalidExactValue {
            detail: format!("expected $type {EXACT_INT_TAG:?}"),
        });
    }
    let raw =
        obj.get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| CanonError::InvalidExactValue {
                detail: "exact integer value must be a decimal string".to_owned(),
            })?;
    let parsed = ExactInt::parse(raw)?;
    if parsed.as_str() != raw {
        return Err(CanonError::InvalidExactValue {
            detail: format!(
                "non-canonical exact integer {raw:?}; expected {:?}",
                parsed.as_str()
            ),
        });
    }
    Ok(parsed)
}

/// Encodes an [`ExactRational`] as `{"$type":"ken.rational/v1","num":"...","den":"..."}`.
#[must_use]
pub fn encode_exact_rational(value: &ExactRational) -> Value {
    let mut map = Map::new();
    map.insert(
        "$type".to_owned(),
        Value::String(EXACT_RATIONAL_TAG.to_owned()),
    );
    map.insert("num".to_owned(), Value::String(value.num.clone()));
    map.insert("den".to_owned(), Value::String(value.den.clone()));
    Value::Object(map)
}

/// Decodes a tagged reduced rational, rejecting extra fields, non-canonical decimal
/// strings, zero/negative denominators, unreduced fractions, or magnitudes exceeding
/// [`MAX_RATIONAL_BITS`] bits.
///
/// # Errors
///
/// Returns [`CanonError::InvalidExactValue`] on any wire mismatch.
pub fn decode_exact_rational(value: &Value) -> Result<ExactRational, CanonError> {
    let obj = value
        .as_object()
        .ok_or_else(|| CanonError::InvalidExactValue {
            detail: "exact rational must be a JSON object".to_owned(),
        })?;
    if obj.len() != 3 {
        return Err(CanonError::InvalidExactValue {
            detail: "exact rational object must have exactly $type, num, and den".to_owned(),
        });
    }
    if obj.get("$type").and_then(Value::as_str) != Some(EXACT_RATIONAL_TAG) {
        return Err(CanonError::InvalidExactValue {
            detail: format!("expected $type {EXACT_RATIONAL_TAG:?}"),
        });
    }
    let raw_num =
        obj.get("num")
            .and_then(Value::as_str)
            .ok_or_else(|| CanonError::InvalidExactValue {
                detail: "exact rational num must be a decimal string".to_owned(),
            })?;
    let raw_den =
        obj.get("den")
            .and_then(Value::as_str)
            .ok_or_else(|| CanonError::InvalidExactValue {
                detail: "exact rational den must be a decimal string".to_owned(),
            })?;
    let num_int = ExactInt::parse(raw_num)?;
    let den_int = ExactInt::parse(raw_den)?;
    if num_int.as_str() != raw_num || den_int.as_str() != raw_den {
        return Err(CanonError::InvalidExactValue {
            detail: "rational num/den must be canonical decimal strings".to_owned(),
        });
    }
    if raw_den == "0" || raw_den.starts_with('-') {
        return Err(CanonError::InvalidExactValue {
            detail: "rational denominator must be strictly positive".to_owned(),
        });
    }
    let canonical = ExactRational::from_decimal_strings(raw_num, raw_den)?;
    if canonical.num != raw_num || canonical.den != raw_den {
        return Err(CanonError::InvalidExactValue {
            detail: format!(
                "unreduced rational {raw_num}/{raw_den}; expected {}/{}",
                canonical.num, canonical.den
            ),
        });
    }
    Ok(canonical)
}

fn split_sign(canonical_int: &str) -> (bool, &str) {
    if let Some(rest) = canonical_int.strip_prefix('-') {
        (true, rest)
    } else {
        (false, canonical_int)
    }
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Pure-Rust budgeted unsigned big integer stored as little-endian base-`2^32` limbs.
///
/// Invariant: no trailing zero limbs (`0` is represented as an empty limb vector).
#[derive(Debug, Clone, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    const fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_one(&self) -> bool {
        self.limbs.as_slice() == [1]
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        let top_bits = (u32::BITS - top.leading_zeros()) as usize;
        (self.limbs.len() - 1)
            .saturating_mul(32)
            .saturating_add(top_bits)
    }

    fn trailing_zeros(&self) -> usize {
        for (idx, &limb) in self.limbs.iter().enumerate() {
            if limb != 0 {
                return idx
                    .saturating_mul(32)
                    .saturating_add(limb.trailing_zeros() as usize);
            }
        }
        0
    }

    fn from_decimal_digits(digits: &str, role: &str) -> Result<Self, CanonError> {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CanonError::InvalidExactValue {
                detail: format!("invalid exact rational {role} literal {digits:?}"),
            });
        }
        if digits.len() > MAX_RATIONAL_DECIMAL_DIGITS {
            return Err(CanonError::InvalidExactValue {
                detail: format!("rational {role} exceeds {MAX_RATIONAL_BITS}-bit limit"),
            });
        }
        if digits == "0" {
            return Ok(Self::zero());
        }
        let mut value = Self::zero();
        for chunk in digits.as_bytes().chunks(DEC_CHUNK_DIGITS) {
            let mut chunk_val: u32 = 0;
            let mut pow10: u32 = 1;
            for &b in chunk {
                chunk_val = chunk_val * 10 + u32::from(b - b'0');
                pow10 *= 10;
            }
            value.mul_add_u32(pow10, chunk_val);
            if value.bit_len() > MAX_RATIONAL_BITS {
                return Err(CanonError::InvalidExactValue {
                    detail: format!("rational {role} exceeds {MAX_RATIONAL_BITS}-bit limit"),
                });
            }
        }
        Ok(value)
    }

    fn mul_add_u32(&mut self, mul: u32, add: u32) {
        let mut carry = u64::from(add);
        let m = u64::from(mul);
        for limb in &mut self.limbs {
            let prod = u64::from(*limb) * m + carry;
            *limb = u32::try_from(prod & u64::from(u32::MAX)).unwrap_or(0);
            carry = prod >> 32;
        }
        if carry > 0 {
            self.limbs
                .push(u32::try_from(carry & u64::from(u32::MAX)).unwrap_or(0));
        }
        self.normalize();
    }

    fn cmp_mag(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            match a.cmp(&b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    /// Subtracts `rhs` from `self` in place. Caller guarantees `self >= rhs`.
    fn sub_assign(&mut self, rhs: &Self) {
        let mut borrow: u64 = 0;
        for (idx, lhs_limb) in self.limbs.iter_mut().enumerate() {
            let rhs_limb = rhs.limbs.get(idx).copied().unwrap_or(0);
            let lhs_val = u64::from(*lhs_limb);
            let sub_val = u64::from(rhs_limb) + borrow;
            if lhs_val >= sub_val {
                *lhs_limb = u32::try_from(lhs_val - sub_val).unwrap_or(0);
                borrow = 0;
            } else {
                let diff = (1u64 << 32) + lhs_val - sub_val;
                *lhs_limb = u32::try_from(diff & u64::from(u32::MAX)).unwrap_or(0);
                borrow = 1;
            }
        }
        self.normalize();
    }

    fn shr_assign(&mut self, bits: usize) {
        if bits == 0 || self.is_zero() {
            return;
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        if word_shift >= self.limbs.len() {
            self.limbs.clear();
            return;
        }
        if word_shift > 0 {
            self.limbs.drain(0..word_shift);
        }
        if bit_shift > 0 {
            let carry_shift = 32 - bit_shift;
            let len = self.limbs.len();
            for i in 0..len {
                let lo = self.limbs.get(i).copied().unwrap_or(0) >> bit_shift;
                let hi = self
                    .limbs
                    .get(i + 1)
                    .copied()
                    .map_or(0, |next| next << carry_shift);
                if let Some(slot) = self.limbs.get_mut(i) {
                    *slot = lo | hi;
                }
            }
        }
        self.normalize();
    }

    fn shl_assign(&mut self, bits: usize) {
        if bits == 0 || self.is_zero() {
            return;
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        if bit_shift > 0 {
            let carry_shift = 32 - bit_shift;
            let mut carry: u32 = 0;
            for limb in &mut self.limbs {
                let cur = *limb;
                *limb = (cur << bit_shift) | carry;
                carry = cur >> carry_shift;
            }
            if carry > 0 {
                self.limbs.push(carry);
            }
        }
        if word_shift > 0 {
            let mut shifted = vec![0u32; word_shift];
            shifted.append(&mut self.limbs);
            self.limbs = shifted;
        }
        self.normalize();
    }

    fn set_bit(&mut self, bit: usize) {
        let word = bit / 32;
        let offset = bit % 32;
        if word >= self.limbs.len() {
            self.limbs.resize(word + 1, 0);
        }
        if let Some(slot) = self.limbs.get_mut(word) {
            *slot |= 1u32 << offset;
        }
    }

    /// Stein's binary GCD algorithm.
    fn gcd(mut a: Self, mut b: Self) -> Self {
        if a.is_zero() {
            return b;
        }
        if b.is_zero() {
            return a;
        }
        let common_shift = a.trailing_zeros().min(b.trailing_zeros());
        a.shr_assign(a.trailing_zeros());
        loop {
            b.shr_assign(b.trailing_zeros());
            if a.cmp_mag(&b) == Ordering::Greater {
                std::mem::swap(&mut a, &mut b);
            }
            b.sub_assign(&a);
            if b.is_zero() {
                break;
            }
        }
        a.shl_assign(common_shift);
        a
    }

    /// Exact unsigned integer division returning `Some(self / divisor)` iff remainder is zero.
    fn div_exact(&self, divisor: &Self) -> Option<Self> {
        if divisor.is_zero() {
            return None;
        }
        if divisor.is_one() {
            return Some(self.clone());
        }
        if self.is_zero() {
            return Some(Self::zero());
        }
        let n_bits = self.bit_len();
        let d_bits = divisor.bit_len();
        if n_bits < d_bits {
            return None;
        }
        let shift = n_bits - d_bits;
        let mut rem = self.clone();
        let mut shifted = divisor.clone();
        shifted.shl_assign(shift);
        let mut quot = Self::zero();
        for bit in (0..=shift).rev() {
            if rem.cmp_mag(&shifted) != Ordering::Less {
                rem.sub_assign(&shifted);
                quot.set_bit(bit);
            }
            if bit > 0 {
                shifted.shr_assign(1);
            }
        }
        quot.normalize();
        if rem.is_zero() { Some(quot) } else { None }
    }

    fn div_rem_u32(&mut self, divisor: u32) -> u32 {
        let d = u64::from(divisor);
        let mut rem: u64 = 0;
        for limb in self.limbs.iter_mut().rev() {
            let cur = (rem << 32) | u64::from(*limb);
            *limb = u32::try_from(cur / d).unwrap_or(0);
            rem = cur % d;
        }
        self.normalize();
        u32::try_from(rem).unwrap_or(0)
    }

    fn to_decimal_string(&self) -> String {
        if self.is_zero() {
            return "0".to_owned();
        }
        let mut tmp = self.clone();
        let mut chunks = Vec::new();
        while !tmp.is_zero() {
            chunks.push(tmp.div_rem_u32(DEC_CHUNK_BASE));
        }
        let mut out = String::with_capacity(chunks.len().saturating_mul(DEC_CHUNK_DIGITS));
        if let Some((&top, rest)) = chunks.split_last() {
            let _ = write!(out, "{top}");
            for &chunk in rest.iter().rev() {
                let _ = write!(out, "{chunk:09}");
            }
        }
        out
    }
}
