//! Exact typed value conversion, ordering, and discrete calendar/integer successor rules.
//!
//! This module owns comparing [`CanonicalValue`] scalars without floating-point coercion,
//! converting IR [`LiteralValue`] constants against declared [`SemanticType`] schemas, and
//! computing exact discrete successors for `ExactInt`, `Bool`, and ISO-8601 `CalendarDay`
//! strings (`YYYY-MM-DD`) so half-open normalization never drops or fabricates boundary rows.

use std::cmp::Ordering;

use ken_canon::{ExactInt, ExactRational};
use serde::{Deserialize, Serialize};

use crate::domain::error::DomainError;
use crate::evidence::CanonicalValue;
use crate::ir::{LiteralValue, SemanticType};
use crate::typecheck::FieldMeta;

/// Discrete successor capability of a typed attribute axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscreteAxis {
    /// Dense or non-steppable axis (general UTF-8 string, timestamp, rational, binary64).
    Dense,
    /// Arbitrary-precision signed exact integer (`n -> n + 1`).
    ExactInt,
    /// Canonical ISO-8601 calendar day `YYYY-MM-DD` (`CalendarDay`, `unit == "day"`).
    CalendarDay,
    /// Two-valued boolean (`false < true`).
    Bool,
}

/// Determines the [`DiscreteAxis`] for a catalog field and resolved [`SemanticType`].
#[must_use]
pub fn discrete_axis_for_field(meta: &FieldMeta, semantic_type: SemanticType) -> DiscreteAxis {
    match semantic_type {
        SemanticType::ExactInt => DiscreteAxis::ExactInt,
        SemanticType::Bool => DiscreteAxis::Bool,
        SemanticType::String if meta.unit == "day" && meta.quantity_kind == "CalendarDay" => {
            DiscreteAxis::CalendarDay
        }
        SemanticType::String
        | SemanticType::Timestamp
        | SemanticType::ExactRational
        | SemanticType::Binary64Finite
        | SemanticType::Null => DiscreteAxis::Dense,
    }
}

/// Failure reason when converting an IR [`LiteralValue`] against a field's [`SemanticType`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LiteralConversionFailure {
    /// Literal semantic type did not match the target field's declared type.
    TypeMismatch {
        expected: SemanticType,
        found: &'static str,
    },
    /// Literal value could not be represented canonically (e.g. nonfinite float or > i128 rational).
    Unrepresentable(String),
}

/// Converts a non-null IR [`LiteralValue`] into a [`CanonicalValue`] matching `expected_type`.
pub(crate) fn literal_to_canonical_value(
    lit: &LiteralValue,
    expected_type: SemanticType,
) -> Result<CanonicalValue, LiteralConversionFailure> {
    match (lit, expected_type) {
        (LiteralValue::Null, _) => Ok(CanonicalValue::Null),
        (LiteralValue::Bool(b), SemanticType::Bool) => Ok(CanonicalValue::Bool(*b)),
        (LiteralValue::String(s), SemanticType::String | SemanticType::Timestamp) => {
            if s.as_bytes().contains(&0) {
                return Err(LiteralConversionFailure::Unrepresentable(
                    "string literal contains NUL byte".to_owned(),
                ));
            }
            Ok(CanonicalValue::String(s.clone()))
        }
        (LiteralValue::ExactInt(raw), SemanticType::ExactInt) => ExactInt::parse(raw)
            .map(CanonicalValue::ExactInt)
            .map_err(|err| LiteralConversionFailure::Unrepresentable(err.to_string())),
        (LiteralValue::ExactRational(raw), SemanticType::ExactRational) => {
            parse_exact_rational_literal(raw)
        }
        (LiteralValue::Binary64Finite(f), SemanticType::Binary64Finite) => {
            if !f.is_finite() {
                return Err(LiteralConversionFailure::Unrepresentable(
                    "nonfinite binary64 literal".to_owned(),
                ));
            }
            Ok(CanonicalValue::Binary64Finite(if *f == 0.0 {
                0.0
            } else {
                *f
            }))
        }
        (other, expected) => Err(LiteralConversionFailure::TypeMismatch {
            expected,
            found: literal_kind_name(other),
        }),
    }
}

fn parse_exact_rational_literal(raw: &str) -> Result<CanonicalValue, LiteralConversionFailure> {
    let Some((num_str, den_str)) = raw.split_once('/') else {
        return Err(LiteralConversionFailure::Unrepresentable(format!(
            "malformed exact rational {raw:?}"
        )));
    };
    let num: i128 = num_str.parse().map_err(|_| {
        LiteralConversionFailure::Unrepresentable(format!(
            "rational numerator {num_str:?} exceeds i128 representation"
        ))
    })?;
    let den: i128 = den_str.parse().map_err(|_| {
        LiteralConversionFailure::Unrepresentable(format!(
            "rational denominator {den_str:?} exceeds i128 representation"
        ))
    })?;
    if den <= 0 {
        return Err(LiteralConversionFailure::Unrepresentable(
            "rational denominator must be strictly positive".to_owned(),
        ));
    }
    ExactRational::from_i128(num, den)
        .map(CanonicalValue::ExactRational)
        .map_err(|err| LiteralConversionFailure::Unrepresentable(err.to_string()))
}

const fn literal_kind_name(lit: &LiteralValue) -> &'static str {
    match lit {
        LiteralValue::Null => "null",
        LiteralValue::Bool(_) => "bool",
        LiteralValue::String(_) => "string",
        LiteralValue::ExactInt(_) => "exact_int",
        LiteralValue::ExactRational(_) => "exact_rational",
        LiteralValue::Binary64Finite(_) => "binary64_finite",
    }
}

/// Compares two non-null [`CanonicalValue`]s of identical type using exact semantics.
///
/// Returns `None` when either value is [`CanonicalValue::Null`] or when the two values
/// have incompatible variants (never performs implicit type coercion).
#[must_use]
pub fn compare_canonical_values(a: &CanonicalValue, b: &CanonicalValue) -> Option<Ordering> {
    match (a, b) {
        (CanonicalValue::Bool(x), CanonicalValue::Bool(y)) => Some(x.cmp(y)),
        (CanonicalValue::String(x), CanonicalValue::String(y)) => Some(x.cmp(y)),
        (CanonicalValue::ExactInt(x), CanonicalValue::ExactInt(y)) => Some(compare_exact_int(x, y)),
        (CanonicalValue::ExactRational(x), CanonicalValue::ExactRational(y)) => {
            Some(compare_exact_rational(x, y))
        }
        (CanonicalValue::Binary64Finite(x), CanonicalValue::Binary64Finite(y)) => {
            if !x.is_finite() || !y.is_finite() {
                return None;
            }
            let nx = if *x == 0.0 { 0.0 } else { *x };
            let ny = if *y == 0.0 { 0.0 } else { *y };
            Some(nx.total_cmp(&ny))
        }
        _ => None,
    }
}

/// Returns `true` when two non-null [`CanonicalValue`]s are semantically equal.
#[must_use]
pub fn canonical_values_equal(a: &CanonicalValue, b: &CanonicalValue) -> bool {
    compare_canonical_values(a, b) == Some(Ordering::Equal)
}

/// Computes the exact discrete successor of `value` on `axis`, if one exists.
///
/// Returns `None` for dense axes, non-ISO calendar day strings, `"9999-12-31"`,
/// `Bool(true)`, or mismatched value variants.
#[must_use]
pub fn step_next_discrete(value: &CanonicalValue, axis: DiscreteAxis) -> Option<CanonicalValue> {
    match (axis, value) {
        (DiscreteAxis::ExactInt, CanonicalValue::ExactInt(int)) => {
            exact_int_next(int).map(CanonicalValue::ExactInt)
        }
        (DiscreteAxis::CalendarDay, CanonicalValue::String(day)) => {
            next_iso_day(day).map(CanonicalValue::String)
        }
        (DiscreteAxis::Bool, CanonicalValue::Bool(false)) => Some(CanonicalValue::Bool(true)),
        _ => None,
    }
}

/// Returns `true` when `s` is a valid canonical ISO-8601 calendar day `YYYY-MM-DD`.
#[must_use]
pub fn is_valid_iso_day(s: &str) -> bool {
    parse_iso_day_parts(s).is_some()
}

/// Computes the exact next Gregorian calendar day after `day` (`YYYY-MM-DD`).
///
/// Returns `None` if `day` is not a valid canonical ISO-8601 day or equals `"9999-12-31"`.
#[must_use]
pub fn next_iso_day(day: &str) -> Option<String> {
    let (year, month, d) = parse_iso_day_parts(day)?;
    let max_d = days_in_month(year, month);
    let (ny, nm, nd) = if d < max_d {
        (year, month, d.saturating_add(1))
    } else if month < 12 {
        (year, month.saturating_add(1), 1)
    } else if year < 9_999 {
        (year.saturating_add(1), 1, 1)
    } else {
        return None;
    };
    Some(format!("{ny:04}-{nm:02}-{nd:02}"))
}

/// Enumerates every canonical ISO-8601 calendar day in the half-open interval
/// `[lower_inclusive, upper_exclusive)`, enforcing `max_days` before allocating unboundedly.
///
/// # Errors
///
/// Returns [`DomainError::InvalidIsoDay`] if either bound is not a valid `YYYY-MM-DD` date,
/// or [`DomainError::EnumerationLimitExceeded`] if the span contains more than `max_days`.
pub fn enumerate_iso_days(
    lower_inclusive: &str,
    upper_exclusive: &str,
    max_days: usize,
) -> Result<Vec<String>, DomainError> {
    if !is_valid_iso_day(lower_inclusive) {
        return Err(DomainError::InvalidIsoDay {
            value: lower_inclusive.to_owned(),
            reason: "expected canonical YYYY-MM-DD lower bound",
        });
    }
    if !is_valid_iso_day(upper_exclusive) {
        return Err(DomainError::InvalidIsoDay {
            value: upper_exclusive.to_owned(),
            reason: "expected canonical YYYY-MM-DD upper bound",
        });
    }
    if lower_inclusive >= upper_exclusive {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut current = lower_inclusive.to_owned();
    while current.as_str() < upper_exclusive {
        if out.len() >= max_days {
            return Err(DomainError::EnumerationLimitExceeded {
                limit: "maxDays",
                max: max_days,
            });
        }
        out.push(current.clone());
        let Some(next) = next_iso_day(&current) else {
            break;
        };
        current = next;
    }
    Ok(out)
}

/// Computes `val + 1` for an arbitrary-precision signed [`ExactInt`].
#[must_use]
pub fn exact_int_next(val: &ExactInt) -> Option<ExactInt> {
    let s = val.as_str();
    let next_str = if s == "0" {
        "1".to_owned()
    } else if s == "-1" {
        "0".to_owned()
    } else if let Some(digits) = s.strip_prefix('-') {
        format!("-{}", dec_unsigned_decimal(digits))
    } else {
        inc_unsigned_decimal(s)
    };
    ExactInt::parse(&next_str).ok()
}

fn inc_unsigned_decimal(digits: &str) -> String {
    let mut rev: Vec<u8> = digits.bytes().rev().collect();
    let mut carry = 1u8;
    for b in &mut rev {
        let sum = b.saturating_sub(b'0').saturating_add(carry);
        if sum >= 10 {
            *b = b'0'.saturating_add(sum - 10);
            carry = 1;
        } else {
            *b = b'0'.saturating_add(sum);
            carry = 0;
            break;
        }
    }
    if carry > 0 {
        rev.push(b'1');
    }
    rev.reverse();
    String::from_utf8(rev).unwrap_or_else(|_| "0".to_owned())
}

fn dec_unsigned_decimal(digits: &str) -> String {
    let mut rev: Vec<u8> = digits.bytes().rev().collect();
    let mut borrow = 1u8;
    for b in &mut rev {
        let d = b.saturating_sub(b'0');
        if d >= borrow {
            *b = b'0'.saturating_add(d - borrow);
            break;
        }
        *b = b'9';
        borrow = 1;
    }
    while rev.len() > 1 && rev.last() == Some(&b'0') {
        rev.pop();
    }
    rev.reverse();
    String::from_utf8(rev).unwrap_or_else(|_| "0".to_owned())
}

fn parse_iso_day_parts(s: &str) -> Option<(u16, u8, u8)> {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    let year: u16 = s.get(0..4)?.parse().ok()?;
    let month: u8 = s.get(5..7)?.parse().ok()?;
    let day: u8 = s.get(8..10)?.parse().ok()?;
    if !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    if !(1..=12).contains(&month) {
        return None;
    }
    let max_d = days_in_month(year, month);
    if !(1..=max_d).contains(&day) {
        return None;
    }
    Some((year, month, day))
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn compare_exact_int(a: &ExactInt, b: &ExactInt) -> Ordering {
    let (a_neg, a_digits) = split_sign(a.as_str());
    let (b_neg, b_digits) = split_sign(b.as_str());
    match (a_neg, b_neg) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => compare_unsigned_decimal(a_digits, b_digits),
        (true, true) => compare_unsigned_decimal(b_digits, a_digits),
    }
}

fn compare_exact_rational(a: &ExactRational, b: &ExactRational) -> Ordering {
    let (a_neg, a_num) = split_sign(a.num());
    let (b_neg, b_num) = split_sign(b.num());
    match (a_neg, b_neg) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => {
            let lhs = mul_unsigned_decimal(a_num, b.den());
            let rhs = mul_unsigned_decimal(b_num, a.den());
            compare_unsigned_decimal(&lhs, &rhs)
        }
        (true, true) => {
            let lhs = mul_unsigned_decimal(b_num, a.den());
            let rhs = mul_unsigned_decimal(a_num, b.den());
            compare_unsigned_decimal(&lhs, &rhs)
        }
    }
}

fn split_sign(s: &str) -> (bool, &str) {
    s.strip_prefix('-').map_or((false, s), |d| (true, d))
}

fn compare_unsigned_decimal(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn mul_unsigned_decimal(a: &str, b: &str) -> String {
    if a == "0" || b == "0" {
        return "0".to_owned();
    }
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let mut prod = vec![0u32; a_bytes.len().saturating_add(b_bytes.len())];
    for (i, &da) in a_bytes.iter().rev().enumerate() {
        let digit_a = u32::from(da.saturating_sub(b'0'));
        for (j, &db) in b_bytes.iter().rev().enumerate() {
            let digit_b = u32::from(db.saturating_sub(b'0'));
            let pos = i.saturating_add(j);
            if let Some(slot) = prod.get_mut(pos) {
                *slot = slot.saturating_add(digit_a.saturating_mul(digit_b));
            }
        }
    }
    let mut carry = 0u32;
    for slot in &mut prod {
        let total = slot.saturating_add(carry);
        *slot = total % 10;
        carry = total / 10;
    }
    while prod.len() > 1 && prod.last() == Some(&0) {
        prod.pop();
    }
    prod.into_iter()
        .rev()
        .map(|d| char::from(u8::try_from(d).unwrap_or(0).saturating_add(b'0')))
        .collect()
}
