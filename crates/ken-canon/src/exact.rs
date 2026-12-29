//! Tagged exact integer and reduced rational canonical wire encoding.
//!
//! Avoids IEEE-754 precision loss for values outside `±(2^53 - 1)` and exact
//! ratios (such as integer `AVG` and even `MEDIAN`).

use serde_json::{Map, Value};

use crate::CanonError;

/// Canonical wire tag for arbitrary-precision signed decimal integers.
pub const EXACT_INT_TAG: &str = "ken.int/v1";
/// Canonical wire tag for reduced exact rationals with positive denominator.
pub const EXACT_RATIONAL_TAG: &str = "ken.rational/v1";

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
        let (neg, n_abs) = if (num < 0) ^ (den < 0) {
            (true, num.unsigned_abs())
        } else {
            (false, num.unsigned_abs())
        };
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

/// Decodes a tagged reduced rational, rejecting extra fields, zero/negative denominators,
/// or unreduced fractions (within `i128` range).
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
    let n: i128 = raw_num.parse().map_err(|_| CanonError::InvalidExactValue {
        detail: "rational num exceeds i128 range in v0.1 decoder".to_owned(),
    })?;
    let d: i128 = raw_den.parse().map_err(|_| CanonError::InvalidExactValue {
        detail: "rational den exceeds i128 range in v0.1 decoder".to_owned(),
    })?;
    if d <= 0 {
        return Err(CanonError::InvalidExactValue {
            detail: "rational denominator must be strictly positive".to_owned(),
        });
    }
    let canonical = ExactRational::from_i128(n, d)?;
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

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}
