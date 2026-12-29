//! Canonical tagged scalar values for RFC 10 evidence domains and observed values.
//!
//! Uses `ken-canon`'s `ken.int/v1` and `ken.rational/v1` wire tags, normalizes
//! `-0.0` to `0`, and rejects nonfinite floats, unsafe untagged integers, and
//! arbitrary untagged JSON objects.

use ken_canon::{
    EXACT_INT_TAG, EXACT_RATIONAL_TAG, ExactInt, ExactRational, MAX_SAFE_INT, MIN_SAFE_INT,
    canonicalize_value_jcs, decode_exact_int, decode_exact_rational, encode_exact_int,
    encode_exact_rational,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Number, Value};

use crate::evidence::EvidenceError;
use crate::ir::SemanticType;

/// Canonical scalar value permitted inside RFC 10 population domains and observed rows.
#[derive(Debug, Clone, PartialEq)]
pub enum CanonicalValue {
    /// SQL `NULL`.
    Null,
    /// Boolean value.
    Bool(bool),
    /// UTF-8 string value (no NUL characters).
    String(String),
    /// Arbitrary-precision signed exact integer (`ken.int/v1`).
    ExactInt(ExactInt),
    /// Reduced exact rational with positive denominator (`ken.rational/v1`).
    ExactRational(ExactRational),
    /// Finite IEEE-754 binary64 number (`-0.0` normalized to `0`).
    Binary64Finite(f64),
}

impl CanonicalValue {
    /// Converts this value into its canonical [`serde_json::Value`] wire form.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::InvalidValue`] if a `Binary64Finite` value is
    /// nonfinite or if a string contains NUL.
    pub fn to_wire_json(&self, context: &str) -> Result<Value, EvidenceError> {
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::Bool(*b)),
            Self::String(s) => {
                if s.as_bytes().contains(&0) {
                    return Err(EvidenceError::InvalidValue {
                        context: context.to_owned(),
                        reason: "string value must not contain NUL".to_owned(),
                    });
                }
                Ok(Value::String(s.clone()))
            }
            Self::ExactInt(i) => Ok(encode_exact_int(i)),
            Self::ExactRational(r) => Ok(encode_exact_rational(r)),
            Self::Binary64Finite(f) => encode_canonical_f64(*f, context),
        }
    }

    /// Returns the RFC 8785 JCS UTF-8 bytes of this value for deterministic sorting.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if value validation or JCS encoding fails.
    pub fn canonical_jcs_bytes(&self, context: &str) -> Result<Vec<u8>, EvidenceError> {
        let wire = self.to_wire_json(context)?;
        Ok(canonicalize_value_jcs(&wire)?)
    }

    /// Validates this value against an expected [`SemanticType`] and nullability flag.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::InvalidValue`] on type mismatch or disallowed `Null`.
    pub fn validate_against_schema(
        &self,
        semantic_type: SemanticType,
        nullable: bool,
        context: &str,
    ) -> Result<(), EvidenceError> {
        let _ = self.to_wire_json(context)?;
        match self {
            Self::Null => {
                if nullable || semantic_type == SemanticType::Null {
                    Ok(())
                } else {
                    Err(EvidenceError::InvalidValue {
                        context: context.to_owned(),
                        reason: "NULL value in non-nullable column".to_owned(),
                    })
                }
            }
            Self::Bool(_) if semantic_type == SemanticType::Bool => Ok(()),
            Self::String(_)
                if matches!(
                    semantic_type,
                    SemanticType::String | SemanticType::Timestamp
                ) =>
            {
                Ok(())
            }
            Self::ExactInt(_) if semantic_type == SemanticType::ExactInt => Ok(()),
            Self::ExactRational(_) if semantic_type == SemanticType::ExactRational => Ok(()),
            Self::Binary64Finite(_) if semantic_type == SemanticType::Binary64Finite => Ok(()),
            _ => Err(EvidenceError::InvalidValue {
                context: context.to_owned(),
                reason: format!("value does not match declared semantic type {semantic_type:?}"),
            }),
        }
    }
}

impl Serialize for CanonicalValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let wire = self
            .to_wire_json("canonicalValue")
            .map_err(serde::ser::Error::custom)?;
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CanonicalValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        decode_canonical_value(&value).map_err(serde::de::Error::custom)
    }
}

fn decode_canonical_value(value: &Value) -> Result<CanonicalValue, String> {
    match value {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(b) => Ok(CanonicalValue::Bool(*b)),
        Value::String(s) => {
            if s.as_bytes().contains(&0) {
                return Err("string value must not contain NUL".to_owned());
            }
            Ok(CanonicalValue::String(s.clone()))
        }
        Value::Number(num) => decode_canonical_number(num),
        Value::Object(obj) => decode_tagged_object(obj, value),
        Value::Array(_) => Err("arrays are not valid canonical scalar values".to_owned()),
    }
}

fn decode_canonical_number(num: &Number) -> Result<CanonicalValue, String> {
    if let Some(i) = num.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(format!("unsafe integer {i} outside IEEE-754 safe range"));
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "value is strictly within ±(2^53 - 1) so f64 representation is exact"
        )]
        return Ok(CanonicalValue::Binary64Finite(i as f64));
    }
    if let Some(u) = num.as_u64() {
        let max_safe = u64::try_from(MAX_SAFE_INT).unwrap_or(0);
        if u > max_safe {
            return Err(format!("unsafe integer {u} outside IEEE-754 safe range"));
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "value is strictly within 0..=(2^53 - 1) so f64 representation is exact"
        )]
        return Ok(CanonicalValue::Binary64Finite(u as f64));
    }
    let f = num
        .as_f64()
        .ok_or_else(|| "number is not representable as finite IEEE-754 binary64".to_owned())?;
    if !f.is_finite() {
        return Err("nonfinite binary64 value is forbidden".to_owned());
    }
    let normalized = if f == 0.0 { 0.0 } else { f };
    Ok(CanonicalValue::Binary64Finite(normalized))
}

fn decode_tagged_object(
    obj: &serde_json::Map<String, Value>,
    whole: &Value,
) -> Result<CanonicalValue, String> {
    match obj.get("$type").and_then(Value::as_str) {
        Some(EXACT_INT_TAG) => decode_exact_int(whole)
            .map(CanonicalValue::ExactInt)
            .map_err(|err| err.to_string()),
        Some(EXACT_RATIONAL_TAG) => decode_exact_rational(whole)
            .map(CanonicalValue::ExactRational)
            .map_err(|err| err.to_string()),
        Some(other) => Err(format!("unknown canonical value $type {other:?}")),
        None => Err("object value must carry a supported $type tag".to_owned()),
    }
}

fn encode_canonical_f64(f: f64, context: &str) -> Result<Value, EvidenceError> {
    if !f.is_finite() {
        return Err(EvidenceError::InvalidValue {
            context: context.to_owned(),
            reason: "binary64 value must be finite".to_owned(),
        });
    }
    if f == 0.0 {
        return Ok(Value::Number(Number::from(0)));
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "MIN_SAFE_INT and MAX_SAFE_INT are exact in f64 (±(2^53 - 1))"
    )]
    let in_safe_int_range =
        f.fract() == 0.0 && f >= (MIN_SAFE_INT as f64) && f <= (MAX_SAFE_INT as f64);
    if in_safe_int_range {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "f has zero fractional part and lies inside [MIN_SAFE_INT, MAX_SAFE_INT]"
        )]
        return Ok(Value::Number(Number::from(f as i64)));
    }
    let num = Number::from_f64(f).ok_or_else(|| EvidenceError::InvalidValue {
        context: context.to_owned(),
        reason: "binary64 value cannot be serialized as JSON number".to_owned(),
    })?;
    Ok(Value::Number(num))
}
