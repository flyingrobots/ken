//! Strict tagged wire value codec across the WebAssembly host boundary (`PR06`, `T07`).
//!
//! Preserves exact integers (including values above `2^53`, e.g. `9007199254740993`)
//! as tagged `ken.int/v1` objects and reduced rationals (e.g. `5/6`) as tagged
//! `ken.rational/v1` objects so JavaScript/host number conversion can never silently
//! narrow an exact value. Under `ken.binary64.finite/v1`, normalizes `-0.0` to `+0.0`
//! and rejects nonfinite inputs deterministically.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{
    EXACT_INT_TAG, EXACT_RATIONAL_TAG, ExactInt, MAX_SAFE_INT, MIN_SAFE_INT, decode_exact_int,
    decode_exact_rational, encode_exact_int,
};
use ken_compiler::SemanticType;
use ken_exec::{Row, Value};
use ken_numeric::{
    ConversionPolicy, ExactBigInt, ExactBigRational, ExactTracker, NumericProfile, binary64,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value as JsonValue, json};

use crate::protocol::{WasmAdapterError, WasmErrorCode};

/// Canonical tagged wire tag for explicit binary64 string literals (including `-0.0`,
/// `NaN`, and `Infinity` probes across the JSON/WASM boundary).
pub const WIRE_BINARY64_TAG: &str = "ken.binary64/v1";

/// Input row passed across the WASM byte boundary for direct in-memory query execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireRowInput {
    /// Column values keyed by field ID, encoded with strict KEN exact tags.
    pub fields: BTreeMap<String, JsonValue>,
    /// Native evidence references backing this row for lineage propagation.
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

/// Canonical output row emitted across the WASM byte boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireRowOutput {
    /// Column values with exact integers and rationals strictly tagged.
    pub fields: BTreeMap<String, JsonValue>,
    /// Sorted, deduplicated native evidence references backing this output row.
    pub evidence_refs: Vec<String>,
}

/// Encodes a runtime [`Value`] into canonical tagged wire JSON.
///
/// Always tags [`Value::ExactInt`] as `{"$type":"ken.int/v1","value":"..."}` and
/// [`Value::ExactRational`] as `{"$type":"ken.rational/v1","num":"...","den":"..."}`
/// so exact values never lose precision across host boundaries.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] with [`WasmErrorCode::NonFiniteValue`] for nonfinite
/// `Binary64Finite` values or [`WasmErrorCode::ExecutionError`] on canonical encoding failure.
pub fn encode_value_to_wire(value: &Value) -> Result<JsonValue, WasmAdapterError> {
    match value {
        Value::Null => Ok(JsonValue::Null),
        Value::Bool(b) => Ok(JsonValue::Bool(*b)),
        Value::String(s) => Ok(JsonValue::String(s.clone())),
        Value::ExactInt(i) => {
            let exact = ExactInt::parse(&i.to_canonical_string()).map_err(|e| {
                WasmAdapterError::new(
                    WasmErrorCode::ExecutionError,
                    format!("exact integer canonical encoding failed: {e}"),
                )
            })?;
            Ok(encode_exact_int(&exact))
        }
        Value::ExactRational(r) => {
            let mut map = Map::new();
            map.insert(
                "$type".to_owned(),
                JsonValue::String(EXACT_RATIONAL_TAG.to_owned()),
            );
            map.insert("den".to_owned(), JsonValue::String(r.den_string()));
            map.insert("num".to_owned(), JsonValue::String(r.num_string()));
            Ok(JsonValue::Object(map))
        }
        Value::Binary64Finite(f) => {
            let finite = binary64::from_f64_normalized(*f, "wire_encode").map_err(|_| {
                WasmAdapterError::new(
                    WasmErrorCode::NonFiniteValue,
                    "non-finite binary64 output value rejected",
                )
            })?;
            let number = Number::from_f64(finite.to_f64()).ok_or_else(|| {
                WasmAdapterError::new(
                    WasmErrorCode::NonFiniteValue,
                    "non-finite binary64 output value rejected",
                )
            })?;
            Ok(JsonValue::Number(number))
        }
    }
}

/// Encodes a runtime [`Row`] into a canonical [`WireRowOutput`] with sorted unique
/// `evidence_refs`.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if any cell value fails canonical wire encoding.
pub fn encode_row_to_wire(row: &Row) -> Result<WireRowOutput, WasmAdapterError> {
    let mut fields = BTreeMap::new();
    for (k, v) in &row.fields {
        fields.insert(k.clone(), encode_value_to_wire(v)?);
    }
    let evidence_refs: Vec<String> = row
        .evidence_refs
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(WireRowOutput {
        fields,
        evidence_refs,
    })
}

/// Encodes a slice of [`Row`]s into canonical [`WireRowOutput`]s.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] if any row fails canonical wire encoding.
pub fn encode_rows_to_wire(rows: &[Row]) -> Result<Vec<WireRowOutput>, WasmAdapterError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(encode_row_to_wire(row)?);
    }
    Ok(out)
}

/// Decodes a [`WireRowInput`] into a typed runtime [`Row`] under `column_types`,
/// `profile`, and `tracker`.
///
/// # Errors
///
/// Returns [`WasmAdapterError`] on missing/unknown field type mismatch, bare unsafe
/// integer outside IEEE-754 safe range, nonfinite float, or exact budget exhaustion.
pub fn decode_row_from_wire(
    wire: &WireRowInput,
    column_types: &BTreeMap<String, SemanticType>,
    profile: NumericProfile,
    tracker: &mut ExactTracker,
) -> Result<Row, WasmAdapterError> {
    let mut fields = BTreeMap::new();
    for (field_id, raw) in &wire.fields {
        let semantic_type = column_types.get(field_id).copied();
        let val = decode_value_from_wire(field_id, raw, semantic_type, profile, tracker)?;
        fields.insert(field_id.clone(), val);
    }
    let evidence_refs: Vec<String> = wire
        .evidence_refs
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(Row::with_evidence(fields, evidence_refs))
}

fn decode_value_from_wire(
    field_id: &str,
    raw: &JsonValue,
    semantic_type: Option<SemanticType>,
    profile: NumericProfile,
    tracker: &mut ExactTracker,
) -> Result<Value, WasmAdapterError> {
    if raw.is_null() {
        return Ok(Value::Null);
    }
    if let Some(ty) = semantic_type {
        return decode_typed_value(field_id, raw, ty, tracker);
    }
    decode_untyped_value(field_id, raw, profile, tracker)
}

fn decode_typed_value(
    field_id: &str,
    raw: &JsonValue,
    ty: SemanticType,
    tracker: &mut ExactTracker,
) -> Result<Value, WasmAdapterError> {
    match ty {
        SemanticType::Null => Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("field {field_id:?} expects NULL"),
        )),
        SemanticType::Bool => raw.as_bool().map(Value::Bool).ok_or_else(|| {
            WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!("field {field_id:?} expects boolean"),
            )
        }),
        SemanticType::String | SemanticType::Timestamp => raw
            .as_str()
            .map(|s| Value::String(s.to_owned()))
            .ok_or_else(|| {
                WasmAdapterError::new(
                    WasmErrorCode::InvalidRequest,
                    format!("field {field_id:?} expects string"),
                )
            }),
        SemanticType::ExactInt => decode_exact_int_wire(field_id, raw, tracker),
        SemanticType::ExactRational => decode_exact_rational_wire(field_id, raw, tracker),
        SemanticType::Binary64Finite => decode_binary64_wire(field_id, raw),
    }
}

fn decode_untyped_value(
    field_id: &str,
    raw: &JsonValue,
    profile: NumericProfile,
    tracker: &mut ExactTracker,
) -> Result<Value, WasmAdapterError> {
    match raw {
        JsonValue::Null => Ok(Value::Null),
        JsonValue::Bool(b) => Ok(Value::Bool(*b)),
        JsonValue::String(s) => Ok(Value::String(s.clone())),
        JsonValue::Object(obj) => match obj.get("$type").and_then(JsonValue::as_str) {
            Some(EXACT_INT_TAG) => decode_exact_int_wire(field_id, raw, tracker),
            Some(EXACT_RATIONAL_TAG) => decode_exact_rational_wire(field_id, raw, tracker),
            Some(WIRE_BINARY64_TAG) => decode_binary64_wire(field_id, raw),
            other => Err(WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!("unsupported tagged value $type {other:?} for field {field_id:?}"),
            )),
        },
        JsonValue::Number(_) => match profile {
            NumericProfile::ExactV1 => decode_exact_int_wire(field_id, raw, tracker),
            NumericProfile::Binary64FiniteV1 => decode_binary64_wire(field_id, raw),
        },
        JsonValue::Array(_) => Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("array value is not supported for field {field_id:?}"),
        )),
    }
}

fn decode_exact_int_wire(
    field_id: &str,
    raw: &JsonValue,
    tracker: &mut ExactTracker,
) -> Result<Value, WasmAdapterError> {
    let canonical = if let Some(i) = raw.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!(
                    "field {field_id:?}: bare integer {i} outside IEEE-754 safe range must use {EXACT_INT_TAG:?} tag"
                ),
            ));
        }
        i.to_string()
    } else if raw.is_object() {
        let parsed = decode_exact_int(raw).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!("field {field_id:?}: invalid {EXACT_INT_TAG}: {e}"),
            )
        })?;
        parsed.as_str().to_owned()
    } else {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("field {field_id:?}: expected safe integer or tagged {EXACT_INT_TAG}"),
        ));
    };

    let big = ExactBigInt::parse_str(&canonical, tracker)
        .map_err(|e| WasmAdapterError::from_exact(&e))?;
    Ok(Value::ExactInt(big))
}

fn decode_exact_rational_wire(
    field_id: &str,
    raw: &JsonValue,
    tracker: &mut ExactTracker,
) -> Result<Value, WasmAdapterError> {
    let (num_str, den_str) = if let Some(i) = raw.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!(
                    "field {field_id:?}: bare integer {i} outside IEEE-754 safe range must use {EXACT_RATIONAL_TAG:?} tag"
                ),
            ));
        }
        (i.to_string(), "1".to_owned())
    } else if raw.is_object() {
        let parsed = decode_exact_rational(raw).map_err(|e| {
            WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!("field {field_id:?}: invalid {EXACT_RATIONAL_TAG}: {e}"),
            )
        })?;
        (parsed.num().to_owned(), parsed.den().to_owned())
    } else {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("field {field_id:?}: expected safe integer or tagged {EXACT_RATIONAL_TAG}"),
        ));
    };

    let num =
        ExactBigInt::parse_str(&num_str, tracker).map_err(|e| WasmAdapterError::from_exact(&e))?;
    let den =
        ExactBigInt::parse_str(&den_str, tracker).map_err(|e| WasmAdapterError::from_exact(&e))?;
    let rat = ExactBigRational::from_ints(&num, &den, tracker)
        .map_err(|e| WasmAdapterError::from_exact(&e))?;
    Ok(Value::ExactRational(rat))
}

fn decode_binary64_wire(field_id: &str, raw: &JsonValue) -> Result<Value, WasmAdapterError> {
    if let Some(obj) = raw.as_object() {
        if obj.len() != 2 || obj.get("$type").and_then(JsonValue::as_str) != Some(WIRE_BINARY64_TAG)
        {
            return Err(WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!("field {field_id:?}: invalid {WIRE_BINARY64_TAG} object"),
            ));
        }
        let lit = obj
            .get("value")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                WasmAdapterError::new(
                    WasmErrorCode::InvalidRequest,
                    format!("field {field_id:?}: {WIRE_BINARY64_TAG} value must be a string"),
                )
            })?;
        let parsed =
            binary64::parse_literal(lit, ConversionPolicy::RoundNearestTiesEven).map_err(|e| {
                WasmAdapterError::new(
                    WasmErrorCode::NonFiniteValue,
                    format!("field {field_id:?}: rejected binary64 literal {lit:?}: {e}"),
                )
            })?;
        return Ok(Value::Binary64Finite(parsed.value().to_f64()));
    }

    if let Some(i) = raw.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(WasmAdapterError::new(
                WasmErrorCode::InvalidRequest,
                format!("field {field_id:?}: bare integer outside IEEE-754 safe range"),
            ));
        }
    } else if raw.as_u64().is_some() {
        return Err(WasmAdapterError::new(
            WasmErrorCode::InvalidRequest,
            format!("field {field_id:?}: bare integer outside IEEE-754 safe range"),
        ));
    }

    let f = raw.as_f64().ok_or_else(|| {
        WasmAdapterError::new(
            WasmErrorCode::NonFiniteValue,
            format!("field {field_id:?}: expected finite binary64 number"),
        )
    })?;
    let finite = binary64::from_f64_normalized(f, "wire_decode").map_err(|e| {
        WasmAdapterError::new(
            WasmErrorCode::NonFiniteValue,
            format!("field {field_id:?}: non-finite binary64 value rejected: {e}"),
        )
    })?;
    Ok(Value::Binary64Finite(finite.to_f64()))
}

/// Helper building a tagged `ken.int/v1` JSON value for callers constructing requests.
#[must_use]
pub fn tagged_int_json(decimal: &str) -> JsonValue {
    json!({
        "$type": EXACT_INT_TAG,
        "value": decimal,
    })
}

/// Helper building a tagged `ken.rational/v1` JSON value for callers constructing requests.
#[must_use]
pub fn tagged_rational_json(num: &str, den: &str) -> JsonValue {
    json!({
        "$type": EXACT_RATIONAL_TAG,
        "num": num,
        "den": den,
    })
}

/// Helper building a tagged `ken.binary64/v1` JSON literal for testing `-0.0` normalization
/// and nonfinite rejection across the JSON/WASM boundary.
#[must_use]
pub fn tagged_binary64_json(literal: &str) -> JsonValue {
    json!({
        "$type": WIRE_BINARY64_TAG,
        "value": literal,
    })
}
