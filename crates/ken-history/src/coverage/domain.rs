//! Typed Silver field extraction, domain validation, and 3-valued predicate evaluation (`F04`).
//!
//! This module owns decoding resolved [`crate::resolve::SilverRow`] payloads against
//! declared [`TypedFieldRef`] schemas, validating [`PopulationDomain`] consistency,
//! and evaluating exact typed membership predicates after Bronze-to-Silver resolution.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{
    ExactInt, ExactRational, MAX_SAFE_INT, MIN_SAFE_INT, decode_exact_int, decode_exact_rational,
};
use ken_compiler::SemanticType;
use ken_compiler::evidence::{
    CanonicalValue, EvidenceLimits, FieldEquality, FieldInterval, FieldKeySet, FieldNullConstraint,
    NullConstraintKind, PopulationDomain, TemporalAxis, TypedFieldRef,
};
use serde_json::{Map, Value};

use crate::coverage::error::CoverageError;

/// Validated, canonically sorted field and domain binding for segment reconstruction.
pub(crate) struct ValidatedDomainBinding {
    pub(crate) fields: Vec<TypedFieldRef>,
    pub(crate) grain_set: BTreeSet<String>,
    pub(crate) domain: PopulationDomain,
}

/// Validates field declarations, grain membership, temporal axis agreement, and
/// typed domain bounds, returning canonically ordered fields and domain.
pub(crate) fn validate_and_canonicalize_binding(
    grain: &[String],
    fields: &[TypedFieldRef],
    domain: &PopulationDomain,
    temporal_axis: Option<&TemporalAxis>,
) -> Result<ValidatedDomainBinding, CoverageError> {
    if grain.is_empty() {
        return Err(spec_err("segment grain must not be empty"));
    }
    if fields.is_empty() {
        return Err(spec_err("segment fields must not be empty"));
    }

    let limits = &EvidenceLimits::DEFAULT;
    if fields.len() > limits.max_fields_per_record {
        return Err(spec_err(format!(
            "segment declares {} fields, exceeding maxFieldsPerRecord ({})",
            fields.len(),
            limits.max_fields_per_record
        )));
    }

    let mut field_map = BTreeMap::new();
    for field in fields {
        if field.field_id.trim().is_empty()
            || field.field_id.as_bytes().contains(&0)
            || field.field_id.len() > limits.max_identifier_bytes
        {
            return Err(spec_err(
                "field_id must be non-empty, NUL-free, and within maxIdentifierBytes",
            ));
        }
        if let Some(unit) = field.unit.as_deref()
            && (unit.trim().is_empty()
                || unit.as_bytes().contains(&0)
                || unit.len() > limits.max_identifier_bytes)
        {
            return Err(spec_err(format!(
                "field `{}` has invalid unit metadata",
                field.field_id
            )));
        }
        if let Some(code) = field.currency.as_deref() {
            let valid = code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase());
            if !valid {
                return Err(spec_err(format!(
                    "field `{}` has invalid ISO-4217 currency code `{code}` (expected 3 uppercase ASCII letters)",
                    field.field_id
                )));
            }
        }
        if field_map
            .insert(field.field_id.clone(), field.clone())
            .is_some()
        {
            return Err(spec_err(format!(
                "duplicate field_id `{}` in segment specification",
                field.field_id
            )));
        }
    }

    let mut grain_set = BTreeSet::new();
    for g in grain {
        if !grain_set.insert(g.clone()) {
            return Err(spec_err(format!("duplicate grain dimension `{g}`")));
        }
        if !field_map.contains_key(g.as_str()) {
            return Err(spec_err(format!(
                "grain dimension `{g}` is not declared in segment fields"
            )));
        }
    }

    validate_temporal_axis(temporal_axis, domain, &field_map)?;
    let canonical_domain = validate_and_canonicalize_domain(domain, &field_map)?;
    let canonical_fields: Vec<TypedFieldRef> = field_map.values().cloned().collect();

    Ok(ValidatedDomainBinding {
        fields: canonical_fields,
        grain_set,
        domain: canonical_domain,
    })
}

/// Decodes all declared fields from a resolved Silver row JSON object into typed
/// [`CanonicalValue`] entries, enforcing non-null grain dimensions and exact types.
pub(crate) fn extract_typed_row_fields(
    fact_id: &str,
    obj: &Map<String, Value>,
    binding: &ValidatedDomainBinding,
) -> Result<BTreeMap<String, CanonicalValue>, CoverageError> {
    let mut values = BTreeMap::new();
    for field in &binding.fields {
        let Some(raw) = obj.get(&field.field_id) else {
            return Err(CoverageError::MissingField {
                fact_id: fact_id.to_owned(),
                field_id: field.field_id.clone(),
            });
        };
        let canonical = decode_field_value(fact_id, &field.field_id, field.semantic_type, raw)?;
        if matches!(canonical, CanonicalValue::Null) && binding.grain_set.contains(&field.field_id)
        {
            return Err(CoverageError::NullGrainField {
                fact_id: fact_id.to_owned(),
                field_id: field.field_id.clone(),
            });
        }
        values.insert(field.field_id.clone(), canonical);
    }
    Ok(values)
}

/// Evaluates a validated [`PopulationDomain`] against a resolved row's typed field values
/// under SQL 3-valued logic (NULL never satisfies equality, key-set, or interval predicates).
pub(crate) fn domain_matches(
    values: &BTreeMap<String, CanonicalValue>,
    domain: &PopulationDomain,
) -> bool {
    if domain.unrestricted {
        return true;
    }

    for eq in &domain.equalities {
        let Some(actual) = values.get(&eq.field_id) else {
            return false;
        };
        if !canonical_values_equal(actual, &eq.value) {
            return false;
        }
    }

    for ks in &domain.key_sets {
        let Some(actual) = values.get(&ks.field_id) else {
            return false;
        };
        if !ks.values.iter().any(|v| canonical_values_equal(actual, v)) {
            return false;
        }
    }

    for interval in &domain.intervals {
        let Some(actual) = values.get(&interval.field_id) else {
            return false;
        };
        if !matches_interval(actual, interval) {
            return false;
        }
    }

    for nc in &domain.null_constraints {
        let Some(actual) = values.get(&nc.field_id) else {
            return false;
        };
        let is_null = matches!(actual, CanonicalValue::Null);
        match nc.constraint {
            NullConstraintKind::IsNull if !is_null => return false,
            NullConstraintKind::IsNotNull if is_null => return false,
            NullConstraintKind::IsNull | NullConstraintKind::IsNotNull => {}
        }
    }

    true
}

fn validate_temporal_axis(
    temporal_axis: Option<&TemporalAxis>,
    domain: &PopulationDomain,
    field_map: &BTreeMap<String, TypedFieldRef>,
) -> Result<(), CoverageError> {
    if let Some(axis) = temporal_axis {
        let Some(field) = field_map.get(&axis.field_id) else {
            return Err(spec_err(format!(
                "temporal_axis field `{}` is not declared in segment fields",
                axis.field_id
            )));
        };
        if field.temporal_role != Some(axis.temporal_role) {
            return Err(spec_err(format!(
                "temporal_axis role {:?} disagrees with field `{}` role {:?}",
                axis.temporal_role, axis.field_id, field.temporal_role
            )));
        }
        if let Some(domain_role) = domain.temporal_role
            && domain_role != axis.temporal_role
        {
            return Err(spec_err(format!(
                "domain temporal_role {domain_role:?} disagrees with temporal_axis role {:?}",
                axis.temporal_role
            )));
        }
    }
    Ok(())
}

fn validate_and_canonicalize_domain(
    domain: &PopulationDomain,
    field_map: &BTreeMap<String, TypedFieldRef>,
) -> Result<PopulationDomain, CoverageError> {
    let has_predicates = !domain.equalities.is_empty()
        || !domain.key_sets.is_empty()
        || !domain.intervals.is_empty()
        || !domain.null_constraints.is_empty();
    if domain.unrestricted && has_predicates {
        return Err(spec_err(
            "unrestricted domain must not declare predicate constraints",
        ));
    }
    if !domain.unrestricted && !has_predicates {
        return Err(spec_err(
            "restricted domain must declare at least one predicate constraint",
        ));
    }

    let equalities = validate_equalities(&domain.equalities, field_map)?;
    let key_sets = validate_key_sets(&domain.key_sets, field_map)?;
    let intervals = validate_intervals(&domain.intervals, domain.temporal_role, field_map)?;
    let null_constraints = validate_null_constraints(&domain.null_constraints, field_map)?;

    Ok(PopulationDomain {
        equalities,
        key_sets,
        intervals,
        null_constraints,
        temporal_role: domain.temporal_role,
        unrestricted: domain.unrestricted,
    })
}

fn validate_equalities(
    items: &[FieldEquality],
    field_map: &BTreeMap<String, TypedFieldRef>,
) -> Result<Vec<FieldEquality>, CoverageError> {
    let mut by_field: BTreeMap<String, FieldEquality> = BTreeMap::new();
    for item in items {
        let field = lookup_field(field_map, &item.field_id)?;
        item.value
            .validate_against_schema(field.semantic_type, false, "domain.equalities")?;
        if by_field
            .insert(item.field_id.clone(), item.clone())
            .is_some()
        {
            return Err(spec_err(format!(
                "duplicate equality predicate for field `{}`",
                item.field_id
            )));
        }
    }
    Ok(by_field.into_values().collect())
}

fn validate_key_sets(
    items: &[FieldKeySet],
    field_map: &BTreeMap<String, TypedFieldRef>,
) -> Result<Vec<FieldKeySet>, CoverageError> {
    let mut by_field: BTreeMap<String, FieldKeySet> = BTreeMap::new();
    for item in items {
        let field = lookup_field(field_map, &item.field_id)?;
        if item.values.is_empty() {
            return Err(spec_err(format!(
                "key_set for field `{}` must not be empty",
                item.field_id
            )));
        }
        let mut keyed: BTreeMap<Vec<u8>, CanonicalValue> = BTreeMap::new();
        for val in &item.values {
            val.validate_against_schema(field.semantic_type, false, "domain.keySets")?;
            let bytes = val.canonical_jcs_bytes("domain.keySets")?;
            if keyed.insert(bytes, val.clone()).is_some() {
                return Err(spec_err(format!(
                    "duplicate member in key_set for field `{}`",
                    item.field_id
                )));
            }
        }
        if by_field
            .insert(
                item.field_id.clone(),
                FieldKeySet {
                    field_id: item.field_id.clone(),
                    values: keyed.into_values().collect(),
                },
            )
            .is_some()
        {
            return Err(spec_err(format!(
                "duplicate key_set predicate for field `{}`",
                item.field_id
            )));
        }
    }
    Ok(by_field.into_values().collect())
}

fn validate_intervals(
    items: &[FieldInterval],
    domain_role: Option<ken_compiler::TemporalRole>,
    field_map: &BTreeMap<String, TypedFieldRef>,
) -> Result<Vec<FieldInterval>, CoverageError> {
    let mut by_field: BTreeMap<String, FieldInterval> = BTreeMap::new();
    for item in items {
        let field = lookup_field(field_map, &item.field_id)?;
        if item.lower_inclusive.is_none() && item.upper_exclusive.is_none() {
            return Err(spec_err(format!(
                "interval for field `{}` must declare lower_inclusive or upper_exclusive",
                item.field_id
            )));
        }
        if let Some(lower) = &item.lower_inclusive {
            lower.validate_against_schema(field.semantic_type, false, "domain.intervals.lower")?;
        }
        if let Some(upper) = &item.upper_exclusive {
            upper.validate_against_schema(field.semantic_type, false, "domain.intervals.upper")?;
        }
        if let (Some(lower), Some(upper)) = (&item.lower_inclusive, &item.upper_exclusive)
            && compare_canonical_values(lower, upper) != Some(Ordering::Less)
        {
            return Err(spec_err(format!(
                "interval for field `{}` must satisfy lower_inclusive < upper_exclusive",
                item.field_id
            )));
        }
        if let (Some(expected_role), Some(field_role)) = (domain_role, field.temporal_role)
            && expected_role != field_role
        {
            return Err(spec_err(format!(
                "interval field `{}` temporal_role {field_role:?} disagrees with domain role {expected_role:?}",
                item.field_id
            )));
        }
        if by_field
            .insert(item.field_id.clone(), item.clone())
            .is_some()
        {
            return Err(spec_err(format!(
                "duplicate interval predicate for field `{}`",
                item.field_id
            )));
        }
    }
    Ok(by_field.into_values().collect())
}

fn validate_null_constraints(
    items: &[FieldNullConstraint],
    field_map: &BTreeMap<String, TypedFieldRef>,
) -> Result<Vec<FieldNullConstraint>, CoverageError> {
    let mut by_field: BTreeMap<String, FieldNullConstraint> = BTreeMap::new();
    for item in items {
        let _ = lookup_field(field_map, &item.field_id)?;
        if by_field
            .insert(item.field_id.clone(), item.clone())
            .is_some()
        {
            return Err(spec_err(format!(
                "duplicate null constraint for field `{}`",
                item.field_id
            )));
        }
    }
    Ok(by_field.into_values().collect())
}

fn lookup_field<'a>(
    field_map: &'a BTreeMap<String, TypedFieldRef>,
    field_id: &str,
) -> Result<&'a TypedFieldRef, CoverageError> {
    field_map
        .get(field_id)
        .ok_or_else(|| spec_err(format!("domain references undeclared field `{field_id}`")))
}

fn decode_field_value(
    fact_id: &str,
    field_id: &str,
    semantic_type: SemanticType,
    raw: &Value,
) -> Result<CanonicalValue, CoverageError> {
    if raw.is_null() {
        return Ok(CanonicalValue::Null);
    }
    let mismatch = |reason: &str| CoverageError::FieldTypeMismatch {
        fact_id: fact_id.to_owned(),
        field_id: field_id.to_owned(),
        reason: reason.to_owned(),
    };
    match semantic_type {
        SemanticType::Bool => raw
            .as_bool()
            .map(CanonicalValue::Bool)
            .ok_or_else(|| mismatch("expected boolean")),
        SemanticType::String | SemanticType::Timestamp => {
            let s = raw.as_str().ok_or_else(|| mismatch("expected string"))?;
            if s.as_bytes().contains(&0) {
                return Err(mismatch("string must not contain NUL"));
            }
            Ok(CanonicalValue::String(s.to_owned()))
        }
        SemanticType::ExactInt => decode_exact_int_value(raw, &mismatch),
        SemanticType::ExactRational => decode_exact_rational_value(raw, &mismatch),
        SemanticType::Binary64Finite => decode_binary64_value(raw, &mismatch),
        SemanticType::Null => Err(mismatch("expected NULL")),
    }
}

fn decode_exact_int_value(
    raw: &Value,
    mismatch: &impl Fn(&str) -> CoverageError,
) -> Result<CanonicalValue, CoverageError> {
    if let Some(i) = raw.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(mismatch("untagged integer outside IEEE-754 safe range"));
        }
        let parsed = ExactInt::parse(&i.to_string()).map_err(|e| mismatch(&e.to_string()))?;
        return Ok(CanonicalValue::ExactInt(parsed));
    }
    if raw.is_object() {
        let parsed = decode_exact_int(raw).map_err(|e| mismatch(&e.to_string()))?;
        return Ok(CanonicalValue::ExactInt(parsed));
    }
    Err(mismatch("expected safe integer or tagged ken.int/v1"))
}

fn decode_exact_rational_value(
    raw: &Value,
    mismatch: &impl Fn(&str) -> CoverageError,
) -> Result<CanonicalValue, CoverageError> {
    if let Some(i) = raw.as_i64() {
        if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
            return Err(mismatch("untagged integer outside IEEE-754 safe range"));
        }
        let r = ExactRational::from_i128(i128::from(i), 1).map_err(|e| mismatch(&e.to_string()))?;
        return Ok(CanonicalValue::ExactRational(r));
    }
    if raw.is_object() {
        let parsed = decode_exact_rational(raw).map_err(|e| mismatch(&e.to_string()))?;
        return Ok(CanonicalValue::ExactRational(parsed));
    }
    Err(mismatch("expected safe integer or tagged ken.rational/v1"))
}

fn decode_binary64_value(
    raw: &Value,
    mismatch: &impl Fn(&str) -> CoverageError,
) -> Result<CanonicalValue, CoverageError> {
    let f = raw
        .as_f64()
        .ok_or_else(|| mismatch("expected finite binary64 number"))?;
    if !f.is_finite() {
        return Err(mismatch("nonfinite binary64 number is forbidden"));
    }
    Ok(CanonicalValue::Binary64Finite(if f == 0.0 {
        0.0
    } else {
        f
    }))
}

fn matches_interval(actual: &CanonicalValue, interval: &FieldInterval) -> bool {
    if matches!(actual, CanonicalValue::Null) {
        return false;
    }
    if let Some(lower) = &interval.lower_inclusive {
        match compare_canonical_values(actual, lower) {
            Some(Ordering::Greater | Ordering::Equal) => {}
            _ => return false,
        }
    }
    if let Some(upper) = &interval.upper_exclusive {
        match compare_canonical_values(actual, upper) {
            Some(Ordering::Less) => {}
            _ => return false,
        }
    }
    true
}

fn canonical_values_equal(a: &CanonicalValue, b: &CanonicalValue) -> bool {
    compare_canonical_values(a, b) == Some(Ordering::Equal)
}

fn compare_canonical_values(a: &CanonicalValue, b: &CanonicalValue) -> Option<Ordering> {
    match (a, b) {
        (CanonicalValue::Bool(x), CanonicalValue::Bool(y)) => Some(x.cmp(y)),
        (CanonicalValue::String(x), CanonicalValue::String(y)) => Some(x.cmp(y)),
        (CanonicalValue::ExactInt(x), CanonicalValue::ExactInt(y)) => Some(compare_exact_int(x, y)),
        (CanonicalValue::ExactRational(x), CanonicalValue::ExactRational(y)) => {
            Some(compare_exact_rational(x, y))
        }
        (CanonicalValue::Binary64Finite(x), CanonicalValue::Binary64Finite(y)) => {
            let nx = if *x == 0.0 { 0.0 } else { *x };
            let ny = if *y == 0.0 { 0.0 } else { *y };
            Some(nx.total_cmp(&ny))
        }
        _ => None,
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

fn spec_err(reason: impl Into<String>) -> CoverageError {
    CoverageError::InvalidSegmentSpec {
        reason: reason.into(),
    }
}
