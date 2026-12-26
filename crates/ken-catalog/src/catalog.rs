//! `wesley-data-catalog/v2` schema types, strict loading, validation, and canonical digests (`S01`, `D01`–`D06`).

use std::collections::BTreeSet;

use ken_canon::{CanonError, decode_strict_json, domain_digest_hex};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wesley_ir::SemanticProfileId;

/// Required `format` tag for every `wesley-data-catalog/v2` document.
pub const CATALOG_V2_FORMAT: &str = "wesley-data-catalog/v2";

/// Domain separator used when hashing canonical `wesley-data-catalog/v2` documents.
pub const CATALOG_V2_DOMAIN: &str = "wesley-data-catalog/v2";

/// Closed set of recognized catalog law identifiers (`D01`–`D06`, `S01`).
pub const SUPPORTED_LAW_IDS: &[&str] = &["D01", "D02", "D03", "D04", "D05", "D06", "S01"];

/// Returns `true` if `law_id` is in [`SUPPORTED_LAW_IDS`].
#[must_use]
pub fn is_supported_law_id(law_id: &str) -> bool {
    SUPPORTED_LAW_IDS.contains(&law_id)
}

/// Errors returned when decoding, validating, or digesting a [`CatalogV2`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CatalogError {
    /// Strict JSON decoding or canonical JCS framing failed.
    #[error("canonical catalog encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// JSON deserialization failed (including unknown fields, invalid enums, or missing fields).
    #[error("invalid catalog shape: {0}")]
    InvalidShape(String),
    /// `format` tag did not equal [`CATALOG_V2_FORMAT`].
    #[error("unsupported catalog format {found:?}; expected {CATALOG_V2_FORMAT:?}")]
    UnsupportedFormat {
        /// Format tag found in the input.
        found: String,
    },
    /// Required identifier or string value was empty or whitespace-only.
    #[error("field {context} must not be empty")]
    EmptyIdentifier {
        /// Context path identifying the empty field.
        context: String,
    },
    /// `numericProfiles` was empty.
    #[error("numericProfiles must declare at least one supported profile")]
    EmptyNumericProfiles,
    /// An unsupported numeric profile identifier was declared.
    #[error("unsupported numeric profile {found:?}")]
    UnsupportedNumericProfile {
        /// Unrecognized profile identifier.
        found: String,
    },
    /// Duplicate entry appeared where uniqueness is required.
    #[error("duplicate {kind} {value:?} in {context}")]
    DuplicateEntry {
        /// Category of duplicate entry.
        kind: &'static str,
        /// Duplicate value.
        value: String,
        /// Context path containing the duplicate.
        context: String,
    },
    /// Unknown catalog law identifier outside `D01`–`D06`, `S01`.
    #[error("unknown law id {law_id:?}; expected one of {SUPPORTED_LAW_IDS:?}")]
    UnknownLawId {
        /// Offending law identifier.
        law_id: String,
    },
    /// Relation declared an empty grain tuple.
    #[error("relation {relation:?} must declare a non-empty grain")]
    MalformedGrain {
        /// Relation name.
        relation: String,
        /// Explanation of why the grain is malformed.
        reason: String,
    },
    /// A grain dimension or `additiveAcross` entry was not declared properly.
    #[error("relation {relation:?} field {field_id:?} references unknown dimension {dimension:?}")]
    UnknownDimension {
        /// Relation name.
        relation: String,
        /// Field whose `additiveAcross` referenced the unknown dimension.
        field_id: String,
        /// Missing dimension name.
        dimension: String,
    },
    /// A measure law conflicts with its `additiveAcross` or `zeroDenominator` declaration.
    #[error("relation {relation:?} field {field_id:?} has incompatible law {law:?}: {reason}")]
    IncompatibleLaw {
        /// Relation name.
        relation: String,
        /// Offending field ID.
        field_id: String,
        /// Declared measure law.
        law: MeasureLaw,
        /// Explanation of the incompatibility.
        reason: &'static str,
    },
    /// Currency code was not a 3-letter uppercase ASCII ISO-4217 code.
    #[error("relation {relation:?} field {field_id:?} has invalid currency code {currency:?}")]
    InvalidCurrency {
        /// Relation name.
        relation: String,
        /// Offending field ID.
        field_id: String,
        /// Invalid currency code value.
        currency: String,
    },
}

/// Logical data layer for a catalog relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelationLayer {
    /// Raw append-only evidence layer.
    Bronze,
    /// Canonical resolved grain layer.
    Silver,
    /// Derived analytical layer.
    Gold,
}

/// Measure aggregation law declared in `wesley-data-catalog/v2` (`S01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MeasureLaw {
    /// Additive under `SUM` across declared `additiveAcross` dimensions.
    Sum,
    /// Not additive under `SUM` (e.g. unique visitors, precomputed rates).
    NonAdditive,
    /// Derived ratio defined by numerator/denominator sufficient statistics.
    Ratio,
}

/// Temporal role declared on a time-valued field (`S01`, `S03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TemporalRole {
    /// Time the underlying domain event occurred.
    EventTime,
    /// Time the observation or receipt was recorded.
    ObservationTime,
}

/// Zero-denominator policy for ratio measures (`S04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ZeroDenominatorPolicy {
    /// Return `NULL` when the rolled-up denominator is zero.
    Null,
}

/// Semantic type annotation attached to a catalog field (`S01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SemanticTypeV2 {
    /// Nominal quantity kind (e.g. `"PageViewCount"`, `"UniqueVisitorCount"`).
    pub quantity_kind: String,
    /// Unit of measurement (e.g. `"count"`, `"bytes"`, `"ms"`).
    pub unit: String,
    /// Optional ISO-4217 currency code (e.g. `"USD"`, `"EUR"`).
    pub currency: Option<String>,
    /// Optional temporal role (`EVENT_TIME` or `OBSERVATION_TIME`).
    pub temporal_role: Option<TemporalRole>,
    /// Measure aggregation law governing `SUM` and rollup.
    pub law: MeasureLaw,
    /// Grain dimensions across which `SUM` is declared lawful.
    pub additive_across: Vec<String>,
    /// Optional zero-denominator policy (permitted only when `law` is `RATIO`).
    pub zero_denominator: Option<ZeroDenominatorPolicy>,
}

/// Field definition inside a [`RelationV2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldV2 {
    /// Stable field identifier unique within the enclosing relation.
    pub id: String,
    /// Physical storage type name (e.g. `"Int64"`, `"String"`, `"Float64"`).
    pub physical_type: String,
    /// Explicit semantic type metadata (no implicit defaults).
    pub semantic_type: SemanticTypeV2,
}

/// Relation definition inside a [`CatalogV2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelationV2 {
    /// Unique relation name.
    pub name: String,
    /// Logical data layer (`bronze`, `silver`, or `gold`).
    pub layer: RelationLayer,
    /// Ordered non-null grain dimension field IDs.
    pub grain: Vec<String>,
    /// Explicit field definitions including semantic types.
    pub fields: Vec<FieldV2>,
}

/// Top-level `wesley-data-catalog/v2` artifact (`RFC-00` §I03, `RFC-01` §S01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogV2 {
    /// Format identifier (must equal [`CATALOG_V2_FORMAT`]).
    pub format: String,
    /// Versioned semantic profile identifier validated via `wesley-ir`.
    pub semantic_profile: SemanticProfileId,
    /// Supported numeric profile identifiers enabled for this catalog.
    pub numeric_profiles: Vec<String>,
    /// Catalog law identifiers asserted and validated (`D01`–`D06`, `S01`).
    pub law_ids: Vec<String>,
    /// Declared relations with grains and field semantic types.
    pub relations: Vec<RelationV2>,
}

/// Decodes and validates a `wesley-data-catalog/v2` JSON document.
///
/// Uses [`ken_canon::decode_strict_json`] before deserialization so duplicate
/// object keys, invalid UTF-8, NUL characters, and unsafe untagged integers are
/// rejected before any schema check runs.
///
/// # Errors
///
/// Returns [`CatalogError`] if the JSON is malformed, contains unknown fields,
/// fails strict canonical decoding, or violates any `wesley-data-catalog/v2`
/// grain, dimension, semantic type, profile, or law ID rule.
pub fn load_catalog_v2_json(input: &str) -> Result<CatalogV2, CatalogError> {
    let value = decode_strict_json(input.as_bytes())?;
    let catalog: CatalogV2 =
        serde_json::from_value(value).map_err(|err| CatalogError::InvalidShape(err.to_string()))?;
    validate_catalog_v2(&catalog)?;
    Ok(catalog)
}

/// Validates an in-memory [`CatalogV2`] against all `wesley-data-catalog/v2` invariants.
///
/// # Errors
///
/// Returns [`CatalogError`] on unsupported format, invalid profiles, unknown or
/// duplicate law IDs, malformed grains, unknown dimensions, invalid currency
/// codes, or incompatible measure laws.
pub fn validate_catalog_v2(catalog: &CatalogV2) -> Result<(), CatalogError> {
    if catalog.format != CATALOG_V2_FORMAT {
        return Err(CatalogError::UnsupportedFormat {
            found: catalog.format.clone(),
        });
    }

    if catalog.numeric_profiles.is_empty() {
        return Err(CatalogError::EmptyNumericProfiles);
    }
    let mut seen_profiles = BTreeSet::new();
    for profile in &catalog.numeric_profiles {
        if profile != EXACT_PROFILE_ID && profile != KEN_BINARY64_PROFILE_ID {
            return Err(CatalogError::UnsupportedNumericProfile {
                found: profile.clone(),
            });
        }
        if !seen_profiles.insert(profile.as_str()) {
            return Err(CatalogError::DuplicateEntry {
                kind: "numeric profile",
                value: profile.clone(),
                context: "numericProfiles".to_owned(),
            });
        }
    }

    let mut seen_laws = BTreeSet::new();
    for law_id in &catalog.law_ids {
        if !is_supported_law_id(law_id) {
            return Err(CatalogError::UnknownLawId {
                law_id: law_id.clone(),
            });
        }
        if !seen_laws.insert(law_id.as_str()) {
            return Err(CatalogError::DuplicateEntry {
                kind: "law id",
                value: law_id.clone(),
                context: "lawIds".to_owned(),
            });
        }
    }

    let mut seen_relations = BTreeSet::new();
    for relation in &catalog.relations {
        require_non_empty(&relation.name, "relations[].name")?;
        if !seen_relations.insert(relation.name.as_str()) {
            return Err(CatalogError::DuplicateEntry {
                kind: "relation",
                value: relation.name.clone(),
                context: "relations".to_owned(),
            });
        }
        validate_relation(relation)?;
    }

    Ok(())
}

/// Computes the domain-separated canonical SHA-256 hex digest of a validated [`CatalogV2`].
///
/// Frames the payload as `SHA256(UTF8("wesley-data-catalog/v2") || 0x00 || JCS(catalog))`.
///
/// # Errors
///
/// Returns [`CatalogError`] if validation fails, serialization fails, or JCS
/// framing rejects the value.
pub fn catalog_digest_hex(catalog: &CatalogV2) -> Result<String, CatalogError> {
    validate_catalog_v2(catalog)?;
    let value =
        serde_json::to_value(catalog).map_err(|err| CatalogError::InvalidShape(err.to_string()))?;
    Ok(domain_digest_hex(CATALOG_V2_DOMAIN, &value)?)
}

fn validate_relation(relation: &RelationV2) -> Result<(), CatalogError> {
    if relation.grain.is_empty() {
        return Err(CatalogError::MalformedGrain {
            relation: relation.name.clone(),
            reason: "grain tuple must contain at least one dimension".to_owned(),
        });
    }

    let mut field_ids = BTreeSet::new();
    for field in &relation.fields {
        let field_ctx = format!("relations.{}.fields[].id", relation.name);
        require_non_empty(&field.id, &field_ctx)?;
        if !field_ids.insert(field.id.as_str()) {
            return Err(CatalogError::DuplicateEntry {
                kind: "field",
                value: field.id.clone(),
                context: format!("relations.{}.fields", relation.name),
            });
        }
        let type_ctx = format!(
            "relations.{}.fields.{}.physicalType",
            relation.name, field.id
        );
        require_non_empty(&field.physical_type, &type_ctx)?;
    }

    let mut grain_set = BTreeSet::new();
    for dim in &relation.grain {
        if dim.trim().is_empty() {
            return Err(CatalogError::MalformedGrain {
                relation: relation.name.clone(),
                reason: "grain dimension must not be empty or whitespace-only".to_owned(),
            });
        }
        if !grain_set.insert(dim.as_str()) {
            return Err(CatalogError::MalformedGrain {
                relation: relation.name.clone(),
                reason: format!("duplicate grain dimension {dim:?}"),
            });
        }
        if !field_ids.contains(dim.as_str()) {
            return Err(CatalogError::MalformedGrain {
                relation: relation.name.clone(),
                reason: format!("grain dimension {dim:?} is not declared in relation fields"),
            });
        }
    }

    for field in &relation.fields {
        validate_semantic_type(&relation.name, field, &grain_set)?;
    }

    Ok(())
}

fn validate_semantic_type(
    relation: &str,
    field: &FieldV2,
    grain_set: &BTreeSet<&str>,
) -> Result<(), CatalogError> {
    let sem = &field.semantic_type;
    let base = format!("relations.{relation}.fields.{}.semanticType", field.id);
    require_non_empty(&sem.quantity_kind, &format!("{base}.quantityKind"))?;
    require_non_empty(&sem.unit, &format!("{base}.unit"))?;

    if let Some(currency) = &sem.currency
        && (currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()))
    {
        return Err(CatalogError::InvalidCurrency {
            relation: relation.to_owned(),
            field_id: field.id.clone(),
            currency: currency.clone(),
        });
    }

    match sem.law {
        MeasureLaw::Sum => {
            if sem.zero_denominator.is_some() {
                return Err(CatalogError::IncompatibleLaw {
                    relation: relation.to_owned(),
                    field_id: field.id.clone(),
                    law: sem.law,
                    reason: "zeroDenominator is permitted only for RATIO measures",
                });
            }
        }
        MeasureLaw::NonAdditive => {
            if !sem.additive_across.is_empty() {
                return Err(CatalogError::IncompatibleLaw {
                    relation: relation.to_owned(),
                    field_id: field.id.clone(),
                    law: sem.law,
                    reason: "NON_ADDITIVE measures must have empty additiveAcross",
                });
            }
            if sem.zero_denominator.is_some() {
                return Err(CatalogError::IncompatibleLaw {
                    relation: relation.to_owned(),
                    field_id: field.id.clone(),
                    law: sem.law,
                    reason: "zeroDenominator is permitted only for RATIO measures",
                });
            }
        }
        MeasureLaw::Ratio => {
            if !sem.additive_across.is_empty() {
                return Err(CatalogError::IncompatibleLaw {
                    relation: relation.to_owned(),
                    field_id: field.id.clone(),
                    law: sem.law,
                    reason: "RATIO measures must roll up via sufficient statistics, not additiveAcross",
                });
            }
            if sem.zero_denominator.is_none() {
                return Err(CatalogError::IncompatibleLaw {
                    relation: relation.to_owned(),
                    field_id: field.id.clone(),
                    law: sem.law,
                    reason: "RATIO measures must declare an explicit zeroDenominator policy",
                });
            }
        }
    }

    let mut seen_dims = BTreeSet::new();
    for dim in &sem.additive_across {
        require_non_empty(dim, &format!("{base}.additiveAcross[]"))?;
        if !seen_dims.insert(dim.as_str()) {
            return Err(CatalogError::DuplicateEntry {
                kind: "additiveAcross dimension",
                value: dim.clone(),
                context: format!("{base}.additiveAcross"),
            });
        }
        if !grain_set.contains(dim.as_str()) {
            return Err(CatalogError::UnknownDimension {
                relation: relation.to_owned(),
                field_id: field.id.clone(),
                dimension: dim.clone(),
            });
        }
    }

    Ok(())
}

fn require_non_empty(value: &str, context: &str) -> Result<(), CatalogError> {
    if value.trim().is_empty() {
        return Err(CatalogError::EmptyIdentifier {
            context: context.to_owned(),
        });
    }
    Ok(())
}
