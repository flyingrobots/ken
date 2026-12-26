//! Compatibility loader, digest guard, and version-upgrade refusal (`G2C-2`: `I02`, `D07`–`D11`).
//!
//! Preserves explicit decoding of legacy `wesley-data-catalog/v1` catalogs
//! without weakening `wesley-data-catalog/v2` strictness, prevents relabeling
//! digests across catalog format domains, and refuses silent `v3`→`v4` (or
//! unknown format) interpretation with typed errors.

use std::collections::BTreeSet;

use ken_canon::{CanonError, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::catalog::{
    CATALOG_V2_DOMAIN, CATALOG_V2_FORMAT, CatalogError, CatalogV2, RelationLayer,
    catalog_digest_hex, validate_catalog_v2,
};

/// Format tag for legacy `wesley-data-catalog/v1` documents.
pub const CATALOG_V1_FORMAT: &str = "wesley-data-catalog/v1";

/// Domain separator used when hashing canonical `wesley-data-catalog/v1` documents.
pub const CATALOG_V1_DOMAIN: &str = "wesley-data-catalog/v1";

/// Format tag for `wesley-data-catalog/v3` documents (must not silently upgrade to v4).
pub const CATALOG_V3_FORMAT: &str = "wesley-data-catalog/v3";

/// Format tag for `wesley-data-catalog/v4` documents.
pub const CATALOG_V4_FORMAT: &str = "wesley-data-catalog/v4";

/// Errors returned by compatibility decoding, digest domain guards, or upgrade checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CompatError {
    /// Strict JSON decoding or canonical JCS framing failed.
    #[error("canonical catalog encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Validation or digesting of a `wesley-data-catalog/v2` document failed.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    /// JSON deserialization failed (unknown fields, missing fields, or wrong types).
    #[error("invalid catalog shape: {0}")]
    InvalidShape(String),
    /// Top-level JSON value was not an object with a string `format` field.
    #[error("catalog document must contain a top-level string \"format\" field")]
    MissingFormat,
    /// `format` tag is not supported by this compatibility loader.
    #[error("unsupported catalog format {found:?}")]
    UnsupportedFormat {
        /// Format tag found in the input.
        found: String,
    },
    /// Silent interpretation or upgrade across catalog versions was refused.
    #[error("refusing silent catalog upgrade from {from:?} to {to:?}")]
    SilentUpgradeRejected {
        /// Declared format tag in the source catalog.
        from: String,
        /// Target format tag requested by the caller.
        to: String,
    },
    /// Attempted to compute or relabel a catalog digest under the wrong domain separator.
    #[error(
        "refusing to relabel digest: catalog requires domain {expected_domain:?}, got {found_domain:?}"
    )]
    DigestRelabelRejected {
        /// Canonical domain separator bound to the artifact's format version.
        expected_domain: &'static str,
        /// Requested (mismatched) domain separator.
        found_domain: String,
    },
    /// Required identifier or string value in a v1 catalog was empty or whitespace-only.
    #[error("field {context} must not be empty")]
    EmptyIdentifier {
        /// Context path identifying the empty field.
        context: String,
    },
    /// Duplicate entry appeared where uniqueness is required in a v1 catalog.
    #[error("duplicate {kind} {value:?} in {context}")]
    DuplicateEntry {
        /// Category of duplicate entry.
        kind: &'static str,
        /// Duplicate value.
        value: String,
        /// Context path containing the duplicate.
        context: String,
    },
    /// Relation in a v1 catalog declared a malformed grain tuple.
    #[error("relation {relation:?} has malformed grain: {reason}")]
    MalformedGrain {
        /// Relation name.
        relation: String,
        /// Explanation of why the grain is malformed.
        reason: String,
    },
}

/// Field definition inside a legacy [`RelationV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldV1 {
    /// Stable field identifier unique within the enclosing relation.
    pub id: String,
    /// Physical storage type name (e.g. `"Int64"`, `"String"`).
    pub physical_type: String,
}

/// Relation definition inside a legacy [`CatalogV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelationV1 {
    /// Unique relation name.
    pub name: String,
    /// Logical data layer (`bronze`, `silver`, or `gold`).
    pub layer: RelationLayer,
    /// Ordered non-null grain dimension field IDs.
    pub grain: Vec<String>,
    /// Field definitions without v2 semantic type extensions.
    pub fields: Vec<FieldV1>,
}

/// Top-level legacy `wesley-data-catalog/v1` artifact (`RFC-00` §I02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogV1 {
    /// Format identifier (must equal [`CATALOG_V1_FORMAT`]).
    pub format: String,
    /// Declared relations with grains and physical field definitions.
    pub relations: Vec<RelationV1>,
}

/// Version-tagged catalog artifact decoded through [`load_catalog_compat_json`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogArtifact {
    /// Legacy `wesley-data-catalog/v1` catalog.
    V1(CatalogV1),
    /// Extended `wesley-data-catalog/v2` catalog with semantic types and law IDs.
    V2(CatalogV2),
}

impl CatalogArtifact {
    /// Returns the format tag declared by this artifact.
    #[must_use]
    pub fn format(&self) -> &str {
        match self {
            Self::V1(cat) => &cat.format,
            Self::V2(cat) => &cat.format,
        }
    }

    /// Returns the canonical domain separator bound to this artifact's format version.
    #[must_use]
    pub const fn domain(&self) -> &'static str {
        match self {
            Self::V1(_) => CATALOG_V1_DOMAIN,
            Self::V2(_) => CATALOG_V2_DOMAIN,
        }
    }

    /// Computes the canonical SHA-256 hex digest using this artifact's own version domain.
    ///
    /// Never relabels a v1 digest as v2 or vice versa.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError`] if validation, serialization, or JCS framing fails.
    pub fn digest_hex(&self) -> Result<String, CompatError> {
        match self {
            Self::V1(cat) => catalog_v1_digest_hex(cat),
            Self::V2(cat) => Ok(catalog_digest_hex(cat)?),
        }
    }
}

/// Decodes and validates a legacy `wesley-data-catalog/v1` JSON document.
///
/// Rejects v2/v3/v4/unknown format tags, duplicate JSON keys, unknown fields
/// (including v2 semantic fields leaking into v1), and malformed grains.
///
/// # Errors
///
/// Returns [`CompatError`] if strict decoding, format checking, deserialization,
/// or v1 validation fails.
pub fn load_catalog_v1_json(input: &str) -> Result<CatalogV1, CompatError> {
    let value = decode_strict_json(input.as_bytes())?;
    let format = extract_format_tag(&value)?;
    if format == CATALOG_V3_FORMAT {
        return Err(CompatError::SilentUpgradeRejected {
            from: CATALOG_V3_FORMAT.to_owned(),
            to: CATALOG_V4_FORMAT.to_owned(),
        });
    }
    if format != CATALOG_V1_FORMAT {
        return Err(CompatError::UnsupportedFormat { found: format });
    }
    let catalog: CatalogV1 =
        serde_json::from_value(value).map_err(|err| CompatError::InvalidShape(err.to_string()))?;
    validate_catalog_v1(&catalog)?;
    Ok(catalog)
}

/// Validates an in-memory [`CatalogV1`] against legacy structural invariants.
///
/// # Errors
///
/// Returns [`CompatError`] on unsupported format, empty or duplicate relation
/// or field identifiers, empty physical types, or malformed grains.
pub fn validate_catalog_v1(catalog: &CatalogV1) -> Result<(), CompatError> {
    if catalog.format != CATALOG_V1_FORMAT {
        return Err(CompatError::UnsupportedFormat {
            found: catalog.format.clone(),
        });
    }

    let mut seen_relations = BTreeSet::new();
    for relation in &catalog.relations {
        require_non_empty(&relation.name, "relations[].name")?;
        if !seen_relations.insert(relation.name.as_str()) {
            return Err(CompatError::DuplicateEntry {
                kind: "relation",
                value: relation.name.clone(),
                context: "relations".to_owned(),
            });
        }
        validate_relation_v1(relation)?;
    }

    Ok(())
}

/// Computes the domain-separated canonical SHA-256 hex digest of a validated [`CatalogV1`].
///
/// Frames the payload as `SHA256(UTF8("wesley-data-catalog/v1") || 0x00 || JCS(catalog))`.
///
/// # Errors
///
/// Returns [`CompatError`] if validation fails, serialization fails, or JCS
/// framing rejects the value.
pub fn catalog_v1_digest_hex(catalog: &CatalogV1) -> Result<String, CompatError> {
    validate_catalog_v1(catalog)?;
    let value =
        serde_json::to_value(catalog).map_err(|err| CompatError::InvalidShape(err.to_string()))?;
    Ok(domain_digest_hex(CATALOG_V1_DOMAIN, &value)?)
}

/// Decodes a catalog document while preserving explicit `v1` and `v2` compatibility
/// and refusing silent `v3`→`v4` or unknown-format interpretation.
///
/// # Errors
///
/// Returns [`CompatError`] if strict JSON decoding fails, `format` is missing,
/// the document declares `v3` (refused as [`CompatError::SilentUpgradeRejected`]),
/// declares `v4` or any unknown format, or fails schema validation.
pub fn load_catalog_compat_json(input: &str) -> Result<CatalogArtifact, CompatError> {
    let value = decode_strict_json(input.as_bytes())?;
    let format = extract_format_tag(&value)?;

    match format.as_str() {
        CATALOG_V1_FORMAT => {
            let catalog: CatalogV1 = serde_json::from_value(value)
                .map_err(|err| CompatError::InvalidShape(err.to_string()))?;
            validate_catalog_v1(&catalog)?;
            Ok(CatalogArtifact::V1(catalog))
        }
        CATALOG_V2_FORMAT => {
            let catalog: CatalogV2 = serde_json::from_value(value)
                .map_err(|err| CompatError::InvalidShape(err.to_string()))?;
            validate_catalog_v2(&catalog)?;
            Ok(CatalogArtifact::V2(catalog))
        }
        CATALOG_V3_FORMAT => Err(CompatError::SilentUpgradeRejected {
            from: CATALOG_V3_FORMAT.to_owned(),
            to: CATALOG_V4_FORMAT.to_owned(),
        }),
        _ => Err(CompatError::UnsupportedFormat { found: format }),
    }
}

/// Checks that a catalog declared at `declared_format` is not silently
/// interpreted as `requested_format`.
///
/// Explicitly refuses `v3`→`v4` upgrades and any cross-version mismatch with
/// [`CompatError::SilentUpgradeRejected`], and rejects unknown formats with
/// [`CompatError::UnsupportedFormat`].
///
/// # Errors
///
/// Returns [`CompatError`] on silent upgrade attempts or unsupported formats.
pub fn reject_silent_v3_to_v4(
    declared_format: &str,
    requested_format: &str,
) -> Result<(), CompatError> {
    if declared_format == CATALOG_V3_FORMAT && requested_format == CATALOG_V4_FORMAT {
        return Err(CompatError::SilentUpgradeRejected {
            from: declared_format.to_owned(),
            to: requested_format.to_owned(),
        });
    }
    if declared_format != requested_format {
        return Err(CompatError::SilentUpgradeRejected {
            from: declared_format.to_owned(),
            to: requested_format.to_owned(),
        });
    }
    match declared_format {
        CATALOG_V1_FORMAT | CATALOG_V2_FORMAT => Ok(()),
        _ => Err(CompatError::UnsupportedFormat {
            found: declared_format.to_owned(),
        }),
    }
}

/// Decodes a catalog document and asserts that its format matches `target_format`
/// without performing any implicit upgrade.
///
/// # Errors
///
/// Returns [`CompatError`] if decoding fails or if the declared format does not
/// equal `target_format`.
pub fn verify_no_silent_upgrade(
    input: &str,
    target_format: &str,
) -> Result<CatalogArtifact, CompatError> {
    let artifact = load_catalog_compat_json(input)?;
    reject_silent_v3_to_v4(artifact.format(), target_format)?;
    Ok(artifact)
}

/// Computes the canonical digest for `artifact`, refusing to relabel it under
/// a different format's domain separator.
///
/// # Errors
///
/// Returns [`CompatError::DigestRelabelRejected`] if `domain` does not equal
/// `artifact.domain()`, or propagates validation/canonicalization errors.
pub fn digest_for_domain(artifact: &CatalogArtifact, domain: &str) -> Result<String, CompatError> {
    let expected = artifact.domain();
    if domain != expected {
        return Err(CompatError::DigestRelabelRejected {
            expected_domain: expected,
            found_domain: domain.to_owned(),
        });
    }
    artifact.digest_hex()
}

fn extract_format_tag(value: &serde_json::Value) -> Result<String, CompatError> {
    value
        .as_object()
        .and_then(|obj| obj.get("format"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or(CompatError::MissingFormat)
}

fn validate_relation_v1(relation: &RelationV1) -> Result<(), CompatError> {
    if relation.grain.is_empty() {
        return Err(CompatError::MalformedGrain {
            relation: relation.name.clone(),
            reason: "grain tuple must contain at least one dimension".to_owned(),
        });
    }

    let mut field_ids = BTreeSet::new();
    for field in &relation.fields {
        let id_ctx = format!("relations.{}.fields[].id", relation.name);
        require_non_empty(&field.id, &id_ctx)?;
        if !field_ids.insert(field.id.as_str()) {
            return Err(CompatError::DuplicateEntry {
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
            return Err(CompatError::MalformedGrain {
                relation: relation.name.clone(),
                reason: "grain dimension must not be empty or whitespace-only".to_owned(),
            });
        }
        if !grain_set.insert(dim.as_str()) {
            return Err(CompatError::MalformedGrain {
                relation: relation.name.clone(),
                reason: format!("duplicate grain dimension {dim:?}"),
            });
        }
        if !field_ids.contains(dim.as_str()) {
            return Err(CompatError::MalformedGrain {
                relation: relation.name.clone(),
                reason: format!("grain dimension {dim:?} is not declared in relation fields"),
            });
        }
    }

    Ok(())
}

fn require_non_empty(value: &str, context: &str) -> Result<(), CompatError> {
    if value.trim().is_empty() {
        return Err(CompatError::EmptyIdentifier {
            context: context.to_owned(),
        });
    }
    Ok(())
}
