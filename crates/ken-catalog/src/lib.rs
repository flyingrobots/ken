//! Strict loader, validator, and canonical identity for `wesley-data-catalog/v2` (`G2C-1`).
//!
//! Validates:
//! - Format version tag (`wesley-data-catalog/v2`), rejecting v1 or unknown formats.
//! - Semantic profile identity via [`wesley_ir::SemanticProfileId`].
//! - Supported numeric profile IDs (`bunny.exact/v1`, `ken.binary64.finite/v1`).
//! - Declared law IDs (`D01`–`D06`, `S01`), rejecting unknown or duplicate IDs.
//! - Declared relation grains (non-empty, unique, non-blank dimension names, all present in `fields`).
//! - Semantic types (`quantityKind`, `unit`, optional `currency`, optional `temporalRole`,
//!   `law`, and `additiveAcross` dimensions validated against the enclosing grain).
//! - Unknown fields anywhere in the JSON document (`#[serde(deny_unknown_fields)]`).
//! - Duplicate keys, invalid UTF-8, NULs, and unsafe untagged integers via [`ken_canon::decode_strict_json`].

#![forbid(unsafe_code)]

pub mod catalog;

pub use catalog::{
    CATALOG_V2_DOMAIN, CATALOG_V2_FORMAT, CatalogError, CatalogV2, FieldV2, MeasureLaw,
    RelationLayer, RelationV2, SUPPORTED_LAW_IDS, SemanticTypeV2, TemporalRole,
    ZeroDenominatorPolicy, catalog_digest_hex, is_supported_law_id, load_catalog_v2_json,
    validate_catalog_v2,
};
pub use wesley_ir::SemanticProfileId;
