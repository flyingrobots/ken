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
//!
//! # Examples
//!
//! ```
//! use ken_catalog::{
//!     CATALOG_V2_FORMAT, EVIDENCE_CATALOG_V1_FORMAT, catalog_digest_hex,
//!     load_catalog_v2_json, load_checked_catalog_pair_json,
//! };
//!
//! let raw = include_str!("../../../vectors/catalog_v2_valid.json");
//! let catalog = load_catalog_v2_json(raw)?;
//! assert_eq!(catalog.format, CATALOG_V2_FORMAT);
//!
//! let digest = catalog_digest_hex(&catalog)?;
//! assert_eq!(digest.len(), 64);
//!
//! let companion_raw = include_str!("../../../vectors/evidence_catalog_v1_valid.json");
//! let pair = load_checked_catalog_pair_json(raw, companion_raw)?;
//! assert_eq!(pair.companion().format, EVIDENCE_CATALOG_V1_FORMAT);
//! assert_eq!(pair.base_digest(), digest);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod catalog;
pub mod compat;
pub mod evidence;
pub mod wesley;

pub use catalog::{
    CATALOG_V2_DOMAIN, CATALOG_V2_FORMAT, CatalogError, CatalogV2, FieldV2, MeasureLaw,
    RelationLayer, RelationV2, SUPPORTED_LAW_IDS, SemanticTypeV2, TemporalRole,
    ZeroDenominatorPolicy, catalog_digest_hex, is_supported_law_id, load_catalog_v2_json,
    validate_catalog_v2,
};
pub use compat::{
    CATALOG_V1_DOMAIN, CATALOG_V1_FORMAT, CATALOG_V3_FORMAT, CATALOG_V4_FORMAT, CatalogArtifact,
    CatalogV1, CompatError, FieldV1, RelationV1, catalog_v1_digest_hex, digest_for_domain,
    load_catalog_compat_json, load_catalog_v1_json, reject_silent_v3_to_v4, validate_catalog_v1,
    verify_no_silent_upgrade,
};
pub use evidence::{
    CheckedCatalogPair, EVIDENCE_CATALOG_V1_DOMAIN, EVIDENCE_CATALOG_V1_FORMAT,
    EvidenceCatalogError, EvidenceCatalogV1, EvidenceRole, FieldEvidenceV1, PrivacyUnitV1,
    RelationEvidenceV1, RelationshipAlignment, RelationshipCardinality, RelationshipEndpointV1,
    RelationshipEvidenceV1, evidence_catalog_canonical_bytes, evidence_catalog_digest_hex,
    load_checked_catalog_pair_json, load_evidence_catalog_v1_json, load_pinned_catalog_pair_json,
    load_required_catalog_pair_json, validate_evidence_catalog_v1,
};
pub use wesley::{
    CoordinateMap, DEFAULT_MAX_DIRECTIVE_ROLES, DEFAULT_MAX_FIELDS_PER_RELATION,
    DEFAULT_MAX_KEY_ARITY, DEFAULT_MAX_RELATIONS, DEFAULT_MAX_RELATIONSHIPS, DEFAULT_MAX_TYPES,
    DEFAULT_MAX_WESLEY_JSON_BYTES, KEN_EVIDENCE_PROFILE_ID, PINNED_WESLEY_IR_VERSION,
    PINNED_WESLEY_PRODUCER_CRATE, WesleyLoweringError, WesleyLoweringLimits, WesleyLoweringOptions,
    build_evidence_semantic_ir, decode_wesley_ir_json, lower_wesley_ir, lower_wesley_ir_json,
    lower_wesley_semantic_ir_json,
};
pub use wesley_ir::SemanticProfileId;
