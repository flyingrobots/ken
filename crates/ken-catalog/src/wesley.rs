//! Optional Wesley IR to `ken.evidence-catalog/v1` lowering adapter (`RFC-11` §J02, `ADR-0002`).
//!
//! This module owns:
//! - Strict decoding of captured `wesley_ir::WesleyIR` and `wesley_ir::SemanticIrV1` JSON
//!   documents under explicit resource bounds and wire-version checks.
//! - Coordinate resolution mapping GraphQL object and field names to stable base
//!   `wesley-data-catalog/v2` relation names and field IDs via [`CoordinateMap`].
//! - Normalization of `@kenUnit`, `@kenField`, and repeatable `@kenLink` directive applications
//!   into a verified [`CheckedCatalogPair`], while preserving existing G0 `@measure` and
//!   `@temporal` field directives and failing closed on unsupported or malformed annotations.
//! - Explicit emission of [`EvidenceRole::Unknown`] for unclassified fields (never inferring
//!   [`EvidenceRole::Public`] by omission) and preservation of directed key tuple order.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, decode_strict_json};
use serde_json::{Map, Value};
use thiserror::Error;
use wesley_ir::{
    Field, IR_SCHEMA_VERSION, SemanticIrV1, SemanticProfileId, TypeDefinition, TypeKind, WesleyIR,
};

use crate::catalog::{CatalogV2, catalog_digest_hex, validate_catalog_v2};
use crate::evidence::{
    CheckedCatalogPair, EVIDENCE_CATALOG_V1_FORMAT, EvidenceCatalogError, EvidenceCatalogV1,
    EvidenceRole, FieldEvidenceV1, PrivacyUnitV1, RelationEvidenceV1, RelationshipAlignment,
    RelationshipCardinality, RelationshipEndpointV1, RelationshipEvidenceV1,
};

/// Semantic profile identity used when packaging a lowered companion inside [`SemanticIrV1`].
pub const KEN_EVIDENCE_PROFILE_ID: &str = EVIDENCE_CATALOG_V1_FORMAT;

/// Pinned published Wesley IR producer crate consumed by this adapter.
pub const PINNED_WESLEY_PRODUCER_CRATE: &str = "wesley-ir@0.4.0";

/// Pinned Wesley IR wire schema version targeted by the M02/M03 interchange fixture.
pub const PINNED_WESLEY_IR_VERSION: &str = IR_SCHEMA_VERSION;

/// Default maximum accepted JSON byte size for untrusted Wesley IR inputs (4 MiB).
pub const DEFAULT_MAX_WESLEY_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum total GraphQL type definitions accepted in one Wesley IR document.
pub const DEFAULT_MAX_TYPES: usize = 4_096;

/// Default maximum GraphQL object relations accepted in one Wesley IR document.
pub const DEFAULT_MAX_RELATIONS: usize = 1_024;

/// Default maximum fields accepted per GraphQL object relation.
pub const DEFAULT_MAX_FIELDS_PER_RELATION: usize = 1_024;

/// Default maximum total `@kenLink` relationships accepted across one Wesley IR document.
pub const DEFAULT_MAX_RELATIONSHIPS: usize = 4_096;

/// Default maximum number of columns in a single key tuple (`@kenUnit` or `@kenLink`).
pub const DEFAULT_MAX_KEY_ARITY: usize = 64;

/// Default maximum number of role tags accepted in a single directive `roles` list.
pub const DEFAULT_MAX_DIRECTIVE_ROLES: usize = 16;

/// Explicit resource bounds enforced before allocating or lowering untrusted Wesley IR inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WesleyLoweringLimits {
    /// Maximum UTF-8 JSON byte length accepted by JSON entrypoints.
    pub max_json_bytes: usize,
    /// Maximum number of type definitions in `WesleyIR::types`.
    pub max_types: usize,
    /// Maximum number of GraphQL `OBJECT` relations in `WesleyIR::types`.
    pub max_relations: usize,
    /// Maximum number of fields per GraphQL `OBJECT` relation.
    pub max_fields_per_relation: usize,
    /// Maximum total number of `@kenLink` relationship declarations.
    pub max_relationships: usize,
    /// Maximum number of ordered components in any `key` or `target` tuple.
    pub max_key_arity: usize,
    /// Maximum number of role entries in any `roles` argument list.
    pub max_directive_roles: usize,
}

impl WesleyLoweringLimits {
    /// Returns the default conservative resource bounds.
    #[must_use]
    pub const fn default_limits() -> Self {
        Self {
            max_json_bytes: DEFAULT_MAX_WESLEY_JSON_BYTES,
            max_types: DEFAULT_MAX_TYPES,
            max_relations: DEFAULT_MAX_RELATIONS,
            max_fields_per_relation: DEFAULT_MAX_FIELDS_PER_RELATION,
            max_relationships: DEFAULT_MAX_RELATIONSHIPS,
            max_key_arity: DEFAULT_MAX_KEY_ARITY,
            max_directive_roles: DEFAULT_MAX_DIRECTIVE_ROLES,
        }
    }
}

impl Default for WesleyLoweringLimits {
    fn default() -> Self {
        Self::default_limits()
    }
}

/// Optional coordinate mapping from GraphQL Wesley IR names to stable base
/// `wesley-data-catalog/v2` relation names and field IDs (`RFC-11` §J02).
///
/// Unmapped object and field coordinates default to the identity mapping
/// (GraphQL name equals base catalog identifier).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoordinateMap {
    /// Overrides mapping GraphQL object type names to base catalog relation names.
    pub relation_names: BTreeMap<String, String>,
    /// Overrides mapping `(GraphQL object type name -> (GraphQL field name -> base field ID))`.
    pub field_ids: BTreeMap<String, BTreeMap<String, String>>,
}

impl CoordinateMap {
    /// Constructs an empty identity coordinate map.
    #[must_use]
    pub fn identity() -> Self {
        Self::default()
    }

    /// Maps GraphQL object type `graphql_type` to base catalog relation `base_relation`.
    #[must_use]
    pub fn with_relation(
        mut self,
        graphql_type: impl Into<String>,
        base_relation: impl Into<String>,
    ) -> Self {
        self.relation_names
            .insert(graphql_type.into(), base_relation.into());
        self
    }

    /// Maps GraphQL field `graphql_type.graphql_field` to base catalog field ID `base_field_id`.
    #[must_use]
    pub fn with_field(
        mut self,
        graphql_type: impl Into<String>,
        graphql_field: impl Into<String>,
        base_field_id: impl Into<String>,
    ) -> Self {
        self.field_ids
            .entry(graphql_type.into())
            .or_default()
            .insert(graphql_field.into(), base_field_id.into());
        self
    }

    fn resolve_relation<'a>(&'a self, graphql_type: &'a str) -> &'a str {
        self.relation_names
            .get(graphql_type)
            .map_or(graphql_type, String::as_str)
    }

    fn resolve_field<'a>(&'a self, graphql_type: &str, graphql_field: &'a str) -> &'a str {
        self.field_ids
            .get(graphql_type)
            .and_then(|fields| fields.get(graphql_field))
            .map_or(graphql_field, String::as_str)
    }
}

/// Configuration for lowering a Wesley IR artifact into a verified [`CheckedCatalogPair`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WesleyLoweringOptions {
    /// Resource bounds checked before allocation and lowering.
    pub limits: WesleyLoweringLimits,
    /// Coordinate mapping from GraphQL IR names to base catalog identifiers.
    pub coordinates: CoordinateMap,
}

/// Errors returned when decoding or lowering Wesley IR into `ken.evidence-catalog/v1`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WesleyLoweringError {
    /// Strict JSON decoding failed (duplicate keys, invalid UTF-8, NULs, unsafe ints).
    #[error("strict JSON decoding of Wesley IR failed: {0}")]
    Canon(#[from] CanonError),
    /// Independent KEN companion validation or base-catalog binding failed.
    #[error(transparent)]
    Evidence(#[from] EvidenceCatalogError),
    /// JSON payload did not conform to the expected `WesleyIR` or `SemanticIrV1` shape.
    #[error("invalid Wesley IR shape: {0}")]
    InvalidIrShape(String),
    /// Wesley IR wire version is unsupported by this pinned adapter.
    #[error(
        "unsupported Wesley IR version {received:?}; pinned adapter targets {PINNED_WESLEY_IR_VERSION:?}"
    )]
    UnsupportedIrVersion {
        /// Unsupported version string found in the input.
        received: String,
    },
    /// `SemanticIrV1` envelope declared a different semantic profile than expected.
    #[error("semantic IR profile mismatch: expected {expected:?}, found {found:?}")]
    ProfileMismatch {
        /// Expected semantic profile identity.
        expected: String,
        /// Semantic profile identity declared by the envelope.
        found: String,
    },
    /// An input exceeded a configured [`WesleyLoweringLimits`] bound.
    #[error("Wesley lowering limit {limit} exceeded: observed {observed}, maximum {max}")]
    LimitExceeded {
        /// Name of the exceeded bound.
        limit: &'static str,
        /// Configured upper bound.
        max: usize,
        /// Observed size or count.
        observed: usize,
    },
    /// An unsupported directive appeared at a GraphQL coordinate.
    #[error("unsupported directive @{directive} at {coordinate}")]
    UnsupportedDirective {
        /// GraphQL coordinate where the directive appeared.
        coordinate: String,
        /// Directive name without leading `@`.
        directive: String,
    },
    /// A supported KEN or G0 directive carried malformed, missing, or unknown arguments.
    #[error("malformed directive @{directive} at {coordinate}: {detail}")]
    MalformedDirective {
        /// GraphQL coordinate where the directive appeared.
        coordinate: String,
        /// Directive name without leading `@`.
        directive: String,
        /// Explanation of the argument error.
        detail: String,
    },
    /// A role entry did not match any SDL `KenEvidenceRole` enum spelling.
    #[error(
        "invalid SDL role spelling {spelling:?} at {coordinate}; expected one of DIRECT, PSEUDONYMOUS, PUBLIC, QUASI, SENSITIVE, UNKNOWN"
    )]
    InvalidRoleSpelling {
        /// GraphQL coordinate carrying the invalid role spelling.
        coordinate: String,
        /// Invalid role string encountered.
        spelling: String,
    },
    /// Caller-supplied [`CoordinateMap`] was empty, dangling, or introduced a name collision.
    #[error("invalid coordinate map at {context}: {detail}")]
    InvalidCoordinateMap {
        /// Context describing the offending mapping entry.
        context: String,
        /// Explanation of why the mapping is invalid.
        detail: String,
    },
    /// A directive referenced an undeclared GraphQL type or field coordinate.
    #[error("unresolved {kind} coordinate {target:?} referenced at {coordinate}")]
    UnresolvedCoordinate {
        /// Coordinate where the dangling reference appeared.
        coordinate: String,
        /// Kind of missing coordinate (`"type"` or `"field"`).
        kind: &'static str,
        /// Missing identifier.
        target: String,
    },
    /// Wesley IR declared two type definitions with the same name.
    #[error("duplicate GraphQL type {name:?} in Wesley IR")]
    DuplicateType {
        /// Duplicated type name.
        name: String,
    },
    /// GraphQL object declared two fields with the same name.
    #[error("duplicate GraphQL field {relation}.{field} in Wesley IR")]
    DuplicateField {
        /// Enclosing GraphQL object type name.
        relation: String,
        /// Duplicated field name.
        field: String,
    },
    /// Two `@kenLink` directives declared the same relationship name.
    #[error("duplicate relationship name {name:?} across @kenLink directives")]
    DuplicateRelationship {
        /// Duplicated relationship name.
        name: String,
    },
}

/// Decodes a `WesleyIR` JSON document using strict JSON rules and explicit
/// resource and version checks.
///
/// Rejects oversized inputs, duplicate JSON object keys, invalid UTF-8, NUL
/// characters, unsafe untagged integers, malformed `operationRoots` pairing,
/// and unsupported IR wire versions.
///
/// # Errors
///
/// Returns [`WesleyLoweringError`] if any bound, strict JSON, schema, or
/// wire-version check fails.
pub fn decode_wesley_ir_json(
    input: &str,
    limits: &WesleyLoweringLimits,
) -> Result<WesleyIR, WesleyLoweringError> {
    check_limit("max_json_bytes", input.len(), limits.max_json_bytes)?;
    let value = decode_strict_json(input.as_bytes())?;
    check_json_types_limit(&value, limits.max_types)?;
    let ir: WesleyIR = serde_json::from_value(value)
        .map_err(|err| WesleyLoweringError::InvalidIrShape(err.to_string()))?;
    ensure_ir_version(&ir)?;
    Ok(ir)
}

/// Lowers a decoded [`WesleyIR`] against an unchanged `wesley-data-catalog/v2`
/// base catalog into a fully validated [`CheckedCatalogPair`].
///
/// # Errors
///
/// Returns [`WesleyLoweringError`] if the IR version is unsupported, resource
/// bounds are exceeded, directives are unsupported or malformed, coordinates
/// fail to resolve, or independent KEN companion/base validation fails.
pub fn lower_wesley_ir(
    ir: &WesleyIR,
    base: &CatalogV2,
    options: &WesleyLoweringOptions,
) -> Result<CheckedCatalogPair, WesleyLoweringError> {
    validate_catalog_v2(base).map_err(EvidenceCatalogError::from)?;
    let base_digest = catalog_digest_hex(base).map_err(EvidenceCatalogError::from)?;

    ensure_ir_version(ir)?;
    check_limit("max_types", ir.types.len(), options.limits.max_types)?;
    reject_unsupported_global_and_non_object_directives(ir)?;

    let objects = collect_object_types(ir, &options.limits)?;
    validate_coordinate_map(&options.coordinates, &objects)?;

    let mut relations = BTreeMap::new();
    let mut relationships = BTreeMap::new();

    for (&graphql_type, &ty) in &objects {
        let base_relation = options
            .coordinates
            .resolve_relation(graphql_type)
            .to_owned();
        let relation_evidence = lower_object_relation(graphql_type, ty, options)?;
        relations.insert(base_relation, relation_evidence);

        if let Some(link_value) = ty.directives.get("kenLink") {
            collect_object_links(
                graphql_type,
                link_value,
                &objects,
                options,
                &mut relationships,
            )?;
        }
    }

    let companion = EvidenceCatalogV1 {
        format: EVIDENCE_CATALOG_V1_FORMAT.to_owned(),
        base_catalog_digest: base_digest,
        relations,
        relationships,
    };

    Ok(CheckedCatalogPair::bind(base.clone(), companion)?)
}

/// Decodes a `WesleyIR` JSON document strictly and lowers it against `base`
/// into a verified [`CheckedCatalogPair`].
///
/// # Errors
///
/// Returns [`WesleyLoweringError`] on decode, limit, version, directive,
/// coordinate, or independent KEN validation failure.
pub fn lower_wesley_ir_json(
    ir_json: &str,
    base: &CatalogV2,
    options: &WesleyLoweringOptions,
) -> Result<CheckedCatalogPair, WesleyLoweringError> {
    let ir = decode_wesley_ir_json(ir_json, &options.limits)?;
    lower_wesley_ir(&ir, base, options)
}

/// Decodes a `wesley.semantic-ir/v1` JSON envelope strictly, verifies its
/// declared [`SemanticProfileId`] matches `expected_profile`, and lowers its
/// embedded `shapeIr` against `base` into a verified [`CheckedCatalogPair`].
///
/// # Errors
///
/// Returns [`WesleyLoweringError`] if decoding fails, the envelope profile
/// disagrees with `expected_profile`, or lowering/validation fails.
pub fn lower_wesley_semantic_ir_json(
    semantic_ir_json: &str,
    expected_profile: &SemanticProfileId,
    base: &CatalogV2,
    options: &WesleyLoweringOptions,
) -> Result<CheckedCatalogPair, WesleyLoweringError> {
    check_limit(
        "max_json_bytes",
        semantic_ir_json.len(),
        options.limits.max_json_bytes,
    )?;
    let value = decode_strict_json(semantic_ir_json.as_bytes())?;
    if let Some(shape_ir) = value.get("shapeIr") {
        check_json_types_limit(shape_ir, options.limits.max_types)?;
    }
    let envelope: SemanticIrV1<Value> = serde_json::from_value(value)
        .map_err(|err| WesleyLoweringError::InvalidIrShape(err.to_string()))?;
    envelope.model_for(expected_profile).map_err(|mismatch| {
        WesleyLoweringError::ProfileMismatch {
            expected: mismatch.expected.as_str().to_owned(),
            found: mismatch.found.as_str().to_owned(),
        }
    })?;
    lower_wesley_ir(envelope.shape_ir(), base, options)
}

/// Packages a validated [`WesleyIR`] and its lowered [`CheckedCatalogPair`]
/// companion into a `wesley.semantic-ir/v1` envelope tagged with
/// [`KEN_EVIDENCE_PROFILE_ID`].
///
/// # Errors
///
/// Returns [`WesleyLoweringError`] if the IR version or enum-directive version
/// pairing is unsupported by [`SemanticIrV1::new`].
pub fn build_evidence_semantic_ir(
    ir: WesleyIR,
    pair: &CheckedCatalogPair,
) -> Result<SemanticIrV1<EvidenceCatalogV1>, WesleyLoweringError> {
    let profile = SemanticProfileId::try_from(KEN_EVIDENCE_PROFILE_ID.to_owned())
        .map_err(|err| WesleyLoweringError::InvalidIrShape(err.to_string()))?;
    SemanticIrV1::new(profile, ir, pair.companion().clone())
        .map_err(|err| WesleyLoweringError::InvalidIrShape(err.to_string()))
}

fn check_limit(
    limit: &'static str,
    observed: usize,
    max: usize,
) -> Result<(), WesleyLoweringError> {
    if observed > max {
        return Err(WesleyLoweringError::LimitExceeded {
            limit,
            max,
            observed,
        });
    }
    Ok(())
}

fn check_json_types_limit(value: &Value, max_types: usize) -> Result<(), WesleyLoweringError> {
    if let Some(types) = value.get("types").and_then(Value::as_array) {
        check_limit("max_types", types.len(), max_types)?;
    }
    Ok(())
}

fn ensure_ir_version(ir: &WesleyIR) -> Result<(), WesleyLoweringError> {
    ir.ensure_supported_version()
        .map_err(|err| WesleyLoweringError::UnsupportedIrVersion {
            received: err.received.to_owned(),
        })
}

fn reject_unsupported_global_and_non_object_directives(
    ir: &WesleyIR,
) -> Result<(), WesleyLoweringError> {
    if let Some(directive) = ir.schema_directives.keys().next() {
        return Err(WesleyLoweringError::UnsupportedDirective {
            coordinate: "schema".to_owned(),
            directive: directive.clone(),
        });
    }

    for ty in &ir.types {
        if ty.kind == TypeKind::Object {
            continue;
        }
        if let Some(directive) = ty.directives.keys().next() {
            return Err(WesleyLoweringError::UnsupportedDirective {
                coordinate: ty.name.clone(),
                directive: directive.clone(),
            });
        }
        for field in &ty.fields {
            if let Some(directive) = field.directives.keys().next() {
                return Err(WesleyLoweringError::UnsupportedDirective {
                    coordinate: format!("{}.{}", ty.name, field.name),
                    directive: directive.clone(),
                });
            }
            reject_argument_directives(&format!("{}.{}", ty.name, field.name), field)?;
        }
    }

    for (enum_name, members) in &ir.enum_value_directives {
        for (member_name, apps) in members {
            if let Some(app) = apps.first() {
                return Err(WesleyLoweringError::UnsupportedDirective {
                    coordinate: format!("{enum_name}.{member_name}"),
                    directive: app.name.clone(),
                });
            }
        }
    }

    Ok(())
}

fn reject_argument_directives(coordinate: &str, field: &Field) -> Result<(), WesleyLoweringError> {
    for arg in &field.arguments {
        if let Some(directive) = arg.directives.keys().next() {
            return Err(WesleyLoweringError::UnsupportedDirective {
                coordinate: format!("{coordinate}({})", arg.name),
                directive: directive.clone(),
            });
        }
    }
    Ok(())
}

fn collect_object_types<'a>(
    ir: &'a WesleyIR,
    limits: &WesleyLoweringLimits,
) -> Result<BTreeMap<&'a str, &'a TypeDefinition>, WesleyLoweringError> {
    let mut seen_types = BTreeSet::new();
    let mut objects = BTreeMap::new();

    for ty in &ir.types {
        if !seen_types.insert(ty.name.as_str()) {
            return Err(WesleyLoweringError::DuplicateType {
                name: ty.name.clone(),
            });
        }
        if ty.kind == TypeKind::Object {
            check_limit(
                "max_relations",
                objects.len().saturating_add(1),
                limits.max_relations,
            )?;
            check_limit(
                "max_fields_per_relation",
                ty.fields.len(),
                limits.max_fields_per_relation,
            )?;
            ensure_unique_fields(ty)?;
            objects.insert(ty.name.as_str(), ty);
        }
    }

    Ok(objects)
}

fn ensure_unique_fields(ty: &TypeDefinition) -> Result<(), WesleyLoweringError> {
    let mut seen_fields = BTreeSet::new();
    for field in &ty.fields {
        if !seen_fields.insert(field.name.as_str()) {
            return Err(WesleyLoweringError::DuplicateField {
                relation: ty.name.clone(),
                field: field.name.clone(),
            });
        }
    }
    Ok(())
}

fn validate_coordinate_map(
    coordinates: &CoordinateMap,
    objects: &BTreeMap<&str, &TypeDefinition>,
) -> Result<(), WesleyLoweringError> {
    for (gql_type, base_rel) in &coordinates.relation_names {
        if !objects.contains_key(gql_type.as_str()) {
            return Err(WesleyLoweringError::InvalidCoordinateMap {
                context: format!("relation_names.{gql_type}"),
                detail: format!("GraphQL object type {gql_type:?} is not present in Wesley IR"),
            });
        }
        validate_identifier(base_rel, &format!("relation_names.{gql_type}"))?;
    }

    for (gql_type, field_map) in &coordinates.field_ids {
        let ty = objects.get(gql_type.as_str()).copied().ok_or_else(|| {
            WesleyLoweringError::InvalidCoordinateMap {
                context: format!("field_ids.{gql_type}"),
                detail: format!("GraphQL object type {gql_type:?} is not present in Wesley IR"),
            }
        })?;
        let gql_fields: BTreeSet<&str> = ty.fields.iter().map(|f| f.name.as_str()).collect();
        for (gql_field, base_field) in field_map {
            if !gql_fields.contains(gql_field.as_str()) {
                return Err(WesleyLoweringError::InvalidCoordinateMap {
                    context: format!("field_ids.{gql_type}.{gql_field}"),
                    detail: format!(
                        "GraphQL field {gql_type}.{gql_field} is not present in Wesley IR"
                    ),
                });
            }
            validate_identifier(base_field, &format!("field_ids.{gql_type}.{gql_field}"))?;
        }
    }

    let mut seen_base_relations = BTreeSet::new();
    for (&gql_type, &ty) in objects {
        let base_rel = coordinates.resolve_relation(gql_type);
        if !seen_base_relations.insert(base_rel) {
            return Err(WesleyLoweringError::InvalidCoordinateMap {
                context: format!("relation_names.{gql_type}"),
                detail: format!("multiple GraphQL object types map to base relation {base_rel:?}"),
            });
        }
        let mut seen_base_fields = BTreeSet::new();
        for field in &ty.fields {
            let base_field = coordinates.resolve_field(gql_type, field.name.as_str());
            if !seen_base_fields.insert(base_field) {
                return Err(WesleyLoweringError::InvalidCoordinateMap {
                    context: format!("field_ids.{gql_type}.{}", field.name),
                    detail: format!(
                        "multiple GraphQL fields on {gql_type:?} map to base field {base_field:?}"
                    ),
                });
            }
        }
    }

    Ok(())
}

fn validate_identifier(value: &str, context: &str) -> Result<(), WesleyLoweringError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(WesleyLoweringError::InvalidCoordinateMap {
            context: context.to_owned(),
            detail: "mapped identifier must be non-empty and free of control characters".to_owned(),
        });
    }
    Ok(())
}

fn lower_object_relation(
    graphql_type: &str,
    ty: &TypeDefinition,
    options: &WesleyLoweringOptions,
) -> Result<RelationEvidenceV1, WesleyLoweringError> {
    for directive in ty.directives.keys() {
        if !matches!(directive.as_str(), "kenUnit" | "kenLink") {
            return Err(WesleyLoweringError::UnsupportedDirective {
                coordinate: graphql_type.to_owned(),
                directive: directive.clone(),
            });
        }
    }

    let gql_field_set: BTreeSet<&str> = ty.fields.iter().map(|f| f.name.as_str()).collect();
    let privacy_unit = ty
        .directives
        .get("kenUnit")
        .map(|val| lower_ken_unit(graphql_type, val, &gql_field_set, options))
        .transpose()?;

    let mut fields = BTreeMap::new();
    for field in &ty.fields {
        let base_field_id = options
            .coordinates
            .resolve_field(graphql_type, field.name.as_str())
            .to_owned();
        let lowered_field = lower_object_field(graphql_type, field, &options.limits)?;
        fields.insert(base_field_id, lowered_field);
    }

    Ok(RelationEvidenceV1 {
        privacy_unit,
        fields,
    })
}

fn lower_ken_unit(
    graphql_type: &str,
    value: &Value,
    gql_field_set: &BTreeSet<&str>,
    options: &WesleyLoweringOptions,
) -> Result<PrivacyUnitV1, WesleyLoweringError> {
    let coordinate = format!("{graphql_type}.@kenUnit");
    let map = require_directive_object(&coordinate, "kenUnit", value, &["domain", "key"])?;
    let domain = require_domain_string(&coordinate, "kenUnit", map, "domain")?;
    let raw_key = require_non_empty_string_list(
        &coordinate,
        "kenUnit",
        map,
        "key",
        options.limits.max_key_arity,
        "max_key_arity",
    )?;
    let key = resolve_field_tuple(
        &coordinate,
        graphql_type,
        &raw_key,
        gql_field_set,
        &options.coordinates,
    )?;

    Ok(PrivacyUnitV1 { domain, key })
}

fn lower_object_field(
    graphql_type: &str,
    field: &Field,
    limits: &WesleyLoweringLimits,
) -> Result<FieldEvidenceV1, WesleyLoweringError> {
    let coordinate = format!("{graphql_type}.{}", field.name);
    for (directive, val) in &field.directives {
        match directive.as_str() {
            "kenField" => {}
            "measure" => {
                // Existing G0 @measure directive remains valid alongside KEN evidence annotations.
                validate_measure_directive(&coordinate, val, limits)?;
            }
            "temporal" => {
                // Existing G0 @temporal directive remains valid alongside KEN evidence annotations.
                validate_temporal_directive(&coordinate, val)?;
            }
            _ => {
                return Err(WesleyLoweringError::UnsupportedDirective {
                    coordinate,
                    directive: directive.clone(),
                });
            }
        }
    }
    reject_argument_directives(&coordinate, field)?;

    let (domain, roles) = match field.directives.get("kenField") {
        None => (None, vec![EvidenceRole::Unknown]),
        Some(value) => parse_ken_field_directive(&coordinate, value, limits)?,
    };

    Ok(FieldEvidenceV1 {
        nullable: field.r#type.nullable,
        domain,
        roles,
    })
}

fn parse_ken_field_directive(
    coordinate: &str,
    value: &Value,
    limits: &WesleyLoweringLimits,
) -> Result<(Option<String>, Vec<EvidenceRole>), WesleyLoweringError> {
    let map = require_directive_object(coordinate, "kenField", value, &["domain", "roles"])?;
    let domain = match map.get("domain") {
        None | Some(Value::Null) => None,
        Some(_) => Some(require_domain_string(
            coordinate, "kenField", map, "domain",
        )?),
    };
    let roles = match map.get("roles") {
        None | Some(Value::Null) => vec![EvidenceRole::Unknown],
        Some(_) => parse_role_list(
            coordinate,
            "kenField",
            map,
            "roles",
            limits.max_directive_roles,
        )?,
    };
    Ok((domain, roles))
}

fn validate_temporal_directive(coordinate: &str, value: &Value) -> Result<(), WesleyLoweringError> {
    let map = require_directive_object(coordinate, "temporal", value, &["role"])?;
    let role = require_non_empty_string(coordinate, "temporal", map, "role")?;
    match role.as_str() {
        "EVENT_TIME" | "OBSERVATION_TIME" => Ok(()),
        other => Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: "temporal".to_owned(),
            detail: format!(
                "unsupported temporal role {other:?}; expected \"EVENT_TIME\" or \"OBSERVATION_TIME\""
            ),
        }),
    }
}

fn validate_measure_directive(
    coordinate: &str,
    value: &Value,
    limits: &WesleyLoweringLimits,
) -> Result<(), WesleyLoweringError> {
    let map = require_directive_object(
        coordinate,
        "measure",
        value,
        &["kind", "unit", "additiveAcross", "law"],
    )?;
    let _kind = require_non_empty_string(coordinate, "measure", map, "kind")?;
    let _unit = require_non_empty_string(coordinate, "measure", map, "unit")?;
    let law = require_non_empty_string(coordinate, "measure", map, "law")?;
    let additive_across = require_string_list(
        coordinate,
        "measure",
        map,
        "additiveAcross",
        limits.max_key_arity,
        "max_key_arity",
    )?;

    let mut seen_dims = BTreeSet::new();
    for dim in &additive_across {
        if !seen_dims.insert(dim.as_str()) {
            return Err(WesleyLoweringError::MalformedDirective {
                coordinate: coordinate.to_owned(),
                directive: "measure".to_owned(),
                detail: format!("duplicate dimension {dim:?} in \"additiveAcross\""),
            });
        }
    }

    match law.as_str() {
        "SUM" => Ok(()),
        "NON_ADDITIVE" | "RATIO" => {
            if !additive_across.is_empty() {
                return Err(WesleyLoweringError::MalformedDirective {
                    coordinate: coordinate.to_owned(),
                    directive: "measure".to_owned(),
                    detail: format!("measure law {law:?} requires empty \"additiveAcross\""),
                });
            }
            Ok(())
        }
        other => Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: "measure".to_owned(),
            detail: format!(
                "unsupported measure law {other:?}; expected \"SUM\", \"NON_ADDITIVE\", or \"RATIO\""
            ),
        }),
    }
}

fn collect_object_links(
    graphql_type: &str,
    value: &Value,
    objects: &BTreeMap<&str, &TypeDefinition>,
    options: &WesleyLoweringOptions,
    relationships: &mut BTreeMap<String, RelationshipEvidenceV1>,
) -> Result<(), WesleyLoweringError> {
    let coordinate = format!("{graphql_type}.@kenLink");
    let entries: Vec<&Value> = match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Err(WesleyLoweringError::MalformedDirective {
                    coordinate,
                    directive: "kenLink".to_owned(),
                    detail: "repeatable @kenLink array must not be empty".to_owned(),
                });
            }
            items.iter().collect()
        }
        Value::Object(_) => vec![value],
        _ => {
            return Err(WesleyLoweringError::MalformedDirective {
                coordinate,
                directive: "kenLink".to_owned(),
                detail: "expected directive argument object or array of objects".to_owned(),
            });
        }
    };

    for entry in entries {
        check_limit(
            "max_relationships",
            relationships.len().saturating_add(1),
            options.limits.max_relationships,
        )?;
        let (name, rel_ev) = lower_single_link(graphql_type, entry, objects, options)?;
        if relationships.insert(name.clone(), rel_ev).is_some() {
            return Err(WesleyLoweringError::DuplicateRelationship { name });
        }
    }

    Ok(())
}

fn lower_single_link(
    graphql_type: &str,
    value: &Value,
    objects: &BTreeMap<&str, &TypeDefinition>,
    options: &WesleyLoweringOptions,
) -> Result<(String, RelationshipEvidenceV1), WesleyLoweringError> {
    let coordinate = format!("{graphql_type}.@kenLink");
    let map = require_directive_object(
        &coordinate,
        "kenLink",
        value,
        &[
            "name",
            "key",
            "to",
            "target",
            "cardinality",
            "alignment",
            "roles",
        ],
    )?;

    let name = require_non_empty_string(&coordinate, "kenLink", map, "name")?;
    let raw_key = require_non_empty_string_list(
        &coordinate,
        "kenLink",
        map,
        "key",
        options.limits.max_key_arity,
        "max_key_arity",
    )?;
    let target_gql_type = require_non_empty_string(&coordinate, "kenLink", map, "to")?;
    let raw_target = require_non_empty_string_list(
        &coordinate,
        "kenLink",
        map,
        "target",
        options.limits.max_key_arity,
        "max_key_arity",
    )?;
    let cardinality = parse_cardinality(&coordinate, map)?;
    let alignment = parse_alignment(&coordinate, map)?;
    let roles = parse_role_list(
        &coordinate,
        "kenLink",
        map,
        "roles",
        options.limits.max_directive_roles,
    )?;

    let source_ty = objects.get(graphql_type).copied().ok_or_else(|| {
        WesleyLoweringError::UnresolvedCoordinate {
            coordinate: coordinate.clone(),
            kind: "type",
            target: graphql_type.to_owned(),
        }
    })?;
    let source_fields: BTreeSet<&str> = source_ty.fields.iter().map(|f| f.name.as_str()).collect();
    let from_key = resolve_field_tuple(
        &coordinate,
        graphql_type,
        &raw_key,
        &source_fields,
        &options.coordinates,
    )?;

    let target_ty = objects
        .get(target_gql_type.as_str())
        .copied()
        .ok_or_else(|| WesleyLoweringError::UnresolvedCoordinate {
            coordinate: coordinate.clone(),
            kind: "type",
            target: target_gql_type.clone(),
        })?;
    let target_fields: BTreeSet<&str> = target_ty.fields.iter().map(|f| f.name.as_str()).collect();
    let to_key = resolve_field_tuple(
        &coordinate,
        &target_gql_type,
        &raw_target,
        &target_fields,
        &options.coordinates,
    )?;

    let from_relation = options
        .coordinates
        .resolve_relation(graphql_type)
        .to_owned();
    let to_relation = options
        .coordinates
        .resolve_relation(&target_gql_type)
        .to_owned();

    Ok((
        name,
        RelationshipEvidenceV1 {
            from: RelationshipEndpointV1 {
                relation: from_relation,
                key: from_key,
            },
            to: RelationshipEndpointV1 {
                relation: to_relation,
                key: to_key,
            },
            cardinality,
            alignment,
            roles,
        },
    ))
}

fn resolve_field_tuple(
    coordinate: &str,
    graphql_type: &str,
    raw_fields: &[String],
    gql_field_set: &BTreeSet<&str>,
    coordinates: &CoordinateMap,
) -> Result<Vec<String>, WesleyLoweringError> {
    let mut resolved = Vec::with_capacity(raw_fields.len());
    for field_name in raw_fields {
        if !gql_field_set.contains(field_name.as_str()) {
            return Err(WesleyLoweringError::UnresolvedCoordinate {
                coordinate: coordinate.to_owned(),
                kind: "field",
                target: field_name.clone(),
            });
        }
        resolved.push(
            coordinates
                .resolve_field(graphql_type, field_name.as_str())
                .to_owned(),
        );
    }
    Ok(resolved)
}

fn require_directive_object<'a>(
    coordinate: &str,
    directive: &str,
    value: &'a Value,
    allowed_keys: &[&str],
) -> Result<&'a Map<String, Value>, WesleyLoweringError> {
    let map = value
        .as_object()
        .ok_or_else(|| WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: directive.to_owned(),
            detail: "expected directive argument object".to_owned(),
        })?;
    for key in map.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(WesleyLoweringError::MalformedDirective {
                coordinate: coordinate.to_owned(),
                directive: directive.to_owned(),
                detail: format!("unknown argument {key:?}"),
            });
        }
    }
    Ok(map)
}

fn require_non_empty_string(
    coordinate: &str,
    directive: &str,
    map: &Map<String, Value>,
    key: &str,
) -> Result<String, WesleyLoweringError> {
    let Some(raw) = map.get(key) else {
        return Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: directive.to_owned(),
            detail: format!("missing required string argument {key:?}"),
        });
    };
    let Some(text) = raw.as_str() else {
        return Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: directive.to_owned(),
            detail: format!("argument {key:?} must be a string"),
        });
    };
    if text.trim().is_empty() || text.chars().any(char::is_control) {
        return Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: directive.to_owned(),
            detail: format!("argument {key:?} must be non-empty and free of control characters"),
        });
    }
    Ok(text.to_owned())
}

fn require_domain_string(
    coordinate: &str,
    directive: &str,
    map: &Map<String, Value>,
    key: &str,
) -> Result<String, WesleyLoweringError> {
    require_non_empty_string(coordinate, directive, map, key)
}

fn require_string_list(
    coordinate: &str,
    directive: &str,
    map: &Map<String, Value>,
    key: &str,
    max_len: usize,
    limit_name: &'static str,
) -> Result<Vec<String>, WesleyLoweringError> {
    let Some(raw) = map.get(key) else {
        return Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: directive.to_owned(),
            detail: format!("missing list argument {key:?}"),
        });
    };
    let Some(items) = raw.as_array() else {
        return Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: directive.to_owned(),
            detail: format!("argument {key:?} must be a list of strings"),
        });
    };
    check_limit(limit_name, items.len(), max_len)?;

    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let Some(text) = entry.as_str() else {
            return Err(WesleyLoweringError::MalformedDirective {
                coordinate: coordinate.to_owned(),
                directive: directive.to_owned(),
                detail: format!("list argument {key:?} expects string entries"),
            });
        };
        if text.trim().is_empty() || text.chars().any(char::is_control) {
            return Err(WesleyLoweringError::MalformedDirective {
                coordinate: coordinate.to_owned(),
                directive: directive.to_owned(),
                detail: format!(
                    "list argument {key:?} entries must be non-empty and free of control characters"
                ),
            });
        }
        out.push(text.to_owned());
    }
    Ok(out)
}

fn require_non_empty_string_list(
    coordinate: &str,
    directive: &str,
    map: &Map<String, Value>,
    key: &str,
    max_len: usize,
    limit_name: &'static str,
) -> Result<Vec<String>, WesleyLoweringError> {
    let out = require_string_list(coordinate, directive, map, key, max_len, limit_name)?;
    if out.is_empty() {
        return Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: directive.to_owned(),
            detail: format!("list argument {key:?} must be non-empty"),
        });
    }
    Ok(out)
}

fn parse_role_list(
    coordinate: &str,
    directive: &str,
    map: &Map<String, Value>,
    key: &str,
    max_roles: usize,
) -> Result<Vec<EvidenceRole>, WesleyLoweringError> {
    let raw_roles = require_non_empty_string_list(
        coordinate,
        directive,
        map,
        key,
        max_roles,
        "max_directive_roles",
    )?;
    let mut lowered = Vec::with_capacity(raw_roles.len());
    for spelling in raw_roles {
        let role = parse_sdl_role_spelling(coordinate, &spelling)?;
        lowered.push(role);
    }
    Ok(lowered)
}

fn parse_sdl_role_spelling(
    coordinate: &str,
    spelling: &str,
) -> Result<EvidenceRole, WesleyLoweringError> {
    match spelling {
        "DIRECT" => Ok(EvidenceRole::Direct),
        "PSEUDONYMOUS" => Ok(EvidenceRole::Pseudonymous),
        "PUBLIC" => Ok(EvidenceRole::Public),
        "QUASI" => Ok(EvidenceRole::Quasi),
        "SENSITIVE" => Ok(EvidenceRole::Sensitive),
        "UNKNOWN" => Ok(EvidenceRole::Unknown),
        other => Err(WesleyLoweringError::InvalidRoleSpelling {
            coordinate: coordinate.to_owned(),
            spelling: other.to_owned(),
        }),
    }
}

fn parse_cardinality(
    coordinate: &str,
    map: &Map<String, Value>,
) -> Result<RelationshipCardinality, WesleyLoweringError> {
    let raw = require_non_empty_string(coordinate, "kenLink", map, "cardinality")?;
    match raw.as_str() {
        "MANY_TO_ONE" => Ok(RelationshipCardinality::ManyToOne),
        other => Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: "kenLink".to_owned(),
            detail: format!("unsupported cardinality {other:?}; expected \"MANY_TO_ONE\""),
        }),
    }
}

fn parse_alignment(
    coordinate: &str,
    map: &Map<String, Value>,
) -> Result<RelationshipAlignment, WesleyLoweringError> {
    let raw = require_non_empty_string(coordinate, "kenLink", map, "alignment")?;
    match raw.as_str() {
        "SAME_CUT" => Ok(RelationshipAlignment::SameCut),
        other => Err(WesleyLoweringError::MalformedDirective {
            coordinate: coordinate.to_owned(),
            directive: "kenLink".to_owned(),
            detail: format!("unsupported alignment {other:?}; expected \"SAME_CUT\""),
        }),
    }
}
