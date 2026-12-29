//! Strict `ken.evidence-catalog/v1` companion schema, validation, canonical
//! digesting, and checked pair binding against an unchanged
//! `wesley-data-catalog/v2` base (`RFC-11` §J01, `ADR-0002`).
//!
//! This module owns:
//! - Exact-member-set wire decoding for `ken.evidence-catalog/v1`.
//! - Standalone structural and semantic validation (lowercase 64-hex base
//!   digest, non-empty unique keys, non-empty unique non-contradictory role
//!   sets sorted by UTF-8, non-null identity domains on comparison keys).
//! - Cross-document binding via [`CheckedCatalogPair`], enforcing digest
//!   binding, complete relation and field maps, non-nullable base grain
//!   components, ordered target grain matching for `MANY_TO_ONE` relationships,
//!   and physical + nominal key compatibility.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{CanonError, canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::catalog::{
    CatalogError, CatalogV2, FieldV2, RelationV2, catalog_digest_hex, validate_catalog_v2,
};

/// Required `format` tag for every `ken.evidence-catalog/v1` companion document.
pub const EVIDENCE_CATALOG_V1_FORMAT: &str = "ken.evidence-catalog/v1";

/// Domain separator used when hashing canonical `ken.evidence-catalog/v1` documents.
pub const EVIDENCE_CATALOG_V1_DOMAIN: &str = "ken.evidence-catalog/v1";

/// Errors returned when decoding, validating, digesting, or binding a
/// `ken.evidence-catalog/v1` companion.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvidenceCatalogError {
    /// Strict JSON decoding or canonical JCS framing failed.
    #[error("canonical evidence catalog encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// Base `wesley-data-catalog/v2` validation or digesting failed.
    #[error(transparent)]
    BaseCatalog(#[from] CatalogError),
    /// Protected operation required a bound evidence companion, but none was supplied.
    #[error("protected operation requires a bound ken.evidence-catalog/v1 companion")]
    RequiresEvidence,
    /// JSON deserialization failed (unknown fields, missing required fields, or wrong types).
    #[error("invalid evidence catalog shape: {0}")]
    InvalidShape(String),
    /// `format` tag did not equal [`EVIDENCE_CATALOG_V1_FORMAT`].
    #[error(
        "unsupported evidence catalog format {found:?}; expected {EVIDENCE_CATALOG_V1_FORMAT:?}"
    )]
    UnsupportedFormat {
        /// Format tag found in the input.
        found: String,
    },
    /// `baseCatalogDigest` was not a 64-character lowercase hexadecimal SHA-256 digest.
    #[error("invalid baseCatalogDigest {found:?}; expected 64 lowercase hex characters")]
    InvalidBaseDigest {
        /// Invalid digest string found in the companion.
        found: String,
    },
    /// Companion `baseCatalogDigest` did not match the canonical digest of the supplied base catalog.
    #[error("base catalog digest mismatch: expected {expected}, found {found}")]
    BaseDigestMismatch {
        /// Canonical SHA-256 hex digest of the supplied `wesley-data-catalog/v2`.
        expected: String,
        /// `baseCatalogDigest` declared inside the companion.
        found: String,
    },
    /// Pinned authority digest did not match the validated base or companion digest.
    #[error("pinned {artifact} digest mismatch: expected {expected}, found {found}")]
    PinnedDigestMismatch {
        /// Which artifact digest failed the pin (`"base catalog"` or `"evidence companion"`).
        artifact: &'static str,
        /// Digest pinned by the accepting authority.
        expected: String,
        /// Digest actually computed from the loaded document.
        found: String,
    },
    /// Required identifier or string value was empty or whitespace-only.
    #[error("field {context} must not be empty")]
    EmptyIdentifier {
        /// Context path identifying the empty field.
        context: String,
    },
    /// Role list was empty.
    #[error("role set in {context} must not be empty")]
    EmptyRoles {
        /// Context path identifying the empty role list.
        context: String,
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
    /// Contradictory role combination (`public` or `unknown` paired with another role).
    #[error(
        "contradictory role set in {context}: standalone role {role:?} cannot coexist with other roles"
    )]
    ContradictoryRoles {
        /// Context path containing the invalid role set.
        context: String,
        /// Standalone role tag (`"public"` or `"unknown"`) that appeared alongside other tags.
        role: &'static str,
    },
    /// Ordered key tuple was empty.
    #[error("key tuple in {context} must not be empty")]
    EmptyKey {
        /// Context path identifying the empty key tuple.
        context: String,
    },
    /// Ordered key tuple repeated a component field ID.
    #[error("repeated key component {component:?} in {context}")]
    DuplicateKeyComponent {
        /// Repeated field ID.
        component: String,
        /// Context path identifying the key tuple.
        context: String,
    },
    /// Base catalog relation was missing from the companion's `relations` map.
    #[error("evidence catalog is missing base relation {relation:?}")]
    MissingRelation {
        /// Relation name present in the base catalog but absent from the companion.
        relation: String,
    },
    /// Companion declared a relation absent from the base catalog.
    #[error("evidence catalog references unknown base relation {relation:?}")]
    UnknownRelation {
        /// Unknown relation name.
        relation: String,
    },
    /// Base catalog field was missing from the companion relation's `fields` map.
    #[error("evidence catalog relation {relation:?} is missing base field {field_id:?}")]
    MissingField {
        /// Relation name.
        relation: String,
        /// Field ID present in the base relation but absent from the companion.
        field_id: String,
    },
    /// Companion declared a field absent from the base catalog relation.
    #[error("evidence catalog relation {relation:?} references unknown base field {field_id:?}")]
    UnknownField {
        /// Relation name.
        relation: String,
        /// Unknown field ID.
        field_id: String,
    },
    /// Companion relation declared an empty `fields` map.
    #[error("evidence catalog relation {relation:?} must declare at least one field")]
    EmptyRelationFields {
        /// Relation name.
        relation: String,
    },
    /// Companion marked a base catalog grain dimension as nullable.
    #[error("grain component {relation}.{field_id} must not be nullable")]
    NullableGrainComponent {
        /// Relation name.
        relation: String,
        /// Grain dimension marked nullable.
        field_id: String,
    },
    /// Key or endpoint referenced an undeclared relation or field.
    #[error("unresolved {kind} reference {target:?} in {context}")]
    UnresolvedReference {
        /// Kind of reference (`"relation"` or `"field"`).
        kind: &'static str,
        /// Unresolved identifier.
        target: String,
        /// Context path containing the reference.
        context: String,
    },
    /// Contradictory declaration inside privacy units or relationships.
    #[error("contradictory declaration in {context}: {reason}")]
    ContradictoryDeclaration {
        /// Context path of the contradiction.
        context: String,
        /// Explanation of the contradiction.
        reason: String,
    },
    /// Relationship target key did not match the target relation's ordered grain.
    #[error(
        "relationship {relationship:?} target key {found_key:?} does not match ordered grain {expected_grain:?} of relation {relation:?}"
    )]
    TargetKeyGrainMismatch {
        /// Relationship name.
        relationship: String,
        /// Target relation name.
        relation: String,
        /// Base catalog ordered grain of the target relation.
        expected_grain: Vec<String>,
        /// Target key declared on the relationship.
        found_key: Vec<String>,
    },
    /// Relationship key components had incompatible physical or nominal types.
    #[error(
        "relationship {relationship:?} key component {component_index} ({from_field} -> {to_field}) is incompatible: {reason}"
    )]
    IncompatibleRelationshipKey {
        /// Relationship name.
        relationship: String,
        /// Zero-based index in the ordered key tuple.
        component_index: usize,
        /// Qualified source field (`"Rel.field"`).
        from_field: String,
        /// Qualified target field (`"Rel.field"`).
        to_field: String,
        /// Explanation of the incompatibility.
        reason: String,
    },
}

/// Classification role tag attached to a field or relationship in
/// `ken.evidence-catalog/v1` (`RFC-11` §J01).
///
/// Variant declaration order matches UTF-8 lexicographic order of the
/// canonical wire strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceRole {
    /// Directly identifies a subject.
    Direct,
    /// Enables matching through a scoped token.
    Pseudonymous,
    /// Explicitly public classification (must appear alone).
    Public,
    /// Can distinguish a subject in combination with other attributes.
    Quasi,
    /// Marks protected or sensitive information.
    Sensitive,
    /// Explicit unknown classification (must appear alone; never implies public).
    Unknown,
}

impl EvidenceRole {
    /// Returns the canonical wire spelling of this role tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Pseudonymous => "pseudonymous",
            Self::Public => "public",
            Self::Quasi => "quasi",
            Self::Sensitive => "sensitive",
            Self::Unknown => "unknown",
        }
    }

    /// Returns `true` if this role tag must appear alone in a role set
    /// (`public` or `unknown`).
    #[must_use]
    pub const fn is_standalone(self) -> bool {
        matches!(self, Self::Public | Self::Unknown)
    }
}

/// Declared multiplicity of a relationship in `ken.evidence-catalog/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RelationshipCardinality {
    /// Each source row matches at most one target row (target key equals target grain).
    ManyToOne,
}

/// Declared temporal/cut alignment requirement of a relationship in
/// `ken.evidence-catalog/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RelationshipAlignment {
    /// Both endpoints must resolve from the exact same committed native cut.
    SameCut,
}

/// Declared subject counting unit for a relation in `ken.evidence-catalog/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivacyUnitV1 {
    /// Non-empty scoped identity domain for the counting unit.
    pub domain: String,
    /// Ordered non-empty list of unique field IDs forming the unit tuple.
    pub key: Vec<String>,
}

/// Evidence metadata for one field in a relation (`ken.evidence-catalog/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FieldEvidenceV1 {
    /// Whether the field may hold null values (must be `false` for base grain components).
    pub nullable: bool,
    /// Scoped identity domain (`null` means no identity comparison).
    #[serde(deserialize_with = "deserialize_explicit_option")]
    pub domain: Option<String>,
    /// Non-empty set of unique classification roles, canonicalized in UTF-8 order.
    pub roles: Vec<EvidenceRole>,
}

/// Evidence metadata for one relation (`ken.evidence-catalog/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelationEvidenceV1 {
    /// Declared subject counting unit (`null` means no established counting unit).
    #[serde(deserialize_with = "deserialize_explicit_option")]
    pub privacy_unit: Option<PrivacyUnitV1>,
    /// Complete map from base relation field IDs to field evidence metadata.
    pub fields: BTreeMap<String, FieldEvidenceV1>,
}

/// One endpoint (`from` or `to`) of a declared relationship in `ken.evidence-catalog/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelationshipEndpointV1 {
    /// Relation name in the bound base catalog.
    pub relation: String,
    /// Ordered non-empty list of unique field IDs in `relation`.
    pub key: Vec<String>,
}

/// Declared relationship between two relations in `ken.evidence-catalog/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelationshipEvidenceV1 {
    /// Source ("many") endpoint of the relationship.
    pub from: RelationshipEndpointV1,
    /// Target ("one") endpoint of the relationship.
    pub to: RelationshipEndpointV1,
    /// Declared multiplicity of the relationship.
    pub cardinality: RelationshipCardinality,
    /// Declared cut alignment requirement.
    pub alignment: RelationshipAlignment,
    /// Non-empty set of unique classification roles for the association itself.
    pub roles: Vec<EvidenceRole>,
}

/// Top-level `ken.evidence-catalog/v1` companion artifact (`RFC-11` §J01, `ADR-0002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceCatalogV1 {
    /// Format identifier (must equal [`EVIDENCE_CATALOG_V1_FORMAT`]).
    pub format: String,
    /// Lowercase 64-hex canonical SHA-256 digest of the bound `wesley-data-catalog/v2`.
    pub base_catalog_digest: String,
    /// Complete map from base relation names to evidence metadata.
    pub relations: BTreeMap<String, RelationEvidenceV1>,
    /// Named relationship declarations over the bound relations.
    pub relationships: BTreeMap<String, RelationshipEvidenceV1>,
}

/// A validated pair binding an unchanged `wesley-data-catalog/v2` base catalog
/// to its `ken.evidence-catalog/v1` companion, pinning both canonical digests.
///
/// Fields are private so an unchecked pair can never be constructed outside
/// validation. Construct via [`CheckedCatalogPair::bind`],
/// [`CheckedCatalogPair::bind_pinned`], [`CheckedCatalogPair::bind_required`],
/// or the JSON loaders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCatalogPair {
    base: CatalogV2,
    base_digest: String,
    companion: EvidenceCatalogV1,
    companion_digest: String,
}

impl CheckedCatalogPair {
    /// Validates and binds `companion` against an unchanged `base` catalog.
    ///
    /// Canonicalizes unique role sets in UTF-8 order while preserving all
    /// declared key tuple orders, and computes both domain-separated digests.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceCatalogError`] if either document is invalid, the
    /// base digest mismatches, relation or field maps are incomplete or contain
    /// unknown entries, any base grain component is marked nullable, or any
    /// relationship violates grain, domain, physical type, or nominal type rules.
    pub fn bind(
        base: CatalogV2,
        mut companion: EvidenceCatalogV1,
    ) -> Result<Self, EvidenceCatalogError> {
        validate_catalog_v2(&base)?;
        let base_digest = catalog_digest_hex(&base)?;
        validate_evidence_catalog_v1(&companion)?;

        if companion.base_catalog_digest != base_digest {
            return Err(EvidenceCatalogError::BaseDigestMismatch {
                expected: base_digest,
                found: companion.base_catalog_digest,
            });
        }

        validate_against_base(&base, &companion)?;
        canonicalize_companion_roles(&mut companion);
        let companion_digest = compute_canonical_digest(&companion)?;

        Ok(Self {
            base,
            base_digest,
            companion,
            companion_digest,
        })
    }

    /// Validates a required companion for a protected operation, returning
    /// [`EvidenceCatalogError::RequiresEvidence`] when `companion` is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceCatalogError::BaseCatalog`] if `base` is invalid,
    /// [`EvidenceCatalogError::RequiresEvidence`] if `companion` is absent, or
    /// any binding error from [`Self::bind`].
    pub fn bind_required(
        base: CatalogV2,
        companion: Option<EvidenceCatalogV1>,
    ) -> Result<Self, EvidenceCatalogError> {
        validate_catalog_v2(&base)?;
        let Some(companion) = companion else {
            return Err(EvidenceCatalogError::RequiresEvidence);
        };
        Self::bind(base, companion)
    }

    /// Validates and binds `companion` against `base` while pinning both
    /// digests to the exact authority-approved hex values.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceCatalogError`] if binding fails or if either computed
    /// digest disagrees with the pinned expectation.
    pub fn bind_pinned(
        base: CatalogV2,
        companion: EvidenceCatalogV1,
        expected_base_digest: &str,
        expected_companion_digest: &str,
    ) -> Result<Self, EvidenceCatalogError> {
        let pair = Self::bind(base, companion)?;
        if pair.base_digest != expected_base_digest {
            return Err(EvidenceCatalogError::PinnedDigestMismatch {
                artifact: "base catalog",
                expected: expected_base_digest.to_owned(),
                found: pair.base_digest,
            });
        }
        if pair.companion_digest != expected_companion_digest {
            return Err(EvidenceCatalogError::PinnedDigestMismatch {
                artifact: "evidence companion",
                expected: expected_companion_digest.to_owned(),
                found: pair.companion_digest,
            });
        }
        Ok(pair)
    }

    /// Returns the validated `wesley-data-catalog/v2` base catalog.
    #[must_use]
    pub const fn base(&self) -> &CatalogV2 {
        &self.base
    }

    /// Returns the canonical SHA-256 hex digest of the base catalog under
    /// `wesley-data-catalog/v2`.
    #[must_use]
    pub fn base_digest(&self) -> &str {
        &self.base_digest
    }

    /// Returns the validated, role-canonicalized `ken.evidence-catalog/v1` companion.
    #[must_use]
    pub const fn companion(&self) -> &EvidenceCatalogV1 {
        &self.companion
    }

    /// Returns the canonical SHA-256 hex digest of the companion under
    /// `ken.evidence-catalog/v1`.
    #[must_use]
    pub fn companion_digest(&self) -> &str {
        &self.companion_digest
    }

    /// Serializes the validated, role-canonicalized companion to RFC 8785
    /// canonical JCS bytes (`RFC-00` §I03, `RFC-11` §J01–J02).
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceCatalogError`] if serialization or JCS framing fails.
    pub fn companion_canonical_bytes(&self) -> Result<Vec<u8>, EvidenceCatalogError> {
        compute_canonical_bytes(&self.companion)
    }

    /// Returns `(base_digest, companion_digest)` as a pinned pair.
    #[must_use]
    pub fn digests(&self) -> (&str, &str) {
        (&self.base_digest, &self.companion_digest)
    }

    /// Looks up companion evidence metadata for `relation`.
    #[must_use]
    pub fn relation_evidence(&self, relation: &str) -> Option<&RelationEvidenceV1> {
        self.companion.relations.get(relation)
    }

    /// Looks up companion evidence metadata for `field_id` in `relation`.
    #[must_use]
    pub fn field_evidence(&self, relation: &str, field_id: &str) -> Option<&FieldEvidenceV1> {
        self.companion
            .relations
            .get(relation)
            .and_then(|rel| rel.fields.get(field_id))
    }

    /// Looks up a declared relationship by name.
    #[must_use]
    pub fn relationship(&self, name: &str) -> Option<&RelationshipEvidenceV1> {
        self.companion.relationships.get(name)
    }

    /// Consumes the checked pair, returning `(base, companion)`.
    #[must_use]
    pub fn into_parts(self) -> (CatalogV2, EvidenceCatalogV1) {
        (self.base, self.companion)
    }
}

/// Decodes, validates, and role-canonicalizes a standalone
/// `ken.evidence-catalog/v1` JSON document.
///
/// Uses [`ken_canon::decode_strict_json`] before deserialization so duplicate
/// object keys, invalid UTF-8, NUL characters, and unsafe untagged integers are
/// rejected before any schema check runs.
///
/// # Errors
///
/// Returns [`EvidenceCatalogError`] if strict decoding fails, the format tag
/// is unsupported, any member is missing or unknown, or any standalone
/// structural, role, key, or domain rule is violated.
pub fn load_evidence_catalog_v1_json(
    input: &str,
) -> Result<EvidenceCatalogV1, EvidenceCatalogError> {
    let value = decode_strict_json(input.as_bytes())?;
    let format = extract_format_tag(&value)?;
    if format != EVIDENCE_CATALOG_V1_FORMAT {
        return Err(EvidenceCatalogError::UnsupportedFormat { found: format });
    }
    let mut companion: EvidenceCatalogV1 = serde_json::from_value(value)
        .map_err(|err| EvidenceCatalogError::InvalidShape(err.to_string()))?;
    validate_evidence_catalog_v1(&companion)?;
    canonicalize_companion_roles(&mut companion);
    Ok(companion)
}

/// Validates an in-memory [`EvidenceCatalogV1`] against all standalone
/// `ken.evidence-catalog/v1` invariants.
///
/// # Errors
///
/// Returns [`EvidenceCatalogError`] on unsupported format, invalid base digest
/// syntax, empty identifiers, invalid or duplicate roles, empty or repeated key
/// components, unresolved internal references, or contradictory declarations.
pub fn validate_evidence_catalog_v1(
    companion: &EvidenceCatalogV1,
) -> Result<(), EvidenceCatalogError> {
    if companion.format != EVIDENCE_CATALOG_V1_FORMAT {
        return Err(EvidenceCatalogError::UnsupportedFormat {
            found: companion.format.clone(),
        });
    }
    if !is_lowercase_sha256_hex(&companion.base_catalog_digest) {
        return Err(EvidenceCatalogError::InvalidBaseDigest {
            found: companion.base_catalog_digest.clone(),
        });
    }

    for (rel_name, rel_ev) in &companion.relations {
        require_non_empty(rel_name, "relations.<name>")?;
        validate_relation_evidence_standalone(rel_name, rel_ev)?;
    }

    for (rel_key, rel_decl) in &companion.relationships {
        require_non_empty(rel_key, "relationships.<name>")?;
        validate_relationship_standalone(rel_key, rel_decl, &companion.relations)?;
    }

    Ok(())
}

/// Computes the canonical RFC 8785 JCS byte representation of a validated
/// [`EvidenceCatalogV1`] (with unique role sets sorted by UTF-8 and ordered
/// key tuples preserved).
///
/// # Errors
///
/// Returns [`EvidenceCatalogError`] if validation, serialization, or JCS
/// canonicalization fails.
pub fn evidence_catalog_canonical_bytes(
    companion: &EvidenceCatalogV1,
) -> Result<Vec<u8>, EvidenceCatalogError> {
    validate_evidence_catalog_v1(companion)?;
    let mut canonical = companion.clone();
    canonicalize_companion_roles(&mut canonical);
    compute_canonical_bytes(&canonical)
}

/// Computes the domain-separated canonical SHA-256 hex digest of a validated
/// [`EvidenceCatalogV1`].
///
/// Frames the canonical payload (with unique role sets sorted by UTF-8 and
/// key tuple order preserved) as:
/// `SHA256(UTF8("ken.evidence-catalog/v1") || 0x00 || JCS(companion))`.
///
/// # Errors
///
/// Returns [`EvidenceCatalogError`] if validation fails, serialization fails,
/// or JCS framing rejects the value.
pub fn evidence_catalog_digest_hex(
    companion: &EvidenceCatalogV1,
) -> Result<String, EvidenceCatalogError> {
    validate_evidence_catalog_v1(companion)?;
    let mut canonical = companion.clone();
    canonicalize_companion_roles(&mut canonical);
    compute_canonical_digest(&canonical)
}

/// Decodes and binds a `wesley-data-catalog/v2` JSON base and its
/// `ken.evidence-catalog/v1` JSON companion into a [`CheckedCatalogPair`].
///
/// # Errors
///
/// Returns [`EvidenceCatalogError`] if either document fails strict decoding or
/// validation, or if cross-document binding fails.
pub fn load_checked_catalog_pair_json(
    base_json: &str,
    companion_json: &str,
) -> Result<CheckedCatalogPair, EvidenceCatalogError> {
    let base = crate::catalog::load_catalog_v2_json(base_json)?;
    let companion = load_evidence_catalog_v1_json(companion_json)?;
    CheckedCatalogPair::bind(base, companion)
}

/// Decodes a `wesley-data-catalog/v2` JSON base and requires an accompanying
/// `ken.evidence-catalog/v1` JSON companion for protected operations.
///
/// Returns [`EvidenceCatalogError::RequiresEvidence`] when `companion_json` is
/// `None`.
///
/// # Errors
///
/// Returns [`EvidenceCatalogError`] if base decoding fails, the companion is
/// missing, or companion decoding/binding fails.
pub fn load_required_catalog_pair_json(
    base_json: &str,
    companion_json: Option<&str>,
) -> Result<CheckedCatalogPair, EvidenceCatalogError> {
    let base = crate::catalog::load_catalog_v2_json(base_json)?;
    let Some(raw_companion) = companion_json else {
        return Err(EvidenceCatalogError::RequiresEvidence);
    };
    let companion = load_evidence_catalog_v1_json(raw_companion)?;
    CheckedCatalogPair::bind(base, companion)
}

/// Decodes, validates, and binds a base/companion JSON pair while enforcing
/// exact authority-pinned digests for both documents.
///
/// # Errors
///
/// Returns [`EvidenceCatalogError`] if decoding, validation, binding, or either
/// digest pin check fails.
pub fn load_pinned_catalog_pair_json(
    base_json: &str,
    companion_json: &str,
    expected_base_digest: &str,
    expected_companion_digest: &str,
) -> Result<CheckedCatalogPair, EvidenceCatalogError> {
    let base = crate::catalog::load_catalog_v2_json(base_json)?;
    let companion = load_evidence_catalog_v1_json(companion_json)?;
    CheckedCatalogPair::bind_pinned(
        base,
        companion,
        expected_base_digest,
        expected_companion_digest,
    )
}

fn deserialize_explicit_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

fn extract_format_tag(value: &serde_json::Value) -> Result<String, EvidenceCatalogError> {
    value
        .as_object()
        .and_then(|obj| obj.get("format"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            EvidenceCatalogError::InvalidShape(
                "evidence catalog document must contain a top-level string \"format\" field"
                    .to_owned(),
            )
        })
}

fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn require_non_empty(value: &str, context: &str) -> Result<(), EvidenceCatalogError> {
    if value.trim().is_empty() {
        return Err(EvidenceCatalogError::EmptyIdentifier {
            context: context.to_owned(),
        });
    }
    Ok(())
}

fn validate_roles(roles: &[EvidenceRole], context: &str) -> Result<(), EvidenceCatalogError> {
    if roles.is_empty() {
        return Err(EvidenceCatalogError::EmptyRoles {
            context: context.to_owned(),
        });
    }

    let mut seen = BTreeSet::new();
    for &role in roles {
        if !seen.insert(role) {
            return Err(EvidenceCatalogError::DuplicateEntry {
                kind: "role",
                value: role.as_str().to_owned(),
                context: context.to_owned(),
            });
        }
    }

    if roles.len() > 1 {
        for &role in roles {
            if role.is_standalone() {
                return Err(EvidenceCatalogError::ContradictoryRoles {
                    context: context.to_owned(),
                    role: role.as_str(),
                });
            }
        }
    }

    Ok(())
}

fn validate_key_tuple(
    key: &[String],
    fields: &BTreeMap<String, FieldEvidenceV1>,
    context: &str,
) -> Result<(), EvidenceCatalogError> {
    if key.is_empty() {
        return Err(EvidenceCatalogError::EmptyKey {
            context: context.to_owned(),
        });
    }

    let mut seen = BTreeSet::new();
    for component in key {
        require_non_empty(component, &format!("{context}[]"))?;
        if !seen.insert(component.as_str()) {
            return Err(EvidenceCatalogError::DuplicateKeyComponent {
                component: component.clone(),
                context: context.to_owned(),
            });
        }
        if !fields.contains_key(component.as_str()) {
            return Err(EvidenceCatalogError::UnresolvedReference {
                kind: "field",
                target: component.clone(),
                context: context.to_owned(),
            });
        }
    }

    Ok(())
}

fn validate_relation_evidence_standalone(
    rel_name: &str,
    rel_ev: &RelationEvidenceV1,
) -> Result<(), EvidenceCatalogError> {
    if rel_ev.fields.is_empty() {
        return Err(EvidenceCatalogError::EmptyRelationFields {
            relation: rel_name.to_owned(),
        });
    }

    for (field_id, field_ev) in &rel_ev.fields {
        let field_ctx = format!("relations.{rel_name}.fields.{field_id}");
        require_non_empty(field_id, &format!("relations.{rel_name}.fields.<id>"))?;
        if let Some(domain) = &field_ev.domain {
            require_non_empty(domain, &format!("{field_ctx}.domain"))?;
        }
        validate_roles(&field_ev.roles, &format!("{field_ctx}.roles"))?;
    }

    if let Some(unit) = &rel_ev.privacy_unit {
        validate_privacy_unit(rel_name, unit, &rel_ev.fields)?;
    }

    Ok(())
}

fn validate_privacy_unit(
    rel_name: &str,
    unit: &PrivacyUnitV1,
    fields: &BTreeMap<String, FieldEvidenceV1>,
) -> Result<(), EvidenceCatalogError> {
    let ctx = format!("relations.{rel_name}.privacyUnit");
    require_non_empty(&unit.domain, &format!("{ctx}.domain"))?;
    validate_key_tuple(&unit.key, fields, &format!("{ctx}.key"))?;

    for component in &unit.key {
        let field = fields.get(component.as_str()).ok_or_else(|| {
            EvidenceCatalogError::UnresolvedReference {
                kind: "field",
                target: component.clone(),
                context: format!("{ctx}.key"),
            }
        })?;
        if field.domain.is_none() {
            return Err(EvidenceCatalogError::ContradictoryDeclaration {
                context: ctx,
                reason: format!(
                    "privacyUnit key component {component:?} has null domain and cannot identify a counting unit"
                ),
            });
        }
    }

    if let [only_component] = unit.key.as_slice() {
        let field_domain = fields
            .get(only_component.as_str())
            .and_then(|field| field.domain.as_deref());
        if field_domain != Some(unit.domain.as_str()) {
            return Err(EvidenceCatalogError::ContradictoryDeclaration {
                context: ctx,
                reason: format!(
                    "single-component privacyUnit domain {:?} disagrees with field {:?} domain {:?}",
                    unit.domain, only_component, field_domain
                ),
            });
        }
    }

    Ok(())
}

fn resolve_endpoint<'a>(
    endpoint: &RelationshipEndpointV1,
    relations: &'a BTreeMap<String, RelationEvidenceV1>,
    context: &str,
) -> Result<&'a RelationEvidenceV1, EvidenceCatalogError> {
    require_non_empty(&endpoint.relation, &format!("{context}.relation"))?;
    let rel = relations.get(endpoint.relation.as_str()).ok_or_else(|| {
        EvidenceCatalogError::UnresolvedReference {
            kind: "relation",
            target: endpoint.relation.clone(),
            context: format!("{context}.relation"),
        }
    })?;
    validate_key_tuple(&endpoint.key, &rel.fields, &format!("{context}.key"))?;
    Ok(rel)
}

fn validate_relationship_standalone(
    name: &str,
    rel: &RelationshipEvidenceV1,
    relations: &BTreeMap<String, RelationEvidenceV1>,
) -> Result<(), EvidenceCatalogError> {
    let ctx = format!("relationships.{name}");
    validate_roles(&rel.roles, &format!("{ctx}.roles"))?;

    let from_rel = resolve_endpoint(&rel.from, relations, &format!("{ctx}.from"))?;
    let to_rel = resolve_endpoint(&rel.to, relations, &format!("{ctx}.to"))?;

    if rel.from == rel.to {
        return Err(EvidenceCatalogError::ContradictoryDeclaration {
            context: ctx,
            reason: "relationship from and to endpoints must not be identical".to_owned(),
        });
    }

    if rel.from.key.len() != rel.to.key.len() {
        return Err(EvidenceCatalogError::ContradictoryDeclaration {
            context: ctx,
            reason: format!(
                "key arity mismatch: from has {} components, to has {}",
                rel.from.key.len(),
                rel.to.key.len()
            ),
        });
    }

    for (idx, (from_col, to_col)) in rel.from.key.iter().zip(rel.to.key.iter()).enumerate() {
        let from_field = from_rel.fields.get(from_col.as_str()).ok_or_else(|| {
            EvidenceCatalogError::UnresolvedReference {
                kind: "field",
                target: from_col.clone(),
                context: format!("{ctx}.from.key"),
            }
        })?;
        let to_field = to_rel.fields.get(to_col.as_str()).ok_or_else(|| {
            EvidenceCatalogError::UnresolvedReference {
                kind: "field",
                target: to_col.clone(),
                context: format!("{ctx}.to.key"),
            }
        })?;
        validate_key_pair_domains(&ctx, idx, from_col, from_field, to_col, to_field)?;
    }

    Ok(())
}

fn validate_key_pair_domains(
    ctx: &str,
    idx: usize,
    from_col: &str,
    from_field: &FieldEvidenceV1,
    to_col: &str,
    to_field: &FieldEvidenceV1,
) -> Result<(), EvidenceCatalogError> {
    match (from_field.domain.as_deref(), to_field.domain.as_deref()) {
        (Some(from_domain), Some(to_domain)) if from_domain == to_domain => Ok(()),
        (None, _) | (_, None) => Err(EvidenceCatalogError::ContradictoryDeclaration {
            context: ctx.to_owned(),
            reason: format!(
                "key component {idx} ({from_col} -> {to_col}) requires non-null identity domains on both sides"
            ),
        }),
        (Some(from_domain), Some(to_domain)) => {
            Err(EvidenceCatalogError::ContradictoryDeclaration {
                context: ctx.to_owned(),
                reason: format!(
                    "key component {idx} ({from_col} -> {to_col}) identity domain mismatch: {from_domain:?} vs {to_domain:?}"
                ),
            })
        }
    }
}

fn validate_against_base(
    base: &CatalogV2,
    companion: &EvidenceCatalogV1,
) -> Result<(), EvidenceCatalogError> {
    let base_relations: BTreeMap<&str, &RelationV2> = base
        .relations
        .iter()
        .map(|rel| (rel.name.as_str(), rel))
        .collect();

    for rel in &base.relations {
        if !companion.relations.contains_key(rel.name.as_str()) {
            return Err(EvidenceCatalogError::MissingRelation {
                relation: rel.name.clone(),
            });
        }
    }

    for (rel_name, rel_ev) in &companion.relations {
        let base_rel = base_relations
            .get(rel_name.as_str())
            .copied()
            .ok_or_else(|| EvidenceCatalogError::UnknownRelation {
                relation: rel_name.clone(),
            })?;
        validate_relation_against_base(base_rel, rel_ev)?;
    }

    for (rel_key, rel_decl) in &companion.relationships {
        validate_relationship_against_base(rel_key, rel_decl, &base_relations)?;
    }

    Ok(())
}

fn validate_relation_against_base(
    base_rel: &RelationV2,
    rel_ev: &RelationEvidenceV1,
) -> Result<(), EvidenceCatalogError> {
    let base_fields: BTreeMap<&str, &FieldV2> = base_rel
        .fields
        .iter()
        .map(|field| (field.id.as_str(), field))
        .collect();

    for field in &base_rel.fields {
        if !rel_ev.fields.contains_key(field.id.as_str()) {
            return Err(EvidenceCatalogError::MissingField {
                relation: base_rel.name.clone(),
                field_id: field.id.clone(),
            });
        }
    }

    for field_id in rel_ev.fields.keys() {
        if !base_fields.contains_key(field_id.as_str()) {
            return Err(EvidenceCatalogError::UnknownField {
                relation: base_rel.name.clone(),
                field_id: field_id.clone(),
            });
        }
    }

    for grain_dim in &base_rel.grain {
        let field_ev = rel_ev.fields.get(grain_dim.as_str()).ok_or_else(|| {
            EvidenceCatalogError::MissingField {
                relation: base_rel.name.clone(),
                field_id: grain_dim.clone(),
            }
        })?;
        if field_ev.nullable {
            return Err(EvidenceCatalogError::NullableGrainComponent {
                relation: base_rel.name.clone(),
                field_id: grain_dim.clone(),
            });
        }
    }

    Ok(())
}

fn validate_relationship_against_base(
    name: &str,
    rel: &RelationshipEvidenceV1,
    base_relations: &BTreeMap<&str, &RelationV2>,
) -> Result<(), EvidenceCatalogError> {
    let base_from = base_relations
        .get(rel.from.relation.as_str())
        .copied()
        .ok_or_else(|| EvidenceCatalogError::UnknownRelation {
            relation: rel.from.relation.clone(),
        })?;
    let base_to = base_relations
        .get(rel.to.relation.as_str())
        .copied()
        .ok_or_else(|| EvidenceCatalogError::UnknownRelation {
            relation: rel.to.relation.clone(),
        })?;

    match rel.cardinality {
        RelationshipCardinality::ManyToOne => {
            if rel.to.key != base_to.grain {
                return Err(EvidenceCatalogError::TargetKeyGrainMismatch {
                    relationship: name.to_owned(),
                    relation: base_to.name.clone(),
                    expected_grain: base_to.grain.clone(),
                    found_key: rel.to.key.clone(),
                });
            }
        }
    }

    let from_fields: BTreeMap<&str, &FieldV2> = base_from
        .fields
        .iter()
        .map(|f| (f.id.as_str(), f))
        .collect();
    let to_fields: BTreeMap<&str, &FieldV2> =
        base_to.fields.iter().map(|f| (f.id.as_str(), f)).collect();

    for (idx, (from_col, to_col)) in rel.from.key.iter().zip(rel.to.key.iter()).enumerate() {
        let from_field = from_fields.get(from_col.as_str()).copied().ok_or_else(|| {
            EvidenceCatalogError::UnknownField {
                relation: base_from.name.clone(),
                field_id: from_col.clone(),
            }
        })?;
        let to_field = to_fields.get(to_col.as_str()).copied().ok_or_else(|| {
            EvidenceCatalogError::UnknownField {
                relation: base_to.name.clone(),
                field_id: to_col.clone(),
            }
        })?;
        validate_key_pair_base_types(
            name,
            idx,
            &base_from.name,
            from_field,
            &base_to.name,
            to_field,
        )?;
    }

    Ok(())
}

fn validate_key_pair_base_types(
    relationship: &str,
    component_index: usize,
    from_relation: &str,
    from_field: &FieldV2,
    to_relation: &str,
    to_field: &FieldV2,
) -> Result<(), EvidenceCatalogError> {
    let from_qual = format!("{from_relation}.{}", from_field.id);
    let to_qual = format!("{to_relation}.{}", to_field.id);

    if from_field.physical_type != to_field.physical_type {
        return Err(EvidenceCatalogError::IncompatibleRelationshipKey {
            relationship: relationship.to_owned(),
            component_index,
            from_field: from_qual,
            to_field: to_qual,
            reason: format!(
                "physicalType mismatch: {:?} vs {:?}",
                from_field.physical_type, to_field.physical_type
            ),
        });
    }

    let from_sem = &from_field.semantic_type;
    let to_sem = &to_field.semantic_type;
    if from_sem.quantity_kind != to_sem.quantity_kind {
        return Err(EvidenceCatalogError::IncompatibleRelationshipKey {
            relationship: relationship.to_owned(),
            component_index,
            from_field: from_qual,
            to_field: to_qual,
            reason: format!(
                "quantityKind mismatch: {:?} vs {:?}",
                from_sem.quantity_kind, to_sem.quantity_kind
            ),
        });
    }
    if from_sem.unit != to_sem.unit {
        return Err(EvidenceCatalogError::IncompatibleRelationshipKey {
            relationship: relationship.to_owned(),
            component_index,
            from_field: from_qual,
            to_field: to_qual,
            reason: format!("unit mismatch: {:?} vs {:?}", from_sem.unit, to_sem.unit),
        });
    }
    if from_sem.currency != to_sem.currency {
        return Err(EvidenceCatalogError::IncompatibleRelationshipKey {
            relationship: relationship.to_owned(),
            component_index,
            from_field: from_qual,
            to_field: to_qual,
            reason: format!(
                "currency mismatch: {:?} vs {:?}",
                from_sem.currency, to_sem.currency
            ),
        });
    }
    if from_sem.temporal_role != to_sem.temporal_role {
        return Err(EvidenceCatalogError::IncompatibleRelationshipKey {
            relationship: relationship.to_owned(),
            component_index,
            from_field: from_qual,
            to_field: to_qual,
            reason: format!(
                "temporalRole mismatch: {:?} vs {:?}",
                from_sem.temporal_role, to_sem.temporal_role
            ),
        });
    }

    Ok(())
}

fn canonicalize_companion_roles(companion: &mut EvidenceCatalogV1) {
    for rel_ev in companion.relations.values_mut() {
        for field_ev in rel_ev.fields.values_mut() {
            field_ev
                .roles
                .sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        }
    }
    for rel_decl in companion.relationships.values_mut() {
        rel_decl
            .roles
            .sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
    }
}

fn compute_canonical_bytes(companion: &EvidenceCatalogV1) -> Result<Vec<u8>, EvidenceCatalogError> {
    let value = serde_json::to_value(companion)
        .map_err(|err| EvidenceCatalogError::InvalidShape(err.to_string()))?;
    Ok(canonicalize_value_jcs(&value)?)
}

fn compute_canonical_digest(companion: &EvidenceCatalogV1) -> Result<String, EvidenceCatalogError> {
    let value = serde_json::to_value(companion)
        .map_err(|err| EvidenceCatalogError::InvalidShape(err.to_string()))?;
    Ok(domain_digest_hex(EVIDENCE_CATALOG_V1_DOMAIN, &value)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_role_ord_matches_utf8_wire_order() {
        let all = [
            EvidenceRole::Direct,
            EvidenceRole::Pseudonymous,
            EvidenceRole::Public,
            EvidenceRole::Quasi,
            EvidenceRole::Sensitive,
            EvidenceRole::Unknown,
        ];
        for pair in all.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(pair[0].as_str().as_bytes() < pair[1].as_str().as_bytes());
        }
    }

    #[test]
    fn lowercase_sha256_hex_check_accepts_only_64_lowercase_hex_chars() {
        assert!(is_lowercase_sha256_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_lowercase_sha256_hex(
            "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_lowercase_sha256_hex("0123456789abcdef"));
        assert!(!is_lowercase_sha256_hex(
            "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
    }
}
