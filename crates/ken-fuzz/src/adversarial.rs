//! Seeded adversarial invalid catalog, framing, and ledger fixture generator (`F1b`, `F01`).
//!
//! Emits deliberately invalid fixtures separately from [`crate::generate_valid_fixture`],
//! recording:
//! - generator name/version, seed (decimal string for JCS safety), and `ObligationClass::Invalid`;
//! - the specific [`AdversarialClass`] and [`ExpectedRejection`];
//! - the exact preserved `raw_invalid_bytes` (including non-UTF-8 sequences, duplicate JSON
//!   object keys, untagged unsafe integers, and truncated tails that `serde_json::Value` would
//!   otherwise reject or normalize away).
//!
//! Uses [`crate::gen::SplitMix64`] with no host clock or external entropy so identical
//! `(seed, class)` inputs always produce byte-identical fixtures.

use ken_canon::{canonicalize_value_jcs, domain_digest_hex};
use ken_catalog::{
    CATALOG_V3_FORMAT, CatalogV2, FieldV2, MeasureLaw, RelationV2, SemanticTypeV2,
    catalog_digest_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::r#gen::{
    FixtureConfig, GENERATOR_NAME, GENERATOR_VERSION, GenError, ObligationClass, SplitMix64,
    generate_valid_catalog_with_config,
};

/// Format tag for serialized [`AdversarialFixture`] documents.
pub const ADVERSARIAL_FIXTURE_FORMAT: &str = "ken-fuzz-adversarial/v1";

/// Domain separator for hashing canonical [`AdversarialFixture`] documents.
pub const ADVERSARIAL_FIXTURE_DOMAIN: &str = "ken-fuzz-adversarial/v1";

const BASE_EVENT_TIME_MS: i64 = 1_704_067_200_000; // 2024-01-01T00:00:00Z (fixed, never host clock)

/// Closed set of adversarial failure modes emitted by `ken-fuzz` (`F1b`, `F01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdversarialClass {
    /// Relation grain is empty or references a field not declared in `fields`.
    MalformedGrain,
    /// `additiveAcross` references a dimension absent from the relation's grain.
    UnknownDimension,
    /// Catalog declares a law ID outside `D01`–`D06`, `S01`.
    UnknownLawId,
    /// Catalog `semanticType` object carries an unknown field (`deny_unknown_fields`).
    UnknownSemanticField,
    /// Raw JSON object contains a duplicate key.
    DuplicateKey,
    /// Measure law conflicts with `additiveAcross` or `zeroDenominator`.
    IncompatibleMeasureLaw,
    /// Catalog declares an unsupported format version tag.
    UnsupportedSchemaVersion,
    /// Catalog declares `wesley-data-catalog/v3` when `v4` is requested without migration.
    SilentV3ToV4Upgrade,
    /// Raw JSON contains an untagged integer outside IEEE-754 safe bounds.
    UnsafeInteger,
    /// Raw byte payload is not valid UTF-8.
    InvalidUtf8,
    /// Ledger records tie on event time and ordering key within the same cut.
    Tie,
    /// Ledger record arrives with significant observation lag after later event-time records.
    LateArrival,
    /// Two ledger records share the exact same `recordId` and identical payload.
    DuplicateIdentity,
    /// Two ledger records share the exact same `recordId` with conflicting payloads.
    ConflictingIdentity,
    /// Raw JSON ledger payload is truncated mid-record.
    PartialTail,
    /// Ledger record emits a correction superseding a prior record.
    Correction,
    /// Ledger record emits a deletion tombstone for a prior record.
    Tombstone,
    /// Ledger record retracts a prior record by ID.
    Retraction,
    /// Ledger record emits explicit `null` for a non-null grain dimension.
    NullGrainDimension,
    /// Ledger record emits a measure value violating the catalog's declared law.
    IllegalMeasure,
}

impl AdversarialClass {
    /// Complete ordered list of every [`AdversarialClass`] emitted by [`generate_adversarial_suite`].
    pub const ALL: &'static [Self] = &[
        Self::MalformedGrain,
        Self::UnknownDimension,
        Self::UnknownLawId,
        Self::UnknownSemanticField,
        Self::DuplicateKey,
        Self::IncompatibleMeasureLaw,
        Self::UnsupportedSchemaVersion,
        Self::SilentV3ToV4Upgrade,
        Self::UnsafeInteger,
        Self::InvalidUtf8,
        Self::Tie,
        Self::LateArrival,
        Self::DuplicateIdentity,
        Self::ConflictingIdentity,
        Self::PartialTail,
        Self::Correction,
        Self::Tombstone,
        Self::Retraction,
        Self::NullGrainDimension,
        Self::IllegalMeasure,
    ];

    /// Returns the stable `SCREAMING_SNAKE_CASE` identifier for this class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedGrain => "MALFORMED_GRAIN",
            Self::UnknownDimension => "UNKNOWN_DIMENSION",
            Self::UnknownLawId => "UNKNOWN_LAW_ID",
            Self::UnknownSemanticField => "UNKNOWN_SEMANTIC_FIELD",
            Self::DuplicateKey => "DUPLICATE_KEY",
            Self::IncompatibleMeasureLaw => "INCOMPATIBLE_MEASURE_LAW",
            Self::UnsupportedSchemaVersion => "UNSUPPORTED_SCHEMA_VERSION",
            Self::SilentV3ToV4Upgrade => "SILENT_V3_TO_V4_UPGRADE",
            Self::UnsafeInteger => "UNSAFE_INTEGER",
            Self::InvalidUtf8 => "INVALID_UTF8",
            Self::Tie => "TIE",
            Self::LateArrival => "LATE_ARRIVAL",
            Self::DuplicateIdentity => "DUPLICATE_IDENTITY",
            Self::ConflictingIdentity => "CONFLICTING_IDENTITY",
            Self::PartialTail => "PARTIAL_TAIL",
            Self::Correction => "CORRECTION",
            Self::Tombstone => "TOMBSTONE",
            Self::Retraction => "RETRACTION",
            Self::NullGrainDimension => "NULL_GRAIN_DIMENSION",
            Self::IllegalMeasure => "ILLEGAL_MEASURE",
        }
    }

    /// Returns whether this class targets catalog framing/validation, ledger records, or raw bytes.
    #[must_use]
    pub const fn target_kind(self) -> AdversarialTargetKind {
        match self {
            Self::MalformedGrain
            | Self::UnknownDimension
            | Self::UnknownLawId
            | Self::UnknownSemanticField
            | Self::DuplicateKey
            | Self::IncompatibleMeasureLaw
            | Self::UnsupportedSchemaVersion
            | Self::SilentV3ToV4Upgrade
            | Self::UnsafeInteger => AdversarialTargetKind::Catalog,
            Self::InvalidUtf8 | Self::PartialTail => AdversarialTargetKind::RawBytes,
            Self::Tie
            | Self::LateArrival
            | Self::DuplicateIdentity
            | Self::ConflictingIdentity
            | Self::Correction
            | Self::Tombstone
            | Self::Retraction
            | Self::NullGrainDimension
            | Self::IllegalMeasure => AdversarialTargetKind::Ledger,
        }
    }

    /// Returns the expected rejection or obligation class for this adversarial fixture.
    #[must_use]
    pub const fn expected_rejection(self) -> ExpectedRejection {
        match self {
            Self::MalformedGrain => ExpectedRejection::Catalog(CatalogErrorKind::MalformedGrain),
            Self::UnknownDimension => {
                ExpectedRejection::Catalog(CatalogErrorKind::UnknownDimension)
            }
            Self::UnknownLawId => ExpectedRejection::Catalog(CatalogErrorKind::UnknownLawId),
            Self::UnknownSemanticField => {
                ExpectedRejection::Catalog(CatalogErrorKind::InvalidShape)
            }
            Self::DuplicateKey => ExpectedRejection::Canon(CanonErrorKind::DuplicateKey),
            Self::IncompatibleMeasureLaw => {
                ExpectedRejection::Catalog(CatalogErrorKind::IncompatibleLaw)
            }
            Self::UnsupportedSchemaVersion => {
                ExpectedRejection::Catalog(CatalogErrorKind::UnsupportedFormat)
            }
            Self::SilentV3ToV4Upgrade => {
                ExpectedRejection::Compat(CompatErrorKind::SilentUpgradeRejected)
            }
            Self::UnsafeInteger => ExpectedRejection::Canon(CanonErrorKind::UnsafeInteger),
            Self::InvalidUtf8 => ExpectedRejection::Canon(CanonErrorKind::InvalidUtf8),
            Self::Tie => ExpectedRejection::LedgerObligation(LedgerObligationKind::TieResolution),
            Self::LateArrival => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::LateArrivalHandling)
            }
            Self::DuplicateIdentity => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::DuplicateIdentity)
            }
            Self::ConflictingIdentity => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::ConflictingIdentity)
            }
            Self::PartialTail => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::PartialTailTruncated)
            }
            Self::Correction => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::CorrectionSupersession)
            }
            Self::Tombstone => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::TombstoneDeletion)
            }
            Self::Retraction => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::Retraction)
            }
            Self::NullGrainDimension => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::NullGrainViolation)
            }
            Self::IllegalMeasure => {
                ExpectedRejection::LedgerObligation(LedgerObligationKind::IllegalMeasureViolation)
            }
        }
    }
}

/// Target surface exercised by an [`AdversarialFixture`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdversarialTargetKind {
    /// Targets `ken-catalog` / `ken-canon` catalog loading and validation.
    Catalog,
    /// Targets ledger record semantics and resolution obligations.
    Ledger,
    /// Targets raw byte / framing parsers (`ken-canon` UTF-8 or truncated stream tail).
    RawBytes,
}

/// Expected `ken_canon::CanonError` class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CanonErrorKind {
    /// Input bytes are not valid UTF-8.
    InvalidUtf8,
    /// JSON object contains a duplicate key.
    DuplicateKey,
    /// Untagged integer falls outside IEEE-754 safe bounds.
    UnsafeInteger,
    /// JSON syntax or truncation error.
    InvalidJson,
}

/// Expected `ken_catalog::CatalogError` class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CatalogErrorKind {
    /// JSON shape / unknown field rejection.
    InvalidShape,
    /// Unsupported catalog `format` tag.
    UnsupportedFormat,
    /// Unknown law ID outside `D01`–`D06`, `S01`.
    UnknownLawId,
    /// Empty or invalid relation grain.
    MalformedGrain,
    /// `additiveAcross` referenced a dimension missing from the relation grain.
    UnknownDimension,
    /// Measure law conflicted with `additiveAcross` or `zeroDenominator`.
    IncompatibleLaw,
}

/// Expected `ken_catalog::CompatError` class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompatErrorKind {
    /// Silent upgrade across catalog versions (e.g. `v3` → `v4`) was refused.
    SilentUpgradeRejected,
    /// Format tag not supported by the compatibility loader.
    UnsupportedFormat,
}

/// Expected ledger-level conformance obligation class (`F01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LedgerObligationKind {
    /// Deterministic tie-breaking obligation required.
    TieResolution,
    /// Late-arriving record handling obligation required.
    LateArrivalHandling,
    /// Duplicate record identity deduplication obligation.
    DuplicateIdentity,
    /// Conflicting payload for the same record identity must fail closed or record conflict.
    ConflictingIdentity,
    /// Truncated raw tail must be rejected as incomplete JSON.
    PartialTailTruncated,
    /// Correction record supersedes an earlier record by ID.
    CorrectionSupersession,
    /// Tombstone record deletes a prior record by ID.
    TombstoneDeletion,
    /// Retraction record retracts a prior record by ID.
    Retraction,
    /// Null value in a required grain dimension violates non-null grain invariant.
    NullGrainViolation,
    /// Measure value violates declared measure law (e.g. zero denominator or wrong type).
    IllegalMeasureViolation,
}

/// Tagged expected rejection or obligation for an [`AdversarialFixture`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "class", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExpectedRejection {
    /// Expected rejection by `ken-canon`.
    Canon(CanonErrorKind),
    /// Expected rejection by `ken-catalog`.
    Catalog(CatalogErrorKind),
    /// Expected rejection by `ken-catalog::compat`.
    Compat(CompatErrorKind),
    /// Expected ledger/runtime conformance obligation.
    LedgerObligation(LedgerObligationKind),
}

/// Complete seeded adversarial invalid fixture with preserved raw bytes (`F1b`, `F01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdversarialFixture {
    /// Fixture bundle format tag ([`ADVERSARIAL_FIXTURE_FORMAT`]).
    pub format: String,
    /// Generator name ([`GENERATOR_NAME`]).
    pub generator_name: String,
    /// Generator version ([`GENERATOR_VERSION`]).
    pub generator_version: String,
    /// Seed rendered as a canonical decimal string (safe for all `u64` values under JCS).
    pub seed: String,
    /// Always [`ObligationClass::Invalid`].
    pub obligation_class: ObligationClass,
    /// Specific adversarial failure class represented by this fixture.
    pub adversarial_class: AdversarialClass,
    /// Expected rejection or obligation category.
    pub expected_rejection: ExpectedRejection,
    /// Target surface exercised by this fixture.
    pub target_kind: AdversarialTargetKind,
    /// Exact preserved raw invalid bytes (never normalized or stripped).
    pub raw_invalid_bytes: Vec<u8>,
    /// Domain-separated SHA-256 hex digest of the valid base catalog, when one was mutated.
    pub base_catalog_digest_hex: Option<String>,
    /// Human-readable summary of the injected adversarial defect.
    pub description: String,
}

/// Generates a single deterministic [`AdversarialFixture`] for `(seed, class)`.
///
/// # Errors
///
/// Returns [`GenError`] if generating the base valid catalog or serializing raw bytes fails.
pub fn generate_adversarial_fixture(
    seed: u64,
    class: AdversarialClass,
) -> Result<AdversarialFixture, GenError> {
    let mut rng = SplitMix64::new(seed ^ 0xA5A5_5A5A_D1E5_F1B0);
    let base_config = FixtureConfig {
        seed,
        max_relations: 2,
        max_grain_dims: 2,
        max_measures: 3,
        max_ledger_records: 4,
        allow_empty_law_ids: false,
        allow_empty_relations: false,
        include_null_measures: false,
    };
    let base_catalog = generate_valid_catalog_with_config(&base_config)?;
    let base_digest = catalog_digest_hex(&base_catalog)?;

    let (raw_invalid_bytes, description) =
        build_adversarial_payload(&mut rng, seed, &base_catalog, class)?;

    Ok(AdversarialFixture {
        format: ADVERSARIAL_FIXTURE_FORMAT.to_owned(),
        generator_name: GENERATOR_NAME.to_owned(),
        generator_version: GENERATOR_VERSION.to_owned(),
        seed: seed.to_string(),
        obligation_class: ObligationClass::Invalid,
        adversarial_class: class,
        expected_rejection: class.expected_rejection(),
        target_kind: class.target_kind(),
        raw_invalid_bytes,
        base_catalog_digest_hex: Some(base_digest),
        description,
    })
}

/// Generates one deterministic [`AdversarialFixture`] for every class in [`AdversarialClass::ALL`].
///
/// # Errors
///
/// Returns [`GenError`] if any class fails to generate.
pub fn generate_adversarial_suite(seed: u64) -> Result<Vec<AdversarialFixture>, GenError> {
    AdversarialClass::ALL
        .iter()
        .copied()
        .map(|class| generate_adversarial_fixture(seed, class))
        .collect()
}

/// Serializes an [`AdversarialFixture`] envelope to canonical RFC 8785 JCS UTF-8 bytes.
///
/// # Errors
///
/// Returns [`GenError`] if JSON conversion or JCS canonicalization fails.
pub fn serialize_adversarial_fixture_canonical(
    fixture: &AdversarialFixture,
) -> Result<Vec<u8>, GenError> {
    let value =
        serde_json::to_value(fixture).map_err(|err| GenError::Serialize(err.to_string()))?;
    Ok(canonicalize_value_jcs(&value)?)
}

/// Computes the domain-separated SHA-256 hex digest of an [`AdversarialFixture`].
///
/// # Errors
///
/// Returns [`GenError`] if JSON conversion or canonical hashing fails.
pub fn adversarial_fixture_digest_hex(fixture: &AdversarialFixture) -> Result<String, GenError> {
    let value =
        serde_json::to_value(fixture).map_err(|err| GenError::Serialize(err.to_string()))?;
    Ok(domain_digest_hex(ADVERSARIAL_FIXTURE_DOMAIN, &value)?)
}

#[derive(Clone, Copy)]
enum CatalogSchemaFault {
    MalformedGrain,
    UnknownDimension,
    UnknownLawId,
    UnknownSemanticField,
    IncompatibleMeasureLaw,
}

#[derive(Clone, Copy)]
enum VersionOrFramingFault {
    DuplicateKey,
    UnsupportedSchemaVersion,
    SilentV3ToV4Upgrade,
    UnsafeInteger,
    InvalidUtf8,
}

#[derive(Clone, Copy)]
enum LedgerOrderingFault {
    Tie,
    LateArrival,
    DuplicateIdentity,
    ConflictingIdentity,
    PartialTail,
}

#[derive(Clone, Copy)]
enum LedgerMutationFault {
    Correction,
    Tombstone,
    Retraction,
    NullGrainDimension,
    IllegalMeasure,
}

fn build_adversarial_payload(
    rng: &mut SplitMix64,
    seed: u64,
    base: &CatalogV2,
    class: AdversarialClass,
) -> Result<(Vec<u8>, String), GenError> {
    match class {
        AdversarialClass::MalformedGrain => {
            build_catalog_schema_fault(rng, base, CatalogSchemaFault::MalformedGrain)
        }
        AdversarialClass::UnknownDimension => {
            build_catalog_schema_fault(rng, base, CatalogSchemaFault::UnknownDimension)
        }
        AdversarialClass::UnknownLawId => {
            build_catalog_schema_fault(rng, base, CatalogSchemaFault::UnknownLawId)
        }
        AdversarialClass::UnknownSemanticField => {
            build_catalog_schema_fault(rng, base, CatalogSchemaFault::UnknownSemanticField)
        }
        AdversarialClass::IncompatibleMeasureLaw => {
            build_catalog_schema_fault(rng, base, CatalogSchemaFault::IncompatibleMeasureLaw)
        }
        AdversarialClass::DuplicateKey => {
            build_version_or_framing_fault(rng, base, VersionOrFramingFault::DuplicateKey)
        }
        AdversarialClass::UnsupportedSchemaVersion => build_version_or_framing_fault(
            rng,
            base,
            VersionOrFramingFault::UnsupportedSchemaVersion,
        ),
        AdversarialClass::SilentV3ToV4Upgrade => {
            build_version_or_framing_fault(rng, base, VersionOrFramingFault::SilentV3ToV4Upgrade)
        }
        AdversarialClass::UnsafeInteger => {
            build_version_or_framing_fault(rng, base, VersionOrFramingFault::UnsafeInteger)
        }
        AdversarialClass::InvalidUtf8 => {
            build_version_or_framing_fault(rng, base, VersionOrFramingFault::InvalidUtf8)
        }
        AdversarialClass::Tie => {
            build_ledger_ordering_fault(rng, seed, base, LedgerOrderingFault::Tie)
        }
        AdversarialClass::LateArrival => {
            build_ledger_ordering_fault(rng, seed, base, LedgerOrderingFault::LateArrival)
        }
        AdversarialClass::DuplicateIdentity => {
            build_ledger_ordering_fault(rng, seed, base, LedgerOrderingFault::DuplicateIdentity)
        }
        AdversarialClass::ConflictingIdentity => {
            build_ledger_ordering_fault(rng, seed, base, LedgerOrderingFault::ConflictingIdentity)
        }
        AdversarialClass::PartialTail => {
            build_ledger_ordering_fault(rng, seed, base, LedgerOrderingFault::PartialTail)
        }
        AdversarialClass::Correction => {
            build_ledger_mutation_fault(rng, seed, base, LedgerMutationFault::Correction)
        }
        AdversarialClass::Tombstone => {
            build_ledger_mutation_fault(rng, seed, base, LedgerMutationFault::Tombstone)
        }
        AdversarialClass::Retraction => {
            build_ledger_mutation_fault(rng, seed, base, LedgerMutationFault::Retraction)
        }
        AdversarialClass::NullGrainDimension => {
            build_ledger_mutation_fault(rng, seed, base, LedgerMutationFault::NullGrainDimension)
        }
        AdversarialClass::IllegalMeasure => {
            build_ledger_mutation_fault(rng, seed, base, LedgerMutationFault::IllegalMeasure)
        }
    }
}

fn build_catalog_schema_fault(
    rng: &mut SplitMix64,
    base: &CatalogV2,
    fault: CatalogSchemaFault,
) -> Result<(Vec<u8>, String), GenError> {
    match fault {
        CatalogSchemaFault::MalformedGrain => {
            let mut bad = base.clone();
            if let Some(rel) = bad.relations.first_mut() {
                rel.grain.clear();
            }
            Ok((
                to_json_bytes(&bad)?,
                "relation grain cleared to trigger MalformedGrain".to_owned(),
            ))
        }
        CatalogSchemaFault::UnknownDimension => {
            let mut bad = base.clone();
            let rel = ensure_first_relation(&mut bad);
            let missing_dim = format!("missing_dim_{}", rng.next_usize_inclusive(1, 999));
            rel.fields.push(FieldV2 {
                id: "adv_sum_unknown_dim".to_owned(),
                physical_type: "Int64".to_owned(),
                semantic_type: SemanticTypeV2 {
                    quantity_kind: "Sum_adv".to_owned(),
                    unit: "count".to_owned(),
                    currency: None,
                    temporal_role: None,
                    law: MeasureLaw::Sum,
                    additive_across: vec![missing_dim.clone()],
                    zero_denominator: None,
                },
            });
            Ok((
                to_json_bytes(&bad)?,
                format!("measure additiveAcross references undeclared dimension {missing_dim:?}"),
            ))
        }
        CatalogSchemaFault::UnknownLawId => {
            let mut bad = base.clone();
            let bad_law = format!("X{:02}", rng.next_usize_inclusive(1, 99));
            bad.law_ids.push(bad_law.clone());
            Ok((
                to_json_bytes(&bad)?,
                format!("catalog declares unsupported law id {bad_law:?}"),
            ))
        }
        CatalogSchemaFault::UnknownSemanticField => {
            let mut value =
                serde_json::to_value(base).map_err(|err| GenError::Serialize(err.to_string()))?;
            let injected_key = format!("rogueField_{}", rng.next_usize_inclusive(1, 99));
            if let Some(sem) = value
                .get_mut("relations")
                .and_then(|v| v.as_array_mut())
                .and_then(|arr| arr.first_mut())
                .and_then(|r| r.get_mut("fields"))
                .and_then(|v| v.as_array_mut())
                .and_then(|arr| arr.first_mut())
                .and_then(|f| f.get_mut("semanticType"))
                .and_then(|v| v.as_object_mut())
            {
                sem.insert(injected_key.clone(), json!("unexpected"));
            }
            Ok((
                to_json_bytes(&value)?,
                format!("injected unknown field {injected_key:?} inside semanticType"),
            ))
        }
        CatalogSchemaFault::IncompatibleMeasureLaw => {
            let mut bad = base.clone();
            let rel = ensure_first_relation(&mut bad);
            let grain_dim = rel
                .grain
                .first()
                .cloned()
                .unwrap_or_else(|| "day".to_owned());
            rel.fields.push(FieldV2 {
                id: "adv_non_additive_with_dims".to_owned(),
                physical_type: "Int64".to_owned(),
                semantic_type: SemanticTypeV2 {
                    quantity_kind: "Distinct_adv".to_owned(),
                    unit: "count".to_owned(),
                    currency: None,
                    temporal_role: None,
                    law: MeasureLaw::NonAdditive,
                    additive_across: vec![grain_dim],
                    zero_denominator: None,
                },
            });
            Ok((
                to_json_bytes(&bad)?,
                "NonAdditive measure declares non-empty additiveAcross".to_owned(),
            ))
        }
    }
}

fn build_version_or_framing_fault(
    rng: &mut SplitMix64,
    base: &CatalogV2,
    fault: VersionOrFramingFault,
) -> Result<(Vec<u8>, String), GenError> {
    match fault {
        VersionOrFramingFault::DuplicateKey => {
            let base_json =
                serde_json::to_string(base).map_err(|err| GenError::Serialize(err.to_string()))?;
            let trimmed = base_json.strip_suffix('}').unwrap_or(&base_json);
            let dup = format!("{trimmed},\"format\":\"{}\"}}", base.format);
            Ok((
                dup.into_bytes(),
                "appended duplicate top-level \"format\" key to raw JSON".to_owned(),
            ))
        }
        VersionOrFramingFault::UnsupportedSchemaVersion => {
            let mut bad = base.clone();
            let version_num = rng.next_usize_inclusive(90, 999);
            bad.format = format!("wesley-data-catalog/v{version_num}");
            Ok((
                to_json_bytes(&bad)?,
                format!("catalog declares unsupported format {:?}", bad.format),
            ))
        }
        VersionOrFramingFault::SilentV3ToV4Upgrade => {
            let mut bad = base.clone();
            CATALOG_V3_FORMAT.clone_into(&mut bad.format);
            Ok((
                to_json_bytes(&bad)?,
                "catalog declares wesley-data-catalog/v3 to test silent v3->v4 upgrade refusal"
                    .to_owned(),
            ))
        }
        VersionOrFramingFault::UnsafeInteger => {
            // IEEE-754 max safe integer is 9_007_199_254_740_991 (2^53 - 1).
            let delta = rng.next_i64_inclusive(2, 1_000_000);
            let unsafe_int = 9_007_199_254_740_991_i64.saturating_add(delta);
            let raw = format!(
                "{{\"format\":\"{}\",\"unsafeCount\":{unsafe_int}}}",
                base.format
            );
            Ok((
                raw.into_bytes(),
                format!("raw JSON contains untagged unsafe integer {unsafe_int}"),
            ))
        }
        VersionOrFramingFault::InvalidUtf8 => {
            let mut raw = b"{\"format\":\"".to_vec();
            raw.extend_from_slice(&[0xFF, 0xFE, 0x80]);
            raw.extend_from_slice(b"\"}");
            Ok((
                raw,
                "raw byte payload contains invalid UTF-8 bytes [0xFF, 0xFE, 0x80]".to_owned(),
            ))
        }
    }
}

fn ledger_pair(
    relation: &str,
    first: &serde_json::Value,
    second: &serde_json::Value,
) -> Result<Vec<u8>, GenError> {
    to_json_bytes(&json!({ "relation": relation, "records": [first, second] }))
}

fn build_ledger_ordering_fault(
    rng: &mut SplitMix64,
    seed: u64,
    base: &CatalogV2,
    fault: LedgerOrderingFault,
) -> Result<(Vec<u8>, String), GenError> {
    let rel = primary_relation_name(base);
    match fault {
        LedgerOrderingFault::Tie => {
            let t = BASE_EVENT_TIME_MS + rng.next_i64_inclusive(1_000, 60_000);
            let a = json!({ "sequence": 0, "recordId": format!("rec-{seed}-tie-a"), "eventTimeMs": t, "observationTimeMs": t, "values": { "day": "2024-01-01", "views": 100 } });
            let b = json!({ "sequence": 1, "recordId": format!("rec-{seed}-tie-b"), "eventTimeMs": t, "observationTimeMs": t, "values": { "day": "2024-01-01", "views": 200 } });
            Ok((
                ledger_pair(&rel, &a, &b)?,
                "two ledger records share identical eventTimeMs and observationTimeMs".to_owned(),
            ))
        }
        LedgerOrderingFault::LateArrival => {
            let lag = rng.next_i64_inclusive(86_400_000, 604_800_000);
            let t0 = BASE_EVENT_TIME_MS;
            let ontime = json!({ "sequence": 0, "recordId": format!("rec-{seed}-ontime"), "eventTimeMs": t0 + 3_600_000, "observationTimeMs": t0 + 3_601_000, "values": { "day": "2024-01-02", "views": 50 } });
            let late = json!({ "sequence": 1, "recordId": format!("rec-{seed}-late"), "eventTimeMs": t0, "observationTimeMs": t0 + lag, "values": { "day": "2024-01-01", "views": 25 } });
            Ok((
                ledger_pair(&rel, &ontime, &late)?,
                format!("record arrives {lag}ms after eventTimeMs and after newer event"),
            ))
        }
        LedgerOrderingFault::DuplicateIdentity => {
            let dup_id = format!("rec-{seed}-dup");
            let val = rng.next_i64_inclusive(1, 500);
            let rec = json!({ "recordId": dup_id, "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 1_000, "values": { "day": "2024-01-01", "views": val } });
            Ok((
                ledger_pair(&rel, &rec, &rec)?,
                format!("two ledger records share identical recordId {dup_id:?} and payload"),
            ))
        }
        LedgerOrderingFault::ConflictingIdentity => {
            let id = format!("rec-{seed}-conflict");
            let va = rng.next_i64_inclusive(1, 500);
            let vb = va + rng.next_i64_inclusive(1, 500);
            let a = json!({ "sequence": 0, "recordId": id, "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 1_000, "values": { "day": "2024-01-01", "views": va } });
            let b = json!({ "sequence": 1, "recordId": id, "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 2_000, "values": { "day": "2024-01-01", "views": vb } });
            Ok((
                ledger_pair(&rel, &a, &b)?,
                format!(
                    "two ledger records share recordId {id:?} with conflicting views ({va} vs {vb})"
                ),
            ))
        }
        LedgerOrderingFault::PartialTail => {
            let raw = format!(
                "{{\"relation\":\"{rel}\",\"sequence\":0,\"recordId\":\"rec-{seed}-partial\",\"values\":{{\"day\":\"2024-01-01\",\"views\":"
            );
            Ok((
                raw.into_bytes(),
                "raw JSON ledger payload truncated mid-object".to_owned(),
            ))
        }
    }
}

fn build_ledger_mutation_fault(
    rng: &mut SplitMix64,
    seed: u64,
    base: &CatalogV2,
    fault: LedgerMutationFault,
) -> Result<(Vec<u8>, String), GenError> {
    let rel = primary_relation_name(base);
    match fault {
        LedgerMutationFault::Correction => {
            let orig_id = format!("rec-{seed}-orig");
            let corr_id = format!("rec-{seed}-corr");
            let v = rng.next_i64_inclusive(10, 500);
            let a = json!({ "sequence": 0, "recordId": orig_id, "kind": "assertion", "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 1_000, "values": { "day": "2024-01-01", "views": v } });
            let b = json!({ "sequence": 1, "recordId": corr_id, "kind": "correction", "supersedesRecordId": orig_id, "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 60_000, "values": { "day": "2024-01-01", "views": v + 42 } });
            Ok((
                ledger_pair(&rel, &a, &b)?,
                format!("correction record {corr_id:?} supersedes {orig_id:?}"),
            ))
        }
        LedgerMutationFault::Tombstone => {
            let target_id = format!("rec-{seed}-target");
            let tomb_id = format!("rec-{seed}-tombstone");
            let a = json!({ "sequence": 0, "recordId": target_id, "kind": "assertion", "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 1_000, "values": { "day": "2024-01-01", "views": 100 } });
            let b = json!({ "sequence": 1, "recordId": tomb_id, "kind": "tombstone", "tombstonesRecordId": target_id, "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 120_000, "values": {} });
            Ok((
                ledger_pair(&rel, &a, &b)?,
                format!("tombstone record {tomb_id:?} deletes {target_id:?}"),
            ))
        }
        LedgerMutationFault::Retraction => {
            let target_id = format!("rec-{seed}-emitted");
            let retract_id = format!("rec-{seed}-retract");
            let a = json!({ "sequence": 0, "recordId": target_id, "kind": "assertion", "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 1_000, "values": { "day": "2024-01-01", "views": 123 } });
            let b = json!({ "sequence": 1, "recordId": retract_id, "kind": "retraction", "retractsRecordId": target_id, "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS + 180_000, "values": {} });
            Ok((
                ledger_pair(&rel, &a, &b)?,
                format!("retraction record {retract_id:?} retracts {target_id:?}"),
            ))
        }
        LedgerMutationFault::NullGrainDimension => {
            let dim = base
                .relations
                .first()
                .and_then(|r| r.grain.first())
                .map_or("day", String::as_str);
            let payload = json!({ "relation": rel, "sequence": 0, "recordId": format!("rec-{seed}-null-grain"), "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS, "values": { dim: null, "views": 10 } });
            Ok((
                to_json_bytes(&payload)?,
                format!("ledger record contains null for required grain dimension {dim:?}"),
            ))
        }
        LedgerMutationFault::IllegalMeasure => {
            let payload = json!({ "relation": rel, "sequence": 0, "recordId": format!("rec-{seed}-illegal-measure"), "eventTimeMs": BASE_EVENT_TIME_MS, "observationTimeMs": BASE_EVENT_TIME_MS, "values": { "day": "2024-01-01", "conversion_rate": "10/0", "views": "not_an_integer" } });
            Ok((
                to_json_bytes(&payload)?,
                "ledger record emits zero-denominator rational and non-integer Sum measure"
                    .to_owned(),
            ))
        }
    }
}

fn ensure_first_relation(catalog: &mut CatalogV2) -> &mut RelationV2 {
    if catalog.relations.is_empty() {
        catalog.relations.push(RelationV2 {
            name: "adv_relation".to_owned(),
            layer: ken_catalog::RelationLayer::Silver,
            grain: vec!["day".to_owned()],
            fields: vec![FieldV2 {
                id: "day".to_owned(),
                physical_type: "String".to_owned(),
                semantic_type: SemanticTypeV2 {
                    quantity_kind: "CalendarDay".to_owned(),
                    unit: "day".to_owned(),
                    currency: None,
                    temporal_role: None,
                    law: MeasureLaw::NonAdditive,
                    additive_across: Vec::new(),
                    zero_denominator: None,
                },
            }],
        });
    }
    &mut catalog.relations[0]
}

fn primary_relation_name(catalog: &CatalogV2) -> String {
    catalog
        .relations
        .first()
        .map_or_else(|| "adv_relation".to_owned(), |r| r.name.clone())
}

fn to_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, GenError> {
    serde_json::to_vec(value).map_err(|err| GenError::Serialize(err.to_string()))
}
