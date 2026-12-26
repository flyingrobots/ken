//! Seeded valid `wesley-data-catalog/v2` and ledger fixture generator (`F01`).
//!
//! Guarantees:
//! - Deterministic across repeated runs and platforms (`SplitMix64` PRNG, no host
//!   time, no hash-map iteration order).
//! - Records generator name/version, seed (as a JCS-safe decimal string),
//!   expected obligation class, and schema identities including the catalog's
//!   domain-separated SHA-256 digest.
//! - Bounded generation limits enforced fail-closed before any allocation.
//! - Every generated valid catalog passes [`ken_catalog::validate_catalog_v2`]
//!   and round-trips through [`ken_catalog::load_catalog_v2_json`].

use std::collections::BTreeMap;

use ken_canon::{CanonError, canonicalize_value_jcs, domain_digest_hex};
use ken_catalog::{
    CATALOG_V2_FORMAT, CatalogError, CatalogV2, FieldV2, MeasureLaw, RelationLayer, RelationV2,
    SUPPORTED_LAW_IDS, SemanticProfileId, SemanticTypeV2, TemporalRole, ZeroDenominatorPolicy,
    catalog_digest_hex, validate_catalog_v2,
};
use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical name of this fixture generator.
pub const GENERATOR_NAME: &str = "ken-fuzz";

/// Crate version recorded inside every generated fixture bundle.
pub const GENERATOR_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Format tag for serialized [`FixtureBundle`] documents.
pub const FIXTURE_FORMAT: &str = "ken-fuzz-fixture/v1";

/// Domain separator for hashing canonical [`FixtureBundle`] documents.
pub const FIXTURE_DOMAIN: &str = "ken-fuzz-fixture/v1";

/// Schema identifier recorded for generated ledger records.
pub const LEDGER_SCHEMA_ID: &str = "ken.ledger.record/v1";

/// Hard upper bound on relations per generated catalog.
pub const MAX_RELATIONS_LIMIT: usize = 64;

/// Hard upper bound on grain dimensions per generated relation.
pub const MAX_GRAIN_DIMS_LIMIT: usize = 8;

/// Hard upper bound on non-grain measure fields per generated relation.
pub const MAX_MEASURES_LIMIT: usize = 16;

/// Hard upper bound on ledger records per generated fixture bundle.
pub const MAX_LEDGER_RECORDS_LIMIT: usize = 10_000;

const SEMANTIC_PROFILE_ID: &str = "ken.semantic/v1";
const BASE_EVENT_TIME_MS: i64 = 1_704_067_200_000; // 2024-01-01T00:00:00Z (fixed, never host clock)
const MAX_SYNTHETIC_INT: i64 = 1_000_000;

const RELATION_PREFIXES: &[&str] = &[
    "repo", "tenant", "session", "invoice", "metric", "event", "order", "ledger",
];
const RELATION_SUFFIXES: &[&str] = &[
    "daily", "hourly", "summary", "rollup", "traffic", "activity", "snapshot", "facts",
];
const DIMENSION_NAMES: &[&str] = &[
    "day", "repo", "region", "tenant", "channel", "product", "cohort", "currency",
];
const DIMENSION_KINDS: &[&str] = &[
    "CalendarDay",
    "RepositoryId",
    "RegionCode",
    "TenantId",
    "ChannelCode",
    "ProductId",
    "CohortId",
    "CurrencyCode",
];
const DIMENSION_UNITS: &[&str] = &["day", "id", "code", "id", "code", "id", "id", "code"];
const MEASURE_NAMES: &[&str] = &[
    "views",
    "clicks",
    "revenue",
    "unique_visitors",
    "conversion_rate",
    "latency_ms",
    "bytes_sent",
    "errors",
    "orders",
    "refunds",
    "sessions",
    "bounce_rate",
    "signups",
    "churn_count",
    "cost",
    "margin_rate",
];
const CURRENCY_CODES: &[&str] = &["USD", "EUR", "GBP", "JPY"];
const REGION_VALUES: &[&str] = &["us-east", "us-west", "eu-central", "ap-south"];
const CHANNEL_VALUES: &[&str] = &["web", "mobile", "api", "cli"];
const PRODUCT_VALUES: &[&str] = &["core", "pro", "enterprise", "oss"];

/// Errors returned by fixture generation or canonical serialization.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GenError {
    /// Configuration violated a required bound or invariant.
    #[error("invalid generator configuration: {reason}")]
    InvalidConfig {
        /// Explanation of the violated bound.
        reason: String,
    },
    /// Catalog validation or digesting failed.
    #[error("catalog validation failed: {0}")]
    Catalog(#[from] CatalogError),
    /// Canonical JCS serialization or hashing failed.
    #[error("canonical encoding failed: {0}")]
    Canon(#[from] CanonError),
    /// JSON value conversion failed.
    #[error("fixture serialization failed: {0}")]
    Serialize(String),
}

/// Expected conformance obligation class recorded on a fixture (`F01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObligationClass {
    /// Fixture satisfies all catalog and ledger validity invariants.
    Valid,
    /// Fixture intentionally violates one or more catalog, framing, or ledger invariants.
    Invalid,
}

/// Schema and digest identities recorded on every [`FixtureBundle`] (`F01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SchemaIdentities {
    /// Catalog format tag (`wesley-data-catalog/v2`).
    pub catalog_format: String,
    /// Semantic profile identity declared by the catalog.
    pub semantic_profile: String,
    /// Numeric profile identities declared by the catalog.
    pub numeric_profiles: Vec<String>,
    /// Domain-separated SHA-256 hex digest of the canonical catalog.
    pub catalog_digest_hex: String,
    /// Ledger record schema identifier.
    pub ledger_schema: String,
}

/// A single deterministic ledger record conforming to a catalog relation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LedgerRecord {
    /// Strictly increasing zero-based sequence number.
    pub sequence: u64,
    /// Relation name declared in the paired catalog.
    pub relation: String,
    /// Deterministic unique record identifier.
    pub record_id: String,
    /// Synthetic event time in milliseconds since Unix epoch.
    pub event_time_ms: i64,
    /// Synthetic observation time in milliseconds since Unix epoch (`>= event_time_ms`).
    pub observation_time_ms: i64,
    /// Field values keyed by field ID in deterministic sorted order.
    pub values: BTreeMap<String, serde_json::Value>,
}

/// Complete seeded valid fixture bundle emitted by `ken-fuzz` (`F01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FixtureBundle {
    /// Fixture bundle format tag ([`FIXTURE_FORMAT`]).
    pub format: String,
    /// Generator name ([`GENERATOR_NAME`]).
    pub generator_name: String,
    /// Generator version ([`GENERATOR_VERSION`]).
    pub generator_version: String,
    /// Seed rendered as a canonical decimal string (safe for all `u64` values under JCS).
    pub seed: String,
    /// Expected obligation class ([`ObligationClass::Valid`]).
    pub obligation_class: ObligationClass,
    /// Schema and digest identities for the paired catalog and ledger.
    pub schema_identities: SchemaIdentities,
    /// Valid `wesley-data-catalog/v2` catalog artifact.
    pub catalog: CatalogV2,
    /// Bounded valid ledger records conforming to `catalog`.
    pub ledger: Vec<LedgerRecord>,
}

/// Bounded configuration controlling seeded valid fixture generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureConfig {
    /// Deterministic 64-bit PRNG seed.
    pub seed: u64,
    /// Maximum number of relations to generate (`>= 1` unless `allow_empty_relations`).
    pub max_relations: usize,
    /// Maximum number of grain dimensions per relation (`>= 1`).
    pub max_grain_dims: usize,
    /// Maximum number of non-grain measure fields per relation.
    pub max_measures: usize,
    /// Maximum number of ledger records to emit.
    pub max_ledger_records: usize,
    /// When `true`, allows generating an empty `lawIds` collection.
    pub allow_empty_law_ids: bool,
    /// When `true`, allows generating an empty `relations` collection.
    pub allow_empty_relations: bool,
    /// When `true`, non-grain measure fields may emit explicit `null` values.
    pub include_null_measures: bool,
}

impl FixtureConfig {
    /// Creates a bounded default configuration for the given `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            max_relations: 3,
            max_grain_dims: 3,
            max_measures: 4,
            max_ledger_records: 12,
            allow_empty_law_ids: false,
            allow_empty_relations: false,
            include_null_measures: true,
        }
    }

    /// Validates all configuration bounds fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`GenError::InvalidConfig`] if any limit is zero where forbidden
    /// or exceeds its hard safety cap.
    pub fn validate(&self) -> Result<(), GenError> {
        if self.max_relations == 0 && !self.allow_empty_relations {
            return Err(GenError::InvalidConfig {
                reason: "max_relations must be >= 1 unless allow_empty_relations is true"
                    .to_owned(),
            });
        }
        if self.max_relations > MAX_RELATIONS_LIMIT {
            return Err(GenError::InvalidConfig {
                reason: format!(
                    "max_relations ({}) exceeds hard limit {MAX_RELATIONS_LIMIT}",
                    self.max_relations
                ),
            });
        }
        if self.max_grain_dims == 0 {
            return Err(GenError::InvalidConfig {
                reason: "max_grain_dims must be >= 1".to_owned(),
            });
        }
        if self.max_grain_dims > MAX_GRAIN_DIMS_LIMIT {
            return Err(GenError::InvalidConfig {
                reason: format!(
                    "max_grain_dims ({}) exceeds hard limit {MAX_GRAIN_DIMS_LIMIT}",
                    self.max_grain_dims
                ),
            });
        }
        if self.max_measures > MAX_MEASURES_LIMIT {
            return Err(GenError::InvalidConfig {
                reason: format!(
                    "max_measures ({}) exceeds hard limit {MAX_MEASURES_LIMIT}",
                    self.max_measures
                ),
            });
        }
        if self.max_ledger_records > MAX_LEDGER_RECORDS_LIMIT {
            return Err(GenError::InvalidConfig {
                reason: format!(
                    "max_ledger_records ({}) exceeds hard limit {MAX_LEDGER_RECORDS_LIMIT}",
                    self.max_ledger_records
                ),
            });
        }
        Ok(())
    }
}

/// Self-contained `SplitMix64` PRNG (deterministic across platforms, zero dependencies).
#[derive(Debug, Clone)]
pub(crate) struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub(crate) fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn next_usize_inclusive(&mut self, min: usize, max: usize) -> usize {
        debug_assert!(min <= max);
        if min == max {
            return min;
        }
        let span = (max - min) as u64 + 1;
        let offset = self.next_u64() % span;
        min + usize::try_from(offset).unwrap_or(0)
    }

    pub(crate) fn next_i64_inclusive(&mut self, min: i64, max: i64) -> i64 {
        debug_assert!(min <= max);
        if min == max {
            return min;
        }
        let span = max.abs_diff(min) + 1;
        let offset = i64::try_from(self.next_u64() % span).unwrap_or(0);
        min + offset
    }

    pub(crate) fn gen_bool(&mut self, numerator: u64, denominator: u64) -> bool {
        debug_assert!(denominator > 0);
        (self.next_u64() % denominator) < numerator
    }

    pub(crate) fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = self.next_usize_inclusive(0, items.len() - 1);
        &items[idx]
    }
}

/// Generates a deterministic valid [`CatalogV2`] for the given `seed` using default bounds.
///
/// # Errors
///
/// Returns [`GenError`] if validation or profile construction fails.
pub fn generate_valid_catalog(seed: u64) -> Result<CatalogV2, GenError> {
    generate_valid_catalog_with_config(&FixtureConfig::new(seed))
}

/// Generates a deterministic valid [`CatalogV2`] using explicit [`FixtureConfig`] bounds.
///
/// # Errors
///
/// Returns [`GenError`] if `config` violates bounds or the generated catalog fails validation.
pub fn generate_valid_catalog_with_config(config: &FixtureConfig) -> Result<CatalogV2, GenError> {
    config.validate()?;
    let mut rng = SplitMix64::new(config.seed);
    let catalog = build_catalog(&mut rng, config)?;
    validate_catalog_v2(&catalog)?;
    Ok(catalog)
}

/// Generates a deterministic valid `wesley-data-catalog/v2` document as canonical RFC 8785 JCS UTF-8 JSON.
///
/// # Errors
///
/// Returns [`GenError`] if generation, validation, or canonical serialization fails.
pub fn generate_valid_catalog_json(seed: u64) -> Result<String, GenError> {
    let catalog = generate_valid_catalog(seed)?;
    let bytes = serialize_catalog_canonical(&catalog)?;
    String::from_utf8(bytes).map_err(|err| GenError::Serialize(err.to_string()))
}

/// Generates a complete valid [`FixtureBundle`] (catalog + ledger + identities) for `config`.
///
/// # Errors
///
/// Returns [`GenError`] if `config` is invalid or catalog/ledger validation fails.
pub fn generate_valid_fixture(config: &FixtureConfig) -> Result<FixtureBundle, GenError> {
    config.validate()?;
    let mut rng = SplitMix64::new(config.seed);
    let catalog = build_catalog(&mut rng, config)?;
    validate_catalog_v2(&catalog)?;
    let digest = catalog_digest_hex(&catalog)?;
    let ledger = build_ledger(&mut rng, &catalog, config);
    Ok(build_bundle(config.seed, catalog, digest, ledger))
}

/// Generates a valid [`FixtureBundle`] for an existing validated [`CatalogV2`] and `config`.
///
/// Fails closed if `catalog` violates any `wesley-data-catalog/v2` invariant or if
/// `config` violates any safety bound.
///
/// # Errors
///
/// Returns [`GenError`] if `config` is invalid, `catalog` fails validation, or
/// digest computation fails.
pub fn generate_valid_fixture_for_catalog(
    catalog: &CatalogV2,
    config: &FixtureConfig,
) -> Result<FixtureBundle, GenError> {
    config.validate()?;
    validate_catalog_v2(catalog)?;
    let digest = catalog_digest_hex(catalog)?;
    let mut rng = SplitMix64::new(config.seed);
    let ledger = build_ledger(&mut rng, catalog, config);
    Ok(build_bundle(config.seed, catalog.clone(), digest, ledger))
}

/// Serializes a validated [`CatalogV2`] to canonical RFC 8785 JCS UTF-8 bytes.
///
/// # Errors
///
/// Returns [`GenError`] if validation or JCS canonicalization fails.
pub fn serialize_catalog_canonical(catalog: &CatalogV2) -> Result<Vec<u8>, GenError> {
    validate_catalog_v2(catalog)?;
    let value =
        serde_json::to_value(catalog).map_err(|err| GenError::Serialize(err.to_string()))?;
    Ok(canonicalize_value_jcs(&value)?)
}

/// Serializes a [`FixtureBundle`] to canonical RFC 8785 JCS UTF-8 bytes.
///
/// # Errors
///
/// Returns [`GenError`] if validation or JCS canonicalization fails.
pub fn serialize_fixture_canonical(bundle: &FixtureBundle) -> Result<Vec<u8>, GenError> {
    validate_catalog_v2(&bundle.catalog)?;
    let value = serde_json::to_value(bundle).map_err(|err| GenError::Serialize(err.to_string()))?;
    Ok(canonicalize_value_jcs(&value)?)
}

/// Computes the domain-separated SHA-256 hex digest of a [`FixtureBundle`].
///
/// # Errors
///
/// Returns [`GenError`] if validation or canonical hashing fails.
pub fn fixture_digest_hex(bundle: &FixtureBundle) -> Result<String, GenError> {
    validate_catalog_v2(&bundle.catalog)?;
    let value = serde_json::to_value(bundle).map_err(|err| GenError::Serialize(err.to_string()))?;
    Ok(domain_digest_hex(FIXTURE_DOMAIN, &value)?)
}

fn build_bundle(
    seed: u64,
    catalog: CatalogV2,
    catalog_digest_hex: String,
    ledger: Vec<LedgerRecord>,
) -> FixtureBundle {
    let schema_identities = SchemaIdentities {
        catalog_format: catalog.format.clone(),
        semantic_profile: catalog.semantic_profile.as_str().to_owned(),
        numeric_profiles: catalog.numeric_profiles.clone(),
        catalog_digest_hex,
        ledger_schema: LEDGER_SCHEMA_ID.to_owned(),
    };
    FixtureBundle {
        format: FIXTURE_FORMAT.to_owned(),
        generator_name: GENERATOR_NAME.to_owned(),
        generator_version: GENERATOR_VERSION.to_owned(),
        seed: seed.to_string(),
        obligation_class: ObligationClass::Valid,
        schema_identities,
        catalog,
        ledger,
    }
}

fn build_catalog(rng: &mut SplitMix64, config: &FixtureConfig) -> Result<CatalogV2, GenError> {
    let semantic_profile: SemanticProfileId =
        serde_json::from_value(serde_json::Value::String(SEMANTIC_PROFILE_ID.to_owned()))
            .map_err(|err| GenError::Serialize(err.to_string()))?;

    let numeric_profiles = match rng.next_usize_inclusive(0, 2) {
        0 => vec![EXACT_PROFILE_ID.to_owned()],
        1 => vec![KEN_BINARY64_PROFILE_ID.to_owned()],
        _ => vec![
            EXACT_PROFILE_ID.to_owned(),
            KEN_BINARY64_PROFILE_ID.to_owned(),
        ],
    };

    let law_ids = if config.allow_empty_law_ids && rng.gen_bool(1, 2) {
        Vec::new()
    } else {
        let mut chosen = Vec::new();
        for &law in SUPPORTED_LAW_IDS {
            if law == "S01" || rng.gen_bool(3, 4) {
                chosen.push(law.to_owned());
            }
        }
        chosen
    };

    let min_relations = usize::from(!config.allow_empty_relations);
    let relation_count = rng.next_usize_inclusive(min_relations, config.max_relations);

    let mut relations = Vec::with_capacity(relation_count);
    for idx in 0..relation_count {
        let prefix = rng.choose(RELATION_PREFIXES);
        let suffix = rng.choose(RELATION_SUFFIXES);
        let name = format!("{prefix}_{suffix}_{idx}");
        let layer = match rng.next_usize_inclusive(0, 2) {
            0 => RelationLayer::Bronze,
            1 => RelationLayer::Silver,
            _ => RelationLayer::Gold,
        };
        let relation = build_relation(rng, name, layer, config);
        relations.push(relation);
    }

    Ok(CatalogV2 {
        format: CATALOG_V2_FORMAT.to_owned(),
        semantic_profile,
        numeric_profiles,
        law_ids,
        relations,
    })
}

fn build_relation(
    rng: &mut SplitMix64,
    name: String,
    layer: RelationLayer,
    config: &FixtureConfig,
) -> RelationV2 {
    let grain_len = rng.next_usize_inclusive(1, config.max_grain_dims);
    let mut grain = Vec::with_capacity(grain_len);
    let mut fields = Vec::with_capacity(grain_len + config.max_measures);

    for dim_idx in 0..grain_len {
        let dim_name = DIMENSION_NAMES[dim_idx % DIMENSION_NAMES.len()].to_owned();
        let kind = DIMENSION_KINDS[dim_idx % DIMENSION_KINDS.len()].to_owned();
        let unit = DIMENSION_UNITS[dim_idx % DIMENSION_UNITS.len()].to_owned();
        let temporal_role = if dim_name == "day" {
            match rng.next_usize_inclusive(0, 2) {
                0 => Some(TemporalRole::EventTime),
                1 => Some(TemporalRole::ObservationTime),
                _ => None,
            }
        } else {
            None
        };

        grain.push(dim_name.clone());
        fields.push(FieldV2 {
            id: dim_name,
            physical_type: "String".to_owned(),
            semantic_type: SemanticTypeV2 {
                quantity_kind: kind,
                unit,
                currency: None,
                temporal_role,
                law: MeasureLaw::NonAdditive,
                additive_across: Vec::new(),
                zero_denominator: None,
            },
        });
    }

    let measure_count = rng.next_usize_inclusive(0, config.max_measures);
    for m_idx in 0..measure_count {
        let field_id = MEASURE_NAMES[m_idx % MEASURE_NAMES.len()].to_owned();
        fields.push(build_measure_field(rng, field_id, &grain));
    }

    RelationV2 {
        name,
        layer,
        grain,
        fields,
    }
}

fn build_measure_field(rng: &mut SplitMix64, field_id: String, grain: &[String]) -> FieldV2 {
    let law = match rng.next_usize_inclusive(0, 2) {
        0 => MeasureLaw::Sum,
        1 => MeasureLaw::NonAdditive,
        _ => MeasureLaw::Ratio,
    };
    let (physical_type, quantity_kind, unit, currency, additive_across, zero_denominator) =
        match law {
            MeasureLaw::Sum => {
                let is_currency = field_id == "revenue" || field_id == "cost";
                let currency = if is_currency {
                    Some((*rng.choose(CURRENCY_CODES)).to_owned())
                } else {
                    None
                };
                let mut dims = Vec::new();
                for dim in grain {
                    if rng.gen_bool(3, 4) {
                        dims.push(dim.clone());
                    }
                }
                let unit = if currency.is_some() {
                    "minor_units"
                } else if field_id.ends_with("_ms") {
                    "ms"
                } else if field_id.starts_with("bytes") {
                    "bytes"
                } else {
                    "count"
                };
                (
                    "Int64".to_owned(),
                    format!("Sum_{field_id}"),
                    unit.to_owned(),
                    currency,
                    dims,
                    None,
                )
            }
            MeasureLaw::NonAdditive => (
                "Int64".to_owned(),
                format!("Distinct_{field_id}"),
                "count".to_owned(),
                None,
                Vec::new(),
                None,
            ),
            MeasureLaw::Ratio => (
                "Rational".to_owned(),
                format!("Ratio_{field_id}"),
                "ratio".to_owned(),
                None,
                Vec::new(),
                Some(ZeroDenominatorPolicy::Null),
            ),
        };

    FieldV2 {
        id: field_id,
        physical_type,
        semantic_type: SemanticTypeV2 {
            quantity_kind,
            unit,
            currency,
            temporal_role: None,
            law,
            additive_across,
            zero_denominator,
        },
    }
}

fn build_ledger(
    rng: &mut SplitMix64,
    catalog: &CatalogV2,
    config: &FixtureConfig,
) -> Vec<LedgerRecord> {
    if catalog.relations.is_empty() || config.max_ledger_records == 0 {
        return Vec::new();
    }

    let record_count = rng.next_usize_inclusive(1, config.max_ledger_records);
    let mut records = Vec::with_capacity(record_count);
    for seq in 0..record_count {
        let relation = rng.choose(&catalog.relations);
        let event_offset_s = i64::try_from(seq).unwrap_or(0) * 60 + rng.next_i64_inclusive(0, 59);
        let event_time_ms = BASE_EVENT_TIME_MS + event_offset_s * 1_000;
        let arrival_lag_ms = rng.next_i64_inclusive(0, 300_000);
        let observation_time_ms = event_time_ms + arrival_lag_ms;

        let mut values = BTreeMap::new();
        for field in &relation.fields {
            let is_grain = relation.grain.contains(&field.id);
            let value = if is_grain {
                generate_dimension_value(rng, &field.id, seq)
            } else if config.include_null_measures && rng.gen_bool(1, 8) {
                serde_json::Value::Null
            } else {
                generate_measure_value(rng, field)
            };
            values.insert(field.id.clone(), value);
        }

        records.push(LedgerRecord {
            sequence: seq as u64,
            relation: relation.name.clone(),
            record_id: format!("rec-{}-{seq:04}", config.seed),
            event_time_ms,
            observation_time_ms,
            values,
        });
    }

    records
}

fn generate_dimension_value(rng: &mut SplitMix64, field_id: &str, seq: usize) -> serde_json::Value {
    let val = match field_id {
        "day" => {
            let day = (seq % 28) + 1;
            format!("2024-01-{day:02}")
        }
        "repo" => format!("org/repo-{}", rng.next_usize_inclusive(1, 5)),
        "region" => (*rng.choose(REGION_VALUES)).to_owned(),
        "tenant" => format!("tenant-{}", rng.next_usize_inclusive(1, 4)),
        "channel" => (*rng.choose(CHANNEL_VALUES)).to_owned(),
        "product" => (*rng.choose(PRODUCT_VALUES)).to_owned(),
        "cohort" => format!("cohort-2024-q{}", rng.next_usize_inclusive(1, 4)),
        "currency" => (*rng.choose(CURRENCY_CODES)).to_owned(),
        other => format!("{other}-{}", rng.next_usize_inclusive(1, 8)),
    };
    serde_json::Value::String(val)
}

fn generate_measure_value(rng: &mut SplitMix64, field: &FieldV2) -> serde_json::Value {
    match field.semantic_type.law {
        MeasureLaw::Sum | MeasureLaw::NonAdditive => {
            let n = rng.next_i64_inclusive(0, MAX_SYNTHETIC_INT);
            serde_json::Value::Number(serde_json::Number::from(n))
        }
        MeasureLaw::Ratio => {
            let numerator = rng.next_i64_inclusive(0, 1_000);
            let denominator = rng.next_i64_inclusive(1, 1_000);
            serde_json::Value::String(format!("{numerator}/{denominator}"))
        }
    }
}
