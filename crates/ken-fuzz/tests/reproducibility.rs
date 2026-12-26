//! Reproducibility, validity, and boundary tests for `ken-fuzz` (`F1a`, `F01`).

use ken_canon::decode_strict_json;
use ken_catalog::{catalog_digest_hex, load_catalog_v2_json, validate_catalog_v2};
use ken_fuzz::{
    FIXTURE_FORMAT, FixtureConfig, GENERATOR_NAME, GENERATOR_VERSION, GenError, LEDGER_SCHEMA_ID,
    MAX_GRAIN_DIMS_LIMIT, MAX_LEDGER_RECORDS_LIMIT, MAX_MEASURES_LIMIT, MAX_RELATIONS_LIMIT,
    ObligationClass, fixture_digest_hex, generate_valid_catalog, generate_valid_catalog_json,
    generate_valid_catalog_with_config, generate_valid_fixture, generate_valid_fixture_for_catalog,
    serialize_catalog_canonical, serialize_fixture_canonical,
};

const VALID_CATALOG_VECTOR: &str = include_str!("../../../vectors/catalog_v2_valid.json");

#[test]
fn same_seed_produces_byte_identical_catalog_and_fixture() {
    let config = FixtureConfig::new(42);
    let c1 = generate_valid_catalog_json(42).expect("catalog generation must succeed");
    let c2 = generate_valid_catalog_json(42).expect("repeated catalog generation must succeed");
    assert_eq!(c1, c2);

    let f1 = generate_valid_fixture(&config).expect("fixture generation must succeed");
    let f2 = generate_valid_fixture(&config).expect("repeated fixture generation must succeed");
    assert_eq!(f1, f2);

    let b1 = serialize_fixture_canonical(&f1).expect("canonical serialization must succeed");
    let b2 = serialize_fixture_canonical(&f2).expect("repeated serialization must succeed");
    assert_eq!(b1, b2);

    // Every canonical output must pass strict JSON decoding.
    decode_strict_json(&b1).expect("canonical fixture must pass decode_strict_json");
    assert_eq!(
        fixture_digest_hex(&f1).expect("digest 1"),
        fixture_digest_hex(&f2).expect("digest 2")
    );
}

#[test]
fn distinct_seeds_produce_distinct_outputs() {
    let c1 = generate_valid_catalog_json(1).expect("seed 1 catalog");
    let c2 = generate_valid_catalog_json(2).expect("seed 2 catalog");
    assert_ne!(c1, c2);

    let f1 = generate_valid_fixture(&FixtureConfig::new(1)).expect("seed 1 fixture");
    let f2 = generate_valid_fixture(&FixtureConfig::new(2)).expect("seed 2 fixture");
    assert_ne!(
        fixture_digest_hex(&f1).expect("digest 1"),
        fixture_digest_hex(&f2).expect("digest 2")
    );
}

#[test]
fn fixture_records_generator_version_seed_and_schema_identities() {
    let seed = u64::MAX; // Exercises JCS-safe decimal string encoding beyond 2^53 - 1.
    let fixture = generate_valid_fixture(&FixtureConfig::new(seed)).expect("fixture must succeed");
    assert_eq!(fixture.format, FIXTURE_FORMAT);
    assert_eq!(fixture.generator_name, GENERATOR_NAME);
    assert_eq!(fixture.generator_version, GENERATOR_VERSION);
    assert_eq!(fixture.seed, u64::MAX.to_string());
    assert_eq!(fixture.obligation_class, ObligationClass::Valid);

    let expected_catalog_digest =
        catalog_digest_hex(&fixture.catalog).expect("catalog digest must succeed");
    assert_eq!(
        fixture.schema_identities.catalog_format,
        fixture.catalog.format
    );
    assert_eq!(
        fixture.schema_identities.semantic_profile,
        fixture.catalog.semantic_profile.as_str()
    );
    assert_eq!(
        fixture.schema_identities.numeric_profiles,
        fixture.catalog.numeric_profiles
    );
    assert_eq!(
        fixture.schema_identities.catalog_digest_hex,
        expected_catalog_digest
    );
    assert_eq!(fixture.schema_identities.ledger_schema, LEDGER_SCHEMA_ID);

    let bytes = serialize_fixture_canonical(&fixture).expect("JCS must accept max u64 seed string");
    decode_strict_json(&bytes).expect("strict JSON decode must succeed");
}

#[test]
fn same_external_catalog_and_seed_is_byte_identical() {
    let catalog = load_catalog_v2_json(VALID_CATALOG_VECTOR).expect("valid vector must load");
    let config = FixtureConfig::new(999);

    let f1 = generate_valid_fixture_for_catalog(&catalog, &config).expect("run 1");
    let f2 = generate_valid_fixture_for_catalog(&catalog, &config).expect("run 2");
    assert_eq!(
        serialize_fixture_canonical(&f1).expect("ser 1"),
        serialize_fixture_canonical(&f2).expect("ser 2")
    );
    assert_eq!(
        f1.schema_identities.catalog_digest_hex,
        catalog_digest_hex(&catalog).expect("digest")
    );
    assert_ne!(f1.ledger, [] as [ken_fuzz::LedgerRecord; 0]);
    for rec in &f1.ledger {
        assert_eq!(rec.relation, "repo_daily_traffic");
        assert!(rec.observation_time_ms >= rec.event_time_ms);
        assert!(rec.values.contains_key("day"));
        assert!(rec.values.contains_key("repo"));
        assert!(!rec.values["day"].is_null());
        assert!(!rec.values["repo"].is_null());
    }
}

#[test]
fn multi_seed_catalogs_all_pass_ken_catalog_loader() {
    for seed in 0..64 {
        let json = generate_valid_catalog_json(seed).expect("catalog JSON must generate");
        let loaded = load_catalog_v2_json(&json).expect("generated catalog must load");
        let direct = generate_valid_catalog(seed).expect("direct catalog must generate");
        assert_eq!(loaded, direct);

        let reserialized =
            String::from_utf8(serialize_catalog_canonical(&loaded).expect("canonicalize"))
                .expect("utf8");
        assert_eq!(json, reserialized);
    }
}

#[test]
fn boundary_empty_optional_collections_and_zero_measures() {
    let config = FixtureConfig {
        seed: 7,
        max_relations: 0,
        max_grain_dims: 1,
        max_measures: 0,
        max_ledger_records: 0,
        allow_empty_law_ids: true,
        allow_empty_relations: true,
        include_null_measures: false,
    };

    let catalog = generate_valid_catalog_with_config(&config).expect("empty boundary catalog");
    validate_catalog_v2(&catalog).expect("boundary catalog must validate");
    assert_eq!(catalog.relations, [] as [ken_catalog::RelationV2; 0]);

    let fixture = generate_valid_fixture(&config).expect("empty boundary fixture");
    assert_eq!(fixture.ledger, [] as [ken_fuzz::LedgerRecord; 0]);
    let bytes = serialize_fixture_canonical(&fixture).expect("canonicalize empty fixture");
    decode_strict_json(&bytes).expect("strict decode empty fixture");
}

#[test]
fn boundary_multiple_relations_grains_dimensions_and_measures() {
    let config = FixtureConfig {
        seed: 12345,
        max_relations: 6,
        max_grain_dims: 5,
        max_measures: 8,
        max_ledger_records: 32,
        allow_empty_law_ids: false,
        allow_empty_relations: false,
        include_null_measures: true,
    };

    let fixture = generate_valid_fixture(&config).expect("rich boundary fixture");
    validate_catalog_v2(&fixture.catalog).expect("rich catalog must validate");
    assert!(fixture.catalog.relations.len() <= 6);
    assert!(fixture.ledger.len() <= 32);

    for rel in &fixture.catalog.relations {
        assert_ne!(rel.grain, [] as [String; 0]);
        assert!(rel.grain.len() <= 5);
        assert!(rel.fields.len() >= rel.grain.len());
    }
    for rec in &fixture.ledger {
        assert!(rec.observation_time_ms >= rec.event_time_ms);
        let rel = fixture
            .catalog
            .relations
            .iter()
            .find(|r| r.name == rec.relation)
            .expect("ledger relation must exist in catalog");
        for dim in &rel.grain {
            assert!(
                !rec.values[dim].is_null(),
                "grain dimension {dim} must not be null"
            );
        }
    }
}

#[test]
fn invalid_configs_and_invalid_catalogs_fail_closed() {
    let mut cfg = FixtureConfig::new(1);
    cfg.max_relations = 0;
    assert!(matches!(
        generate_valid_fixture(&cfg),
        Err(GenError::InvalidConfig { .. })
    ));

    let mut cfg = FixtureConfig::new(1);
    cfg.max_relations = MAX_RELATIONS_LIMIT + 1;
    assert!(matches!(
        generate_valid_fixture(&cfg),
        Err(GenError::InvalidConfig { .. })
    ));

    let mut cfg = FixtureConfig::new(1);
    cfg.max_grain_dims = 0;
    assert!(matches!(
        generate_valid_fixture(&cfg),
        Err(GenError::InvalidConfig { .. })
    ));

    let mut cfg = FixtureConfig::new(1);
    cfg.max_grain_dims = MAX_GRAIN_DIMS_LIMIT + 1;
    assert!(matches!(
        generate_valid_fixture(&cfg),
        Err(GenError::InvalidConfig { .. })
    ));

    let mut cfg = FixtureConfig::new(1);
    cfg.max_measures = MAX_MEASURES_LIMIT + 1;
    assert!(matches!(
        generate_valid_fixture(&cfg),
        Err(GenError::InvalidConfig { .. })
    ));

    let mut cfg = FixtureConfig::new(1);
    cfg.max_ledger_records = MAX_LEDGER_RECORDS_LIMIT + 1;
    assert!(matches!(
        generate_valid_fixture(&cfg),
        Err(GenError::InvalidConfig { .. })
    ));

    // Invalid catalog passed to generate_valid_fixture_for_catalog must fail closed.
    let mut bad_catalog = load_catalog_v2_json(VALID_CATALOG_VECTOR).expect("vector loads");
    bad_catalog.format = "wesley-data-catalog/v1".to_owned();
    assert!(matches!(
        generate_valid_fixture_for_catalog(&bad_catalog, &FixtureConfig::new(1)),
        Err(GenError::Catalog(_))
    ));
}
