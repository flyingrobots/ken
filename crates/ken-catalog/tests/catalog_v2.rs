//! Integration tests for `wesley-data-catalog/v2` loading and validation (`G2C-1`: `S01`, `D01`–`D06`).

use ken_catalog::{
    CATALOG_V2_FORMAT, CatalogError, MeasureLaw, SUPPORTED_LAW_IDS, TemporalRole,
    catalog_digest_hex, is_supported_law_id, load_catalog_v2_json,
};
use serde_json::{Value, json};

const VALID_FIXTURE: &str = include_str!("../../../vectors/catalog_v2_valid.json");

fn fixture_value() -> Value {
    serde_json::from_str(VALID_FIXTURE).expect("valid fixture must parse")
}

#[test]
fn loads_valid_v2_fixture_with_deterministic_digest() {
    let catalog = load_catalog_v2_json(VALID_FIXTURE).expect("valid v2 catalog must load");
    assert_eq!(catalog.format, CATALOG_V2_FORMAT);
    assert_eq!(catalog.semantic_profile.as_str(), "ken.semantic/v1");
    assert_eq!(catalog.law_ids.len(), SUPPORTED_LAW_IDS.len());
    assert!(SUPPORTED_LAW_IDS.iter().all(|id| is_supported_law_id(id)));

    let rel = &catalog.relations[0];
    assert_eq!(rel.name, "repo_daily_traffic");
    assert_eq!(rel.grain, vec!["day", "repo"]);
    assert_eq!(
        rel.fields[0].semantic_type.temporal_role,
        Some(TemporalRole::EventTime)
    );
    assert_eq!(rel.fields[2].semantic_type.law, MeasureLaw::Sum);
    assert_eq!(rel.fields[3].semantic_type.law, MeasureLaw::NonAdditive);
    assert_eq!(rel.fields[4].semantic_type.law, MeasureLaw::Ratio);

    let d1 = catalog_digest_hex(&catalog).expect("digest must succeed");
    let mut reordered = fixture_value();
    let obj = reordered.as_object_mut().expect("object");
    let rels = obj.remove("relations").expect("relations");
    obj.insert("relations".to_owned(), rels);
    let reparsed = load_catalog_v2_json(&serde_json::to_string(&reordered).expect("serialize"))
        .expect("reordered valid catalog must load");
    let d2 = catalog_digest_hex(&reparsed).expect("digest must succeed");
    assert_eq!(d1, d2);
    assert_eq!(d1.len(), 64);
}

#[test]
fn rejects_empty_null_and_malformed_json() {
    for bad in ["", "   ", "null", "[]", "{}", "{not json"] {
        assert!(
            load_catalog_v2_json(bad).is_err(),
            "expected error for input {bad:?}"
        );
    }
}

#[test]
fn rejects_duplicate_json_keys() {
    let dup = r#"{"format":"wesley-data-catalog/v2","format":"wesley-data-catalog/v2"}"#;
    let err = load_catalog_v2_json(dup).expect_err("duplicate key must fail");
    assert!(matches!(err, CatalogError::Canon(_)));
}

#[test]
fn rejects_v1_or_unknown_format() {
    let mut val = fixture_value();
    val["format"] = json!("wesley-data-catalog/v1");
    let err = load_catalog_v2_json(&val.to_string()).expect_err("v1 format must fail");
    assert!(matches!(err, CatalogError::UnsupportedFormat { .. }));
}

#[test]
fn rejects_unknown_top_level_and_semantic_fields() {
    let mut top = fixture_value();
    top["unexpectedField"] = json!(true);
    let err = load_catalog_v2_json(&top.to_string()).expect_err("unknown top field must fail");
    assert!(matches!(err, CatalogError::InvalidShape(_)));

    let mut sem = fixture_value();
    sem["relations"][0]["fields"][2]["semanticType"]["secretHint"] = json!("ignore");
    let err = load_catalog_v2_json(&sem.to_string()).expect_err("unknown semantic field must fail");
    assert!(matches!(err, CatalogError::InvalidShape(_)));
}

#[test]
fn rejects_malformed_grains() {
    // Empty grain tuple.
    let mut empty = fixture_value();
    empty["relations"][0]["grain"] = json!([]);
    assert!(matches!(
        load_catalog_v2_json(&empty.to_string()),
        Err(CatalogError::MalformedGrain { .. })
    ));

    // Whitespace-only grain dimension.
    let mut blank = fixture_value();
    blank["relations"][0]["grain"] = json!(["  ", "repo"]);
    assert!(matches!(
        load_catalog_v2_json(&blank.to_string()),
        Err(CatalogError::MalformedGrain { .. })
    ));

    // Duplicate grain dimension.
    let mut dup = fixture_value();
    dup["relations"][0]["grain"] = json!(["day", "day"]);
    assert!(matches!(
        load_catalog_v2_json(&dup.to_string()),
        Err(CatalogError::MalformedGrain { .. })
    ));

    // Grain dimension not declared in fields.
    let mut missing = fixture_value();
    missing["relations"][0]["grain"] = json!(["day", "missing_dim"]);
    assert!(matches!(
        load_catalog_v2_json(&missing.to_string()),
        Err(CatalogError::MalformedGrain { .. })
    ));
}

#[test]
fn rejects_unknown_dimension_in_additive_across() {
    let mut val = fixture_value();
    val["relations"][0]["fields"][2]["semanticType"]["additiveAcross"] = json!(["day", "org"]);
    let err = load_catalog_v2_json(&val.to_string()).expect_err("unknown dimension must fail");
    assert!(matches!(
        err,
        CatalogError::UnknownDimension {
            dimension,
            ..
        } if dimension == "org"
    ));
}

#[test]
fn rejects_unknown_and_duplicate_law_ids() {
    let mut unknown = fixture_value();
    unknown["lawIds"] = json!(["D01", "D99"]);
    let err = load_catalog_v2_json(&unknown.to_string()).expect_err("unknown law id must fail");
    assert!(matches!(
        err,
        CatalogError::UnknownLawId { law_id } if law_id == "D99"
    ));

    let mut dup = fixture_value();
    dup["lawIds"] = json!(["S01", "S01"]);
    let err = load_catalog_v2_json(&dup.to_string()).expect_err("duplicate law id must fail");
    assert!(matches!(err, CatalogError::DuplicateEntry { .. }));
}

#[test]
fn rejects_incompatible_measure_laws_and_invalid_currency() {
    let mut non_add = fixture_value();
    non_add["relations"][0]["fields"][3]["semanticType"]["additiveAcross"] = json!(["day"]);
    assert!(matches!(
        load_catalog_v2_json(&non_add.to_string()),
        Err(CatalogError::IncompatibleLaw {
            law: MeasureLaw::NonAdditive,
            ..
        })
    ));

    let mut ratio_no_policy = fixture_value();
    ratio_no_policy["relations"][0]["fields"][4]["semanticType"]["zeroDenominator"] = Value::Null;
    assert!(matches!(
        load_catalog_v2_json(&ratio_no_policy.to_string()),
        Err(CatalogError::IncompatibleLaw {
            law: MeasureLaw::Ratio,
            ..
        })
    ));

    let mut ratio_additive = fixture_value();
    ratio_additive["relations"][0]["fields"][4]["semanticType"]["additiveAcross"] = json!(["day"]);
    assert!(matches!(
        load_catalog_v2_json(&ratio_additive.to_string()),
        Err(CatalogError::IncompatibleLaw {
            law: MeasureLaw::Ratio,
            ..
        })
    ));

    let mut bad_ccy = fixture_value();
    bad_ccy["relations"][0]["fields"][2]["semanticType"]["currency"] = json!("usd");
    assert!(matches!(
        load_catalog_v2_json(&bad_ccy.to_string()),
        Err(CatalogError::InvalidCurrency { .. })
    ));

    let mut bad_law_enum = fixture_value();
    bad_law_enum["relations"][0]["fields"][2]["semanticType"]["law"] = json!("MEDIAN");
    assert!(matches!(
        load_catalog_v2_json(&bad_law_enum.to_string()),
        Err(CatalogError::InvalidShape(_))
    ));
}

#[test]
fn rejects_invalid_profiles() {
    let mut empty_profiles = fixture_value();
    empty_profiles["numericProfiles"] = json!([]);
    assert!(matches!(
        load_catalog_v2_json(&empty_profiles.to_string()),
        Err(CatalogError::EmptyNumericProfiles)
    ));

    let mut bad_num = fixture_value();
    bad_num["numericProfiles"] = json!(["float.unrestricted/v9"]);
    assert!(matches!(
        load_catalog_v2_json(&bad_num.to_string()),
        Err(CatalogError::UnsupportedNumericProfile { .. })
    ));

    let mut bad_sem_profile = fixture_value();
    bad_sem_profile["semanticProfile"] = json!("bad profile with spaces");
    assert!(matches!(
        load_catalog_v2_json(&bad_sem_profile.to_string()),
        Err(CatalogError::InvalidShape(_))
    ));
}
