//! Integration tests for catalog v1 compatibility and silent upgrade refusal
//! (`G2C-2`: `I02`, `D07`–`D11`).

use ken_catalog::{
    CATALOG_V1_DOMAIN, CATALOG_V1_FORMAT, CATALOG_V2_DOMAIN, CATALOG_V2_FORMAT, CATALOG_V3_FORMAT,
    CATALOG_V4_FORMAT, CatalogArtifact, CatalogError, CompatError, catalog_digest_hex,
    catalog_v1_digest_hex, digest_for_domain, load_catalog_compat_json, load_catalog_v1_json,
    load_catalog_v2_json, reject_silent_v3_to_v4, verify_no_silent_upgrade,
};
use serde_json::{Value, json};

const V1_FIXTURE: &str = include_str!("../../../vectors/catalog_v1_valid.json");
const V2_FIXTURE: &str = include_str!("../../../vectors/catalog_v2_valid.json");

fn v1_value() -> Value {
    serde_json::from_str(V1_FIXTURE).expect("valid v1 fixture must parse")
}

fn v2_value() -> Value {
    serde_json::from_str(V2_FIXTURE).expect("valid v2 fixture must parse")
}

#[test]
fn loads_valid_v1_fixture_with_deterministic_v1_digest() {
    let catalog = load_catalog_v1_json(V1_FIXTURE).expect("valid v1 catalog must load");
    assert_eq!(catalog.format, CATALOG_V1_FORMAT);
    assert_eq!(catalog.relations.len(), 1);
    assert_eq!(catalog.relations[0].name, "repo_daily_traffic");
    assert_eq!(catalog.relations[0].grain, vec!["day", "repo"]);
    assert_eq!(catalog.relations[0].fields.len(), 4);

    let d1 = catalog_v1_digest_hex(&catalog).expect("v1 digest must succeed");
    let mut reordered = v1_value();
    let obj = reordered.as_object_mut().expect("object");
    let rels = obj.remove("relations").expect("relations");
    obj.insert("relations".to_owned(), rels);
    let reparsed = load_catalog_v1_json(&serde_json::to_string(&reordered).expect("serialize"))
        .expect("reordered v1 catalog must load");
    let d2 = catalog_v1_digest_hex(&reparsed).expect("v1 digest must succeed");
    assert_eq!(d1, d2);
    assert_eq!(d1.len(), 64);
}

#[test]
fn compat_loader_accepts_v1_and_v2_without_relabeling_digests() {
    let a1 = load_catalog_compat_json(V1_FIXTURE).expect("v1 must load via compat");
    let a2 = load_catalog_compat_json(V2_FIXTURE).expect("v2 must load via compat");

    assert!(matches!(a1, CatalogArtifact::V1(_)));
    assert!(matches!(a2, CatalogArtifact::V2(_)));
    assert_eq!(a1.format(), CATALOG_V1_FORMAT);
    assert_eq!(a2.format(), CATALOG_V2_FORMAT);
    assert_eq!(a1.domain(), CATALOG_V1_DOMAIN);
    assert_eq!(a2.domain(), CATALOG_V2_DOMAIN);

    let d1 = digest_for_domain(&a1, CATALOG_V1_DOMAIN).expect("v1 domain digest");
    let d2 = digest_for_domain(&a2, CATALOG_V2_DOMAIN).expect("v2 domain digest");
    assert_eq!(d1, a1.digest_hex().expect("v1 digest"));
    assert_eq!(d2, a2.digest_hex().expect("v2 digest"));
    assert_ne!(d1, d2);

    // Cross-domain relabeling must be refused loudly.
    assert!(matches!(
        digest_for_domain(&a1, CATALOG_V2_DOMAIN),
        Err(CompatError::DigestRelabelRejected {
            expected_domain: CATALOG_V1_DOMAIN,
            found_domain,
        }) if found_domain == CATALOG_V2_DOMAIN
    ));
    assert!(matches!(
        digest_for_domain(&a2, CATALOG_V1_DOMAIN),
        Err(CompatError::DigestRelabelRejected {
            expected_domain: CATALOG_V2_DOMAIN,
            found_domain,
        }) if found_domain == CATALOG_V1_DOMAIN
    ));
}

#[test]
fn v2_round_trip_preserves_strictness_and_digest() {
    let v2 = load_catalog_v2_json(V2_FIXTURE).expect("v2 fixture must load");
    let original_digest = catalog_digest_hex(&v2).expect("v2 digest");
    let encoded = serde_json::to_string(&v2).expect("v2 serialize");

    let reloaded_strict = load_catalog_v2_json(&encoded).expect("v2 strict reload");
    assert_eq!(reloaded_strict, v2);
    assert_eq!(
        catalog_digest_hex(&reloaded_strict).expect("digest"),
        original_digest
    );

    let reloaded_compat = load_catalog_compat_json(&encoded).expect("v2 compat reload");
    assert_eq!(
        reloaded_compat.digest_hex().expect("digest"),
        original_digest
    );

    // Strict v2 loader continues to reject v1, v3, v4, and unknown formats.
    for bad in [
        CATALOG_V1_FORMAT,
        CATALOG_V3_FORMAT,
        CATALOG_V4_FORMAT,
        "wesley-data-catalog/v99",
    ] {
        let mut val = v2_value();
        val["format"] = json!(bad);
        assert!(matches!(
            load_catalog_v2_json(&val.to_string()),
            Err(CatalogError::UnsupportedFormat { found }) if found == bad
        ));
    }
}

#[test]
fn refuses_silent_v3_to_v4_and_unknown_format_upgrades() {
    let mut v3 = v2_value();
    v3["format"] = json!(CATALOG_V3_FORMAT);
    assert!(matches!(
        load_catalog_compat_json(&v3.to_string()),
        Err(CompatError::SilentUpgradeRejected { from, to })
            if from == CATALOG_V3_FORMAT && to == CATALOG_V4_FORMAT
    ));
    assert!(matches!(
        load_catalog_v1_json(&v3.to_string()),
        Err(CompatError::SilentUpgradeRejected { from, to })
            if from == CATALOG_V3_FORMAT && to == CATALOG_V4_FORMAT
    ));

    for unsupported in [
        CATALOG_V4_FORMAT,
        "wesley-data-catalog/v0",
        "wesley-data-catalog/v5",
        "",
        "custom/catalog",
    ] {
        let mut doc = v1_value();
        doc["format"] = json!(unsupported);
        assert!(matches!(
            load_catalog_compat_json(&doc.to_string()),
            Err(CompatError::UnsupportedFormat { found }) if found == unsupported
        ));
    }

    assert!(matches!(
        reject_silent_v3_to_v4(CATALOG_V3_FORMAT, CATALOG_V4_FORMAT),
        Err(CompatError::SilentUpgradeRejected { from, to })
            if from == CATALOG_V3_FORMAT && to == CATALOG_V4_FORMAT
    ));
    assert!(matches!(
        reject_silent_v3_to_v4(CATALOG_V1_FORMAT, CATALOG_V2_FORMAT),
        Err(CompatError::SilentUpgradeRejected { from, to })
            if from == CATALOG_V1_FORMAT && to == CATALOG_V2_FORMAT
    ));
    assert!(reject_silent_v3_to_v4(CATALOG_V1_FORMAT, CATALOG_V1_FORMAT).is_ok());
    assert!(reject_silent_v3_to_v4(CATALOG_V2_FORMAT, CATALOG_V2_FORMAT).is_ok());
    assert!(matches!(
        reject_silent_v3_to_v4(CATALOG_V3_FORMAT, CATALOG_V3_FORMAT),
        Err(CompatError::UnsupportedFormat { found }) if found == CATALOG_V3_FORMAT
    ));
}

#[test]
fn verify_no_silent_upgrade_enforces_exact_target_format() {
    assert!(matches!(
        verify_no_silent_upgrade(V1_FIXTURE, CATALOG_V1_FORMAT),
        Ok(CatalogArtifact::V1(_))
    ));
    assert!(matches!(
        verify_no_silent_upgrade(V2_FIXTURE, CATALOG_V2_FORMAT),
        Ok(CatalogArtifact::V2(_))
    ));
    assert!(matches!(
        verify_no_silent_upgrade(V1_FIXTURE, CATALOG_V2_FORMAT),
        Err(CompatError::SilentUpgradeRejected { from, to })
            if from == CATALOG_V1_FORMAT && to == CATALOG_V2_FORMAT
    ));
    assert!(matches!(
        verify_no_silent_upgrade(V2_FIXTURE, CATALOG_V1_FORMAT),
        Err(CompatError::SilentUpgradeRejected { from, to })
            if from == CATALOG_V2_FORMAT && to == CATALOG_V1_FORMAT
    ));
}

#[test]
fn v1_loader_rejects_malformed_inputs_and_v2_fields_leaking_in() {
    for bad in ["", "   ", "null", "[]", "{not json"] {
        assert!(
            load_catalog_v1_json(bad).is_err(),
            "expected error for input {bad:?}"
        );
        assert!(
            load_catalog_compat_json(bad).is_err(),
            "expected error for input {bad:?}"
        );
    }

    assert!(matches!(
        load_catalog_compat_json("{}"),
        Err(CompatError::MissingFormat)
    ));
    assert!(matches!(
        load_catalog_compat_json(r#"{"format": 1}"#),
        Err(CompatError::MissingFormat)
    ));

    let dup = r#"{"format":"wesley-data-catalog/v1","format":"wesley-data-catalog/v1"}"#;
    assert!(matches!(
        load_catalog_v1_json(dup),
        Err(CompatError::Canon(_))
    ));
    assert!(matches!(
        load_catalog_compat_json(dup),
        Err(CompatError::Canon(_))
    ));

    // v2 format tag passed to v1 loader is rejected.
    assert!(matches!(
        load_catalog_v1_json(V2_FIXTURE),
        Err(CompatError::UnsupportedFormat { found }) if found == CATALOG_V2_FORMAT
    ));

    // v2 extension field leaking into v1 must be rejected.
    let mut leaked = v1_value();
    leaked["semanticProfile"] = json!("ken.semantic/v1");
    assert!(matches!(
        load_catalog_v1_json(&leaked.to_string()),
        Err(CompatError::InvalidShape(_))
    ));

    // Empty grain.
    let mut empty_grain = v1_value();
    empty_grain["relations"][0]["grain"] = json!([]);
    assert!(matches!(
        load_catalog_v1_json(&empty_grain.to_string()),
        Err(CompatError::MalformedGrain { .. })
    ));

    // Grain dimension not declared in fields.
    let mut missing_dim = v1_value();
    missing_dim["relations"][0]["grain"] = json!(["day", "unknown"]);
    assert!(matches!(
        load_catalog_v1_json(&missing_dim.to_string()),
        Err(CompatError::MalformedGrain { .. })
    ));

    // Duplicate grain dimension.
    let mut dup_dim = v1_value();
    dup_dim["relations"][0]["grain"] = json!(["day", "day"]);
    assert!(matches!(
        load_catalog_v1_json(&dup_dim.to_string()),
        Err(CompatError::MalformedGrain { .. })
    ));

    // Empty physicalType.
    let mut empty_type = v1_value();
    empty_type["relations"][0]["fields"][0]["physicalType"] = json!("  ");
    assert!(matches!(
        load_catalog_v1_json(&empty_type.to_string()),
        Err(CompatError::EmptyIdentifier { .. })
    ));
}
