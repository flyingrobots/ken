//! Integration tests validating the `gh-profile` semantic overlay catalog (`G2C-3`: `D08`).

use ken_catalog::{
    CATALOG_V2_FORMAT, CatalogError, MeasureLaw, RelationLayer, SUPPORTED_LAW_IDS, TemporalRole,
    ZeroDenominatorPolicy, catalog_digest_hex, load_catalog_v2_json,
};
use serde_json::{Value, json};

const GH_PROFILE_OVERLAY: &str = include_str!("../../../fixtures/gh-profile/catalog_v2.json");

fn overlay_value() -> Value {
    serde_json::from_str(GH_PROFILE_OVERLAY).expect("gh-profile overlay JSON must parse")
}

#[test]
fn loads_gh_profile_overlay_with_expected_grains_laws_and_temporal_roles() {
    let catalog = load_catalog_v2_json(GH_PROFILE_OVERLAY)
        .expect("gh-profile overlay catalog must validate cleanly");

    assert_eq!(catalog.format, CATALOG_V2_FORMAT);
    assert_eq!(catalog.semantic_profile.as_str(), "ken.semantic/v1");
    assert_eq!(
        catalog.numeric_profiles,
        vec!["bunny.exact/v1", "ken.binary64.finite/v1"]
    );
    assert_eq!(catalog.law_ids.len(), SUPPORTED_LAW_IDS.len());
    assert_eq!(catalog.relations.len(), 3);

    let layers: Vec<RelationLayer> = catalog.relations.iter().map(|r| r.layer).collect();
    assert_eq!(
        layers,
        vec![
            RelationLayer::Bronze,
            RelationLayer::Silver,
            RelationLayer::Gold,
        ]
    );

    let mut saw_sum = false;
    let mut saw_non_additive = false;
    let mut saw_ratio = false;
    let mut saw_event_time = false;
    let mut saw_observation_time = false;

    for rel in &catalog.relations {
        assert!(
            !rel.grain.is_empty(),
            "relation {} must have a grain",
            rel.name
        );
        for field in &rel.fields {
            let sem = &field.semantic_type;
            for dim in &sem.additive_across {
                assert!(
                    rel.grain.contains(dim),
                    "relation {} field {} references non-grain dimension {dim}",
                    rel.name,
                    field.id
                );
            }
            match sem.law {
                MeasureLaw::Sum => saw_sum = true,
                MeasureLaw::NonAdditive => saw_non_additive = true,
                MeasureLaw::Ratio => {
                    assert_eq!(sem.zero_denominator, Some(ZeroDenominatorPolicy::Null));
                    saw_ratio = true;
                }
            }
            match sem.temporal_role {
                Some(TemporalRole::EventTime) => saw_event_time = true,
                Some(TemporalRole::ObservationTime) => saw_observation_time = true,
                None => {}
            }
        }
    }

    assert!(saw_sum, "overlay must declare at least one SUM measure");
    assert!(
        saw_non_additive,
        "overlay must declare at least one NON_ADDITIVE measure"
    );
    assert!(saw_ratio, "overlay must declare at least one RATIO measure");
    assert!(
        saw_event_time,
        "overlay must declare at least one EVENT_TIME field"
    );
    assert!(
        saw_observation_time,
        "overlay must declare at least one OBSERVATION_TIME field"
    );
}

#[test]
fn gh_profile_overlay_digest_is_deterministic_under_key_reordering() {
    let catalog = load_catalog_v2_json(GH_PROFILE_OVERLAY).expect("valid overlay");
    let digest_original = catalog_digest_hex(&catalog).expect("digest must succeed");
    assert_eq!(digest_original.len(), 64);

    let roundtripped =
        load_catalog_v2_json(&serde_json::to_string(&catalog).expect("serialize catalog"))
            .expect("roundtripped overlay must validate");
    let digest_roundtripped =
        catalog_digest_hex(&roundtripped).expect("roundtripped digest must succeed");
    assert_eq!(digest_original, digest_roundtripped);

    let mut reordered = overlay_value();
    let root = reordered.as_object_mut().expect("root object");
    let relations = root.remove("relations").expect("relations key");
    let format = root.remove("format").expect("format key");
    root.insert("relations".to_owned(), relations);
    root.insert("format".to_owned(), format);

    let reordered_catalog =
        load_catalog_v2_json(&serde_json::to_string(&reordered).expect("serialize reordered"))
            .expect("reordered overlay must validate");
    let digest_reordered =
        catalog_digest_hex(&reordered_catalog).expect("reordered digest must succeed");
    assert_eq!(digest_original, digest_reordered);
}

#[test]
fn rejects_unknown_fields_and_ungrounded_additivity_in_gh_profile_overlay() {
    let mut unknown_rel_field = overlay_value();
    unknown_rel_field["relations"][0]["extraNote"] = json!("unexpected");
    assert!(matches!(
        load_catalog_v2_json(&unknown_rel_field.to_string()),
        Err(CatalogError::InvalidShape(_))
    ));

    let mut unknown_sem_field = overlay_value();
    unknown_sem_field["relations"][1]["fields"][3]["semanticType"]["hint"] = json!("bad");
    assert!(matches!(
        load_catalog_v2_json(&unknown_sem_field.to_string()),
        Err(CatalogError::InvalidShape(_))
    ));

    let mut ungrounded_dim = overlay_value();
    ungrounded_dim["relations"][1]["fields"][3]["semanticType"]["additiveAcross"] =
        json!(["day", "org"]);
    assert!(matches!(
        load_catalog_v2_json(&ungrounded_dim.to_string()),
        Err(CatalogError::UnknownDimension { dimension, .. }) if dimension == "org"
    ));

    let mut non_additive_with_dim = overlay_value();
    non_additive_with_dim["relations"][1]["fields"][6]["semanticType"]["additiveAcross"] =
        json!(["day"]);
    assert!(matches!(
        load_catalog_v2_json(&non_additive_with_dim.to_string()),
        Err(CatalogError::IncompatibleLaw {
            law: MeasureLaw::NonAdditive,
            ..
        })
    ));

    let mut ratio_missing_policy = overlay_value();
    ratio_missing_policy["relations"][1]["fields"][8]["semanticType"]["zeroDenominator"] =
        Value::Null;
    assert!(matches!(
        load_catalog_v2_json(&ratio_missing_policy.to_string()),
        Err(CatalogError::IncompatibleLaw {
            law: MeasureLaw::Ratio,
            ..
        })
    ));

    let mut bad_temporal = overlay_value();
    bad_temporal["relations"][0]["fields"][2]["semanticType"]["temporalRole"] =
        json!("INGESTION_TIME");
    assert!(matches!(
        load_catalog_v2_json(&bad_temporal.to_string()),
        Err(CatalogError::InvalidShape(_))
    ));
}
