//! Crate-level integration tests for `ken_history::overlay` (`ken.assertion-overlay/v1`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

use ken_history::{
    ASSERTION_OVERLAY_VERSION, AssertionId, AssertionOverlay, AssertionOverlayTarget,
    OverlayBinding, OverlayError, OverlayOperationKind, compute_assertion_overlay_digest,
    parse_assertion_overlay_json, parse_canonical_seq, serialize_assertion_overlay_jcs,
};

fn sample_binding() -> OverlayBinding {
    OverlayBinding {
        base_cut_digest: "157f2a5982944a9a6252b8672707c090ec3b498a44dbde85c11130a35e9e7e7b"
            .to_owned(),
        provider: "parley-vous".to_owned(),
        namespace: "pr01".to_owned(),
        relation: "items".to_owned(),
        scope_digest: "a22b95d789b77e22633ba925a6ca5905870f653800442f408a9ee6be6df50dfc".to_owned(),
    }
}

#[test]
fn canonical_seq_accepts_zero_and_u64_bounds_and_rejects_malformed() {
    assert_eq!(parse_canonical_seq("0").expect("0"), 0);
    assert_eq!(parse_canonical_seq("2").expect("2"), 2);
    assert_eq!(parse_canonical_seq("10").expect("10"), 10);
    assert_eq!(
        parse_canonical_seq("9007199254740992").expect("2^53"),
        9_007_199_254_740_992
    );
    assert_eq!(
        parse_canonical_seq("18446744073709551615").expect("u64::MAX"),
        u64::MAX
    );

    for bad in [
        "",
        "00",
        "01",
        "02",
        "000",
        "-0",
        "-1",
        "+1",
        " 1",
        "1 ",
        "1_0",
        "0x10",
        "18446744073709551616",
        "99999999999999999999999999",
    ] {
        assert!(
            matches!(
                parse_canonical_seq(bad),
                Err(OverlayError::InvalidSequence { .. })
            ),
            "expected InvalidSequence for {bad:?}"
        );
    }
}

#[test]
fn target_ordering_uses_utf8_fact_utf8_run_then_numeric_seq() {
    // U+E000 (UTF-8: EE 80 80) < U+1F600 (UTF-8: F0 9F 98 80), opposite of UTF-16 surrogate order.
    let t_high_utf8 = AssertionOverlayTarget::new("z\u{1f600}", "run-a", 4).expect("emoji");
    let t_low_utf8 = AssertionOverlayTarget::new("z\u{e000}", "run-a", 3).expect("pua");
    let t_seq_10 = AssertionOverlayTarget::new("r1", "run-a", 10).expect("10");
    let t_seq_2 = AssertionOverlayTarget::new("r1", "run-a", 2).expect("2");
    let t_run_b = AssertionOverlayTarget::new("r1", "run-b", 1).expect("run-b");

    let overlay = AssertionOverlay::new(
        "order-check",
        sample_binding(),
        vec![t_high_utf8, t_run_b, t_seq_10, t_low_utf8, t_seq_2],
    )
    .expect("construct overlay");

    let ordered: Vec<(&str, &str, u64)> = overlay
        .targets()
        .iter()
        .map(|t| (t.fact_id(), t.run(), t.seq()))
        .collect();
    assert_eq!(
        ordered,
        vec![
            ("r1", "run-a", 2),
            ("r1", "run-a", 10),
            ("r1", "run-b", 1),
            ("z\u{e000}", "run-a", 3),
            ("z\u{1f600}", "run-a", 4),
        ]
    );
}

#[test]
fn serde_roundtrip_enforces_invariants_and_preserves_digest() {
    let overlay = AssertionOverlay::new(
        "serde-roundtrip",
        sample_binding(),
        vec![
            AssertionOverlayTarget::new("r1", "run-a", 10).expect("10"),
            AssertionOverlayTarget::new("r1", "run-a", 2).expect("2"),
        ],
    )
    .expect("overlay");

    let json = serde_json::to_string(&overlay).expect("serde serialize");
    let jcs = serialize_assertion_overlay_jcs(&overlay).expect("jcs");
    let from_serde: AssertionOverlay = serde_json::from_str(&json).expect("serde deserialize");
    let from_strict = parse_assertion_overlay_json(&jcs).expect("strict parse");

    assert_eq!(from_serde, overlay);
    assert_eq!(from_strict, overlay);
    assert_eq!(
        compute_assertion_overlay_digest(&from_serde).expect("d1"),
        compute_assertion_overlay_digest(&overlay).expect("d2")
    );
    assert_eq!(overlay.version(), ASSERTION_OVERLAY_VERSION);
    assert_eq!(
        overlay.operation_kind(),
        OverlayOperationKind::RetractSourceAssertion
    );
    assert_eq!(
        overlay.targets()[0].assertion_id(),
        AssertionId::new("run-a", 2)
    );

    // Serde Deserialize must also reject unknown fields, leading zeros, and duplicate native IDs.
    let bad_leading = jcs.replace("\"2\"", "\"02\"");
    assert!(serde_json::from_str::<AssertionOverlay>(&bad_leading).is_err());

    let bad_unknown = jcs.replace("\"version\":", "\"extra\":1,\"version\":");
    assert!(serde_json::from_str::<AssertionOverlay>(&bad_unknown).is_err());

    // Serde Deserialize must reject positional JSON arrays just like parse_assertion_overlay_json.
    assert!(serde_json::from_str::<AssertionOverlayTarget>(r#"["r1","run-a","2"]"#).is_err());
    let positional_overlay = r#"["ken.assertion-overlay/v1","s1","157f2a5982944a9a6252b8672707c090ec3b498a44dbde85c11130a35e9e7e7b","parley-vous","pr01","items","a22b95d789b77e22633ba925a6ca5905870f653800442f408a9ee6be6df50dfc",[{"factId":"r1","run":"run-a","seq":"2"}]]"#;
    assert!(serde_json::from_str::<AssertionOverlay>(positional_overlay).is_err());
}

#[test]
fn rejects_empty_fields_empty_targets_and_nul_bytes() {
    let target = AssertionOverlayTarget::new("r1", "run-a", 1).expect("target");
    assert!(matches!(
        AssertionOverlay::new("   ", sample_binding(), vec![target.clone()]),
        Err(OverlayError::InvalidTextField { field }) if field == "scenarioId"
    ));
    assert!(matches!(
        AssertionOverlay::new("s1", sample_binding(), vec![]),
        Err(OverlayError::EmptyTargets)
    ));
    assert!(matches!(
        AssertionOverlayTarget::new("", "run-a", 1),
        Err(OverlayError::InvalidTextField { field }) if field == "factId"
    ));
    assert!(matches!(
        AssertionOverlayTarget::new("r1", "run\0a", 1),
        Err(OverlayError::InvalidTextField { field }) if field == "run"
    ));

    let mut bad_binding = sample_binding();
    bad_binding.relation = " ".to_owned();
    assert!(matches!(
        AssertionOverlay::new("s1", bad_binding, vec![target]),
        Err(OverlayError::InvalidTextField { field }) if field == "relation"
    ));
}
