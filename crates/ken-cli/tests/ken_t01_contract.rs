//! Acceptance contract tests for T01 (`RFC 13`, `PR01`):
//! Distinguish typed source overlays (`ken.assertion-overlay/v1`) from existing
//! result-row filters (`ken.rehearsal-receipt/v1`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t01_contract {
    use std::collections::BTreeMap;
    use std::process::Command;

    use ken_compiler::{
        AdmittedPlan, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Layer, QueryIr, QueryNode,
        RelationRef,
    };
    use ken_exec::{
        CounterfactualOverlay, ExecContext, ExecutionMetadata, REHEARSAL_RECEIPT_VERSION,
        RESULT_FILTER_OPERATION_LABEL, Row, Value, emit_derivation_receipt,
        rehearse_with_policy_filter, verify_rehearsal_receipt,
    };
    use ken_history::{
        ASSERTION_OVERLAY_DOMAIN, ASSERTION_OVERLAY_VERSION, AssertionId, AssertionOverlay,
        AssertionOverlayTarget, FILTER_RESULT_ROWS_LABEL, OverlayBinding, OverlayError,
        OverlayOperationKind, RETRACT_SOURCE_ASSERTION_LABEL, compute_assertion_overlay_digest,
        parse_assertion_overlay_json, serialize_assertion_overlay_jcs,
    };
    use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};
    use serde_json::Value as JsonValue;

    const VECTORS_JSON: &str = include_str!("../../../vectors/assertion_overlay_v1.json");

    fn pr01_binding() -> OverlayBinding {
        OverlayBinding {
            base_cut_digest: "157f2a5982944a9a6252b8672707c090ec3b498a44dbde85c11130a35e9e7e7b"
                .to_owned(),
            provider: "parley-vous".to_owned(),
            namespace: "pr01".to_owned(),
            relation: "items".to_owned(),
            scope_digest: "a22b95d789b77e22633ba925a6ca5905870f653800442f408a9ee6be6df50dfc"
                .to_owned(),
        }
    }

    fn pr01_grouped_rows() -> Vec<Row> {
        let tracker = ExactTracker::new(ExactBudget::default());
        let g1_sum = ExactBigInt::from_i128(15, &tracker).expect("15");
        let g2_sum = ExactBigInt::from_i128(20, &tracker).expect("20");
        vec![
            Row::with_evidence(
                BTreeMap::from([
                    ("group".to_owned(), Value::String("g1".to_owned())),
                    ("total".to_owned(), Value::ExactInt(g1_sum)),
                ]),
                vec!["parley:run-a:1".to_owned(), "parley:run-a:2".to_owned()],
            ),
            Row::with_evidence(
                BTreeMap::from([
                    ("group".to_owned(), Value::String("g2".to_owned())),
                    ("total".to_owned(), Value::ExactInt(g2_sum)),
                ]),
                vec!["parley:run-a:3".to_owned()],
            ),
        ]
    }

    fn sample_plan_and_ir() -> (AdmittedPlan, QueryIr, ExecContext) {
        let ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Scan {
                relation: RelationRef {
                    layer: Layer::Silver,
                    name: "items".to_owned(),
                    schema_digest: None,
                },
            },
        };
        let plan = AdmittedPlan {
            query_ir_digest: "ir-pr01-grouped-sum".to_owned(),
            cut_digest: "157f2a5982944a9a6252b8672707c090ec3b498a44dbde85c11130a35e9e7e7b"
                .to_owned(),
            catalog_digest: "cat-pr01".to_owned(),
            obligations: Vec::new(),
        };
        let ctx = ExecContext::with_scopes(["items"]);
        (plan, ir, ctx)
    }

    /// Oracle: RFC 13 §1–§2 + Issue #93 `ken_t01_contract::golden` + independent Python SHA-256 vectors.
    #[test]
    fn golden() {
        // Construct targets 10 and 2 in both input orders via Rust API.
        let t10 = AssertionOverlayTarget::new("r1", "run-a", 10).expect("target 10");
        let t2 = AssertionOverlayTarget::new("r1", "run-a", 2).expect("target 2");

        let from_10_then_2 = AssertionOverlay::new(
            "retract-r1-seq-2-and-10",
            pr01_binding(),
            vec![t10.clone(), t2.clone()],
        )
        .expect("overlay [10, 2]");
        let from_2_then_10 =
            AssertionOverlay::new("retract-r1-seq-2-and-10", pr01_binding(), vec![t2, t10])
                .expect("overlay [2, 10]");

        assert_eq!(from_10_then_2, from_2_then_10);
        assert_eq!(from_10_then_2.version(), ASSERTION_OVERLAY_VERSION);
        assert_eq!(
            from_10_then_2.operation_kind(),
            OverlayOperationKind::RetractSourceAssertion
        );
        assert_eq!(
            from_10_then_2.operation_label(),
            RETRACT_SOURCE_ASSERTION_LABEL
        );
        assert_ne!(
            from_10_then_2.operation_label(),
            RESULT_FILTER_OPERATION_LABEL
        );
        assert_eq!(FILTER_RESULT_ROWS_LABEL, RESULT_FILTER_OPERATION_LABEL);

        let seqs: Vec<u64> = from_10_then_2
            .targets()
            .iter()
            .map(AssertionOverlayTarget::seq)
            .collect();
        assert_eq!(seqs, vec![2, 10]);

        let jcs_a = serialize_assertion_overlay_jcs(&from_10_then_2).expect("jcs a");
        let jcs_b = serialize_assertion_overlay_jcs(&from_2_then_10).expect("jcs b");
        assert_eq!(jcs_a, jcs_b);

        let digest_a = compute_assertion_overlay_digest(&from_10_then_2).expect("digest a");
        let digest_b = compute_assertion_overlay_digest(&from_2_then_10).expect("digest b");
        assert_eq!(digest_a, digest_b);

        // Verify every golden vector in vectors/assertion_overlay_v1.json against independent SHA-256 oracles.
        let doc: JsonValue = serde_json::from_str(VECTORS_JSON).expect("parse vector doc");
        assert_eq!(doc["domain"], ASSERTION_OVERLAY_DOMAIN);
        let golden_entries = doc["golden"].as_array().expect("golden array");
        assert!(
            !golden_entries.is_empty(),
            "must verify non-zero golden witnesses"
        );

        for entry in golden_entries {
            let id = entry["id"].as_str().expect("id");
            let expected_canonical = entry["canonical"].as_str().expect("canonical");
            let expected_digest = entry["digest"].as_str().expect("digest");
            let inputs = entry["inputs"].as_array().expect("inputs");
            assert!(!inputs.is_empty(), "{id}: inputs must be non-empty");

            for raw_input in inputs {
                let raw_json = serde_json::to_string(raw_input).expect("serialize input");
                let parsed = parse_assertion_overlay_json(&raw_json)
                    .unwrap_or_else(|e| panic!("{id}: valid golden input failed: {e}"));
                let actual_jcs = serialize_assertion_overlay_jcs(&parsed).expect("serialize jcs");
                let actual_digest = compute_assertion_overlay_digest(&parsed).expect("digest");
                assert_eq!(
                    actual_jcs, expected_canonical,
                    "{id}: canonical JCS mismatch"
                );
                assert_eq!(actual_digest, expected_digest, "{id}: digest mismatch");

                // Round-trip canonical JCS back through parser.
                let reparsed = parse_assertion_overlay_json(&actual_jcs).expect("reparse");
                assert_eq!(reparsed, parsed, "{id}: round-trip equality");
            }
        }
    }

    fn assert_rejection_vectors() {
        let doc: JsonValue = serde_json::from_str(VECTORS_JSON).expect("parse vector doc");
        let reject_entries = doc["reject"].as_array().expect("reject array");
        assert!(
            reject_entries.len() >= 10,
            "expected comprehensive rejection witness set"
        );

        for entry in reject_entries {
            let id = entry["id"].as_str().expect("id");
            let raw = entry["input"].as_str().expect("input");
            let res = parse_assertion_overlay_json(raw);
            assert!(
                res.is_err(),
                "{id} must fail decoding, but succeeded with {res:?}"
            );
        }

        let dup_same_fact = r#"{"version":"ken.assertion-overlay/v1","scenarioId":"s1","baseCutDigest":"cut","provider":"parley-vous","namespace":"pr01","relation":"items","scopeDigest":"scope","targets":[{"factId":"r1","run":"run-a","seq":"2"},{"factId":"r1","run":"run-a","seq":"2"}]}"#;
        assert!(matches!(
            parse_assertion_overlay_json(dup_same_fact),
            Err(OverlayError::DuplicateNativeTarget { id }) if id == AssertionId::new("run-a", 2)
        ));

        let dup_cross_fact = r#"{"version":"ken.assertion-overlay/v1","scenarioId":"s1","baseCutDigest":"cut","provider":"parley-vous","namespace":"pr01","relation":"items","scopeDigest":"scope","targets":[{"factId":"r1","run":"run-a","seq":"2"},{"factId":"r2","run":"run-a","seq":"2"}]}"#;
        assert!(matches!(
            parse_assertion_overlay_json(dup_cross_fact),
            Err(OverlayError::DuplicateNativeTarget { id }) if id == AssertionId::new("run-a", 2)
        ));

        let leading_zero = r#"{"version":"ken.assertion-overlay/v1","scenarioId":"s1","baseCutDigest":"cut","provider":"parley-vous","namespace":"pr01","relation":"items","scopeDigest":"scope","targets":[{"factId":"r1","run":"run-a","seq":"02"}]}"#;
        assert!(matches!(
            parse_assertion_overlay_json(leading_zero),
            Err(OverlayError::InvalidSequence { raw, .. }) if raw == "02"
        ));

        let above_u64 = r#"{"version":"ken.assertion-overlay/v1","scenarioId":"s1","baseCutDigest":"cut","provider":"parley-vous","namespace":"pr01","relation":"items","scopeDigest":"scope","targets":[{"factId":"r1","run":"run-a","seq":"18446744073709551616"}]}"#;
        assert!(matches!(
            parse_assertion_overlay_json(above_u64),
            Err(OverlayError::InvalidSequence { raw, .. }) if raw == "18446744073709551616"
        ));
    }

    fn assert_rehearse_cli_help_labels() {
        let rehearse_help = Command::new(env!("CARGO_BIN_EXE_ken"))
            .args(["rehearse", "--help"])
            .output()
            .expect("run ken rehearse --help");
        assert!(
            rehearse_help.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&rehearse_help.stderr)
        );
        let help_json: JsonValue =
            serde_json::from_slice(&rehearse_help.stdout).expect("parse rehearse help json");
        assert_eq!(help_json["command"], "rehearse");
        assert_eq!(help_json["operationKind"], "Filter result rows");
        assert_eq!(help_json["wireFormat"], REHEARSAL_RECEIPT_VERSION);
        assert_eq!(
            help_json["distinctFrom"]["operationKind"],
            "Retract source assertion"
        );
        assert_eq!(
            help_json["distinctFrom"]["wireFormat"],
            ASSERTION_OVERLAY_VERSION
        );

        let top_help = Command::new(env!("CARGO_BIN_EXE_ken"))
            .arg("--help")
            .output()
            .expect("run ken --help");
        assert!(top_help.status.success());
        let top_json: JsonValue =
            serde_json::from_slice(&top_help.stdout).expect("parse top help json");
        assert_eq!(
            top_json["commandOperations"]["rehearse"]["operationKind"],
            "Filter result rows"
        );
    }

    /// Oracle: RFC 13 §1–§2 + Issue #93 `ken_t01_contract::boundary`.
    #[test]
    fn boundary() {
        // 1. All rejection vectors and typed boundary errors fail decoding.
        assert_rejection_vectors();

        // 2. The existing result filter retains ken.rehearsal-receipt/v1, removes the whole grouped row g1,
        //    and exposes the explicit "Filter result rows" label.
        let (plan, ir, ctx) = sample_plan_and_ir();
        let baseline_rows = pr01_grouped_rows();
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &ctx,
            &baseline_rows,
            ExecutionMetadata {
                invocation_id: "pr01-base".to_owned(),
                physical_plan_id: "p1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("baseline receipt");

        let v1_filter =
            CounterfactualOverlay::new("hide-g1-correction").with_retraction("parley:run-a:2");
        assert_eq!(v1_filter.operation_label(), "Filter result rows");

        let outcome = rehearse_with_policy_filter(
            &baseline_receipt,
            &baseline_rows,
            &v1_filter,
            |_| true,
            ExecutionMetadata {
                invocation_id: "pr01-filter".to_owned(),
                physical_plan_id: "p1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("v1 result filter succeeds");

        // Whole grouped row g1 is removed; only g2 remains (does NOT restore 10).
        assert_eq!(outcome.receipt.version, REHEARSAL_RECEIPT_VERSION);
        assert_eq!(outcome.receipt.operation_label(), "Filter result rows");
        assert_eq!(outcome.receipt.baseline_row_count, 2);
        assert_eq!(outcome.receipt.rehearsed_row_count, 1);
        assert_eq!(outcome.receipt.retracted_row_count, 1);
        assert_eq!(outcome.rehearsed_rows.len(), 1);
        assert_eq!(
            outcome.rehearsed_rows[0].fields.get("group"),
            Some(&Value::String("g2".to_owned()))
        );
        verify_rehearsal_receipt(&outcome.receipt, &outcome.rehearsed_rows)
            .expect("v1 receipt still verifies unchanged");

        // 3. Existing rehearsal CLI help explicitly labels "Filter result rows" and distinguishes
        //    it from "Retract source assertion" (ken.assertion-overlay/v1).
        assert_rehearse_cli_help_labels();
    }

    /// Fuzz & stress: permute valid targets around u64 limits and inject unknown fields.
    /// Seeded deterministic PRNG (xorshift64*) with replay seed printed on failure.
    #[test]
    fn permute_u64_limits_and_unknown_field_injection() {
        let base_targets = vec![
            AssertionOverlayTarget::new("r1", "run-a", 0).expect("0"),
            AssertionOverlayTarget::new("r1", "run-a", 1).expect("1"),
            AssertionOverlayTarget::new("r1", "run-a", 2).expect("2"),
            AssertionOverlayTarget::new("r1", "run-a", 10).expect("10"),
            AssertionOverlayTarget::new("r1", "run-a", (1u64 << 53) - 1).expect("2^53-1"),
            AssertionOverlayTarget::new("r1", "run-a", 1u64 << 53).expect("2^53"),
            AssertionOverlayTarget::new("r1", "run-a", (1u64 << 53) + 1).expect("2^53+1"),
            AssertionOverlayTarget::new("r1", "run-a", u64::MAX - 1).expect("u64::MAX-1"),
            AssertionOverlayTarget::new("r1", "run-a", u64::MAX).expect("u64::MAX"),
            AssertionOverlayTarget::new("r1", "run-b", 0).expect("run-b 0"),
            AssertionOverlayTarget::new("r2", "run-a", 3).expect("r2 3"),
        ];

        let canonical_ref =
            AssertionOverlay::new("permute-u64-stress", pr01_binding(), base_targets.clone())
                .expect("canonical ref");
        let expected_jcs = serialize_assertion_overlay_jcs(&canonical_ref).expect("ref jcs");
        let expected_digest = compute_assertion_overlay_digest(&canonical_ref).expect("ref digest");

        let seed: u64 = 0x05EE_D701_2026_1229;
        let mut state = seed;
        let mut next_u64 = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };

        for trial in 0..64 {
            let mut permuted = base_targets.clone();
            for i in (1..permuted.len()).rev() {
                let j = usize::try_from(next_u64() % u64::try_from(i + 1).unwrap()).unwrap();
                permuted.swap(i, j);
            }

            let overlay =
                AssertionOverlay::new("permute-u64-stress", pr01_binding(), permuted.clone())
                    .unwrap_or_else(|e| panic!("seed={seed:#x} trial={trial}: new failed: {e}"));
            let jcs = serialize_assertion_overlay_jcs(&overlay).expect("jcs");
            let digest = compute_assertion_overlay_digest(&overlay).expect("digest");
            assert_eq!(
                jcs, expected_jcs,
                "seed={seed:#x} trial={trial}: JCS drifted"
            );
            assert_eq!(
                digest, expected_digest,
                "seed={seed:#x} trial={trial}: digest drifted"
            );

            // Also build JSON wire array in permuted order and parse it.
            let target_json: Vec<JsonValue> = permuted
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "factId": t.fact_id(),
                        "run": t.run(),
                        "seq": t.canonical_seq(),
                    })
                })
                .collect();
            let mut root = serde_json::json!({
                "version": ASSERTION_OVERLAY_VERSION,
                "scenarioId": "permute-u64-stress",
                "baseCutDigest": pr01_binding().base_cut_digest,
                "provider": pr01_binding().provider,
                "namespace": pr01_binding().namespace,
                "relation": pr01_binding().relation,
                "scopeDigest": pr01_binding().scope_digest,
                "targets": target_json,
            });
            let decoded = parse_assertion_overlay_json(&root.to_string())
                .unwrap_or_else(|e| panic!("seed={seed:#x} trial={trial}: decode failed: {e}"));
            assert_eq!(
                compute_assertion_overlay_digest(&decoded).expect("decoded digest"),
                expected_digest,
                "seed={seed:#x} trial={trial}: decoded digest mismatch"
            );

            // Inject unknown top-level field -> must fail.
            let mut bad_root = root.clone();
            bad_root
                .as_object_mut()
                .unwrap()
                .insert(format!("unknown_{trial}"), JsonValue::Bool(true));
            assert!(
                matches!(
                    parse_assertion_overlay_json(&bad_root.to_string()),
                    Err(OverlayError::UnknownField { .. })
                ),
                "seed={seed:#x} trial={trial}: unknown top-level field must fail"
            );

            // Inject unknown target field -> must fail.
            let idx = trial % base_targets.len();
            root["targets"][idx]
                .as_object_mut()
                .unwrap()
                .insert(format!("extra_{trial}"), JsonValue::String("x".to_owned()));
            assert!(
                matches!(
                    parse_assertion_overlay_json(&root.to_string()),
                    Err(OverlayError::UnknownField { .. })
                ),
                "seed={seed:#x} trial={trial}: unknown target field must fail"
            );
        }
    }
}
