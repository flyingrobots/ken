//! Contract tests for `V01` (`RFC-11` §J03, `ADR-0002`): opt-in decoding,
//! strict structural validation, canonical digesting, and v1 isolation for
//! `data-query-ir/v2` bounded Silver join plans.
//!
//! Structured into `ken_v01_contract::golden` and `ken_v01_contract::boundary`
//! so `cargo test --test ken_v01_contract`, `cargo test ken_v01_contract::golden`,
//! and `cargo test ken_v01_contract::boundary` run the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_v01_contract {
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_V2_DOMAIN, DATA_QUERY_IR_V2_VERSION,
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, ExprV2, GroupKeyV2, IrError,
        IrV2Error, IrV2Limits, JOIN_EXECUTION_PROFILE_V2, JoinDirection, JoinEqualityPair,
        JoinKind, JoinNode, JoinOperand, JoinSide, Layer, LiteralValue, MeasureV2, NullsOrder,
        ProjectedFieldV2, QueryIrV2, QueryNodeV2, RelationRef, SemanticType, SortDirection,
        SortKeyV2, SqlError, VersionedIrError, VersionedQueryIr, decode_query_ir_json,
        decode_query_ir_v2_for_catalog_pair, decode_query_ir_v2_json,
        decode_query_ir_v2_json_with_limits, decode_versioned_query_ir_json,
        derive_footprint_from_json, parse_sql_to_ir, query_ir_digest_hex, query_ir_v2_digest_hex,
        query_ir_v2_digest_hex_with_limits, validate_ir_v2,
    };
    use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};
    use serde_json::{Value, json};

    const CUSTOMER_ORDER_BASE_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const CUSTOMER_ORDER_COMPANION_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const V1_REGRESSION_JSON: &str = include_str!("../../../vectors/query_ir_v1_regression.json");
    const V2_PURCHASE_LOCAL_FILTER_JSON: &str =
        include_str!("../../../vectors/query_ir_v2_purchase_join.json");
    const V2_PURCHASE_POST_FILTER_JSON: &str =
        include_str!("../../../vectors/query_ir_v2_purchase_join_post_filter.json");

    // Oracle: independent Python RFC 8785 JCS + SHA-256 over
    // `UTF8(domain) || 0x00 || JCS(payload)` for each frozen vector.
    const EXPECTED_V1_REGRESSION_DIGEST: &str =
        "230b126f3e7806106d7e5abc869ecef6a3c10fcd51d8185a9008d495dd4dc1b8";
    const EXPECTED_V2_PURCHASE_LOCAL_DIGEST: &str =
        "9ad83adf30ce3d04d8e0d0b8bfc41d528311bda8ab0d143ff0740d0fe5ff3f62";
    const EXPECTED_V2_PURCHASE_POST_DIGEST: &str =
        "8decd3ee5fe221faf11e9b1b558ca1e14bf5c1a16b81a13b019dc09602bfc4b4";

    const FOOTPRINT_V1_VECTORS: [(&str, &str, &str); 6] = [
        (
            "ef01_01_scan.json",
            include_str!("../../../fixtures/footprint/ef01_01_scan.json"),
            "284db3c71a60b5debdd135f8658daae9dcff6139580a300cc3a16463e55670d7",
        ),
        (
            "ef01_02_filter.json",
            include_str!("../../../fixtures/footprint/ef01_02_filter.json"),
            "ee91bf121089183fdf81e4d35e424936448a29002373942ec990fe76353db394",
        ),
        (
            "ef01_03_group.json",
            include_str!("../../../fixtures/footprint/ef01_03_group.json"),
            "8584e96ccaf84a4844fd176ae60e253b3f6db31c79556b8480a695eee906919b",
        ),
        (
            "ef01_04_project.json",
            include_str!("../../../fixtures/footprint/ef01_04_project.json"),
            "507a097e247b4dcbca4fdd7aee56a66a1e0c76ee8679d8ed690af7344c0b3fae",
        ),
        (
            "ef01_05_sort.json",
            include_str!("../../../fixtures/footprint/ef01_05_sort.json"),
            "a843417a2381585072fb4c4511d6ef4f92fbfdb006fc45dfcac3b0c21c4c2c27",
        ),
        (
            "ef01_06_limit.json",
            include_str!("../../../fixtures/footprint/ef01_06_limit.json"),
            "e0558c8eca1ef1b81cd763de75083ff5dd11efa57594e9cfb1cb589591a186a5",
        ),
    ];

    fn checked_purchase_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(CUSTOMER_ORDER_BASE_JSON, CUSTOMER_ORDER_COMPANION_JSON)
            .expect("frozen customer/order catalog pair must validate")
    }

    /// Counting stub at the provider trust boundary verifying that rejected
    /// v1/SQL/v2 join inputs never trigger any provider call.
    struct GuardedProviderGateway {
        calls: Cell<usize>,
    }

    impl GuardedProviderGateway {
        const fn new() -> Self {
            Self {
                calls: Cell::new(0),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.get()
        }

        fn decode_v1_and_touch_provider(&self, raw: &str) -> Result<String, IrError> {
            let ir = decode_query_ir_json(raw)?;
            let digest = query_ir_digest_hex(&ir)?;
            self.calls.set(self.calls.get() + 1);
            Ok(digest)
        }

        fn parse_sql_and_touch_provider(&self, sql: &str) -> Result<String, SqlError> {
            let ir = parse_sql_to_ir(sql)?;
            let digest = query_ir_digest_hex(&ir)?;
            self.calls.set(self.calls.get() + 1);
            Ok(digest)
        }

        fn decode_v2_and_touch_provider(
            &self,
            raw: &str,
            pair: &CheckedCatalogPair,
        ) -> Result<String, IrV2Error> {
            let ir = decode_query_ir_v2_for_catalog_pair(raw, pair)?;
            let digest = query_ir_v2_digest_hex(&ir)?;
            self.calls.set(self.calls.get() + 1);
            Ok(digest)
        }

        fn decode_versioned_and_touch_provider(
            &self,
            raw: &str,
        ) -> Result<String, VersionedIrError> {
            let ir = decode_versioned_query_ir_json(raw)?;
            let digest = ir.digest_hex()?;
            self.calls.set(self.calls.get() + 1);
            Ok(digest)
        }
    }

    /// Deterministic `SplitMix64` PRNG for seeded fuzz/stress generation.
    struct SplitMix64(u64);

    impl SplitMix64 {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            usize::try_from(self.next_u64() % u64::try_from(bound).expect("bound fits u64"))
                .expect("remainder fits usize")
        }
    }

    fn base_purchase_v2_value(pair: &CheckedCatalogPair) -> Value {
        json!({
            "version": DATA_QUERY_IR_V2_VERSION,
            "companionDigest": pair.companion_digest(),
            "numericProfile": EXACT_PROFILE_ID,
            "executionProfile": JOIN_EXECUTION_PROFILE_V2,
            "parameters": {},
            "root": {
                "op": "join",
                "kind": "left",
                "relationship": "purchase",
                "direction": "forward",
                "equalityPairs": [
                    { "leftField": "buyer", "rightField": "id" }
                ],
                "left": {
                    "op": "scan",
                    "relation": { "layer": "silver", "name": "Order" }
                },
                "right": {
                    "op": "scan",
                    "relation": { "layer": "silver", "name": "Customer" }
                }
            }
        })
    }

    fn composite_outer_v2_plan(pair: &CheckedCatalogPair) -> QueryIrV2 {
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: pair.companion_digest().to_owned(),
            numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            parameters: BTreeMap::from([("zero".to_owned(), LiteralValue::Binary64Finite(-0.0))]),
            root: QueryNodeV2::Limit {
                count: 5,
                input: Box::new(QueryNodeV2::Sort {
                    keys: vec![SortKeyV2 {
                        expr: ExprV2::AliasRef {
                            alias: "total_cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    }],
                    input: Box::new(QueryNodeV2::Project {
                        fields: vec![
                            ProjectedFieldV2 {
                                alias: "buyer_region".to_owned(),
                                expr: ExprV2::AliasRef {
                                    alias: "buyer_region".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedFieldV2 {
                                alias: "total_cents".to_owned(),
                                expr: ExprV2::AggregateRef {
                                    alias: "total_cents".to_owned(),
                                    agg: AggregateOp::Sum,
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                        input: Box::new(QueryNodeV2::Group {
                            keys: vec![GroupKeyV2 {
                                alias: "buyer_region".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "region".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            }],
                            measures: vec![MeasureV2 {
                                alias: "total_cents".to_owned(),
                                op: AggregateOp::Sum,
                                expr: Some(ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                }),
                                semantic_type: SemanticType::ExactInt,
                            }],
                            input: Box::new(QueryNodeV2::Join(JoinNode {
                                kind: JoinKind::Inner,
                                relationship: "purchase".to_owned(),
                                direction: JoinDirection::Forward,
                                left: JoinOperand::Scan {
                                    relation: RelationRef {
                                        layer: Layer::Silver,
                                        name: "Order".to_owned(),
                                        schema_digest: None,
                                    },
                                },
                                right: JoinOperand::Scan {
                                    relation: RelationRef {
                                        layer: Layer::Silver,
                                        name: "Customer".to_owned(),
                                        schema_digest: None,
                                    },
                                },
                                equality_pairs: vec![
                                    JoinEqualityPair {
                                        left_field: "tenant_id".to_owned(),
                                        right_field: "tenant_id".to_owned(),
                                    },
                                    JoinEqualityPair {
                                        left_field: "buyer".to_owned(),
                                        right_field: "id".to_owned(),
                                    },
                                ],
                            })),
                        }),
                    }),
                }),
            },
        }
    }

    fn join_node_mut(node: &mut QueryNodeV2) -> &mut JoinNode {
        let mut cursor = node;
        loop {
            match cursor {
                QueryNodeV2::Join(join) => return join,
                QueryNodeV2::Filter { input, .. }
                | QueryNodeV2::Group { input, .. }
                | QueryNodeV2::Project { input, .. }
                | QueryNodeV2::Sort { input, .. }
                | QueryNodeV2::Limit { input, .. } => cursor = input.as_mut(),
            }
        }
    }

    fn duplicate_key_v2_json(pair: &CheckedCatalogPair, variant: usize) -> String {
        let digest = pair.companion_digest();
        match variant {
            0 => format!(
                r#"{{"version":"data-query-ir/v2","version":"data-query-ir/v2","companionDigest":"{digest}","numericProfile":"bunny.exact/v1","executionProfile":"ken.exec/v2","root":{{"op":"join","kind":"left","relationship":"purchase","direction":"forward","equalityPairs":[{{"leftField":"buyer","rightField":"id"}}],"left":{{"op":"scan","relation":{{"layer":"silver","name":"Order"}}}},"right":{{"op":"scan","relation":{{"layer":"silver","name":"Customer"}}}}}}}}"#
            ),
            1 => format!(
                r#"{{"version":"data-query-ir/v2","companionDigest":"{digest}","numericProfile":"bunny.exact/v1","executionProfile":"ken.exec/v2","root":{{"op":"join","kind":"left","kind":"inner","relationship":"purchase","direction":"forward","equalityPairs":[{{"leftField":"buyer","rightField":"id"}}],"left":{{"op":"scan","relation":{{"layer":"silver","name":"Order"}}}},"right":{{"op":"scan","relation":{{"layer":"silver","name":"Customer"}}}}}}}}"#
            ),
            2 => format!(
                r#"{{"version":"data-query-ir/v2","companionDigest":"{digest}","numericProfile":"bunny.exact/v1","executionProfile":"ken.exec/v2","root":{{"op":"join","kind":"left","relationship":"purchase","direction":"forward","equalityPairs":[{{"leftField":"buyer","leftField":"id","rightField":"id"}}],"left":{{"op":"scan","relation":{{"layer":"silver","name":"Order"}}}},"right":{{"op":"scan","relation":{{"layer":"silver","name":"Customer"}}}}}}}}"#
            ),
            _ => format!(
                r#"{{"version":"data-query-ir/v2","companionDigest":"{digest}","numericProfile":"bunny.exact/v1","executionProfile":"ken.exec/v2","root":{{"op":"join","kind":"left","relationship":"purchase","direction":"forward","equalityPairs":[{{"leftField":"buyer","rightField":"id"}}],"left":{{"op":"scan","relation":{{"layer":"silver","name":"Order","name":"Order"}}}},"right":{{"op":"scan","relation":{{"layer":"silver","name":"Customer"}}}}}}}}"#
            ),
        }
    }

    fn build_excessive_nesting_case(
        pair: &CheckedCatalogPair,
        limits: &IrV2Limits,
        rng: &mut SplitMix64,
    ) -> (String, Option<&'static str>) {
        match rng.next_usize(3) {
            0 => {
                let layers = limits.max_node_depth + 2 + rng.next_usize(8);
                let mut doc = base_purchase_v2_value(pair);
                let mut node = doc["root"].clone();
                for _ in 0..layers {
                    node = json!({ "op": "limit", "count": 10, "input": node });
                }
                doc["root"] = node;
                (doc.to_string(), None)
            }
            1 => {
                let depth = limits.max_expr_depth + 2 + rng.next_usize(6);
                let mut expr = json!({
                    "op": "literal",
                    "value": { "kind": "bool", "value": true }
                });
                for _ in 0..depth {
                    expr = json!({ "op": "boolean", "bool_op": "not", "args": [expr] });
                }
                let mut doc = base_purchase_v2_value(pair);
                let inner = doc["root"].clone();
                doc["root"] = json!({ "op": "filter", "predicate": expr, "input": inner });
                (doc.to_string(), None)
            }
            _ => {
                let pad = "x".repeat(limits.max_bytes + 16);
                (
                    format!("{{\"version\":\"data-query-ir/v2\",\"pad\":\"{pad}\"}}"),
                    Some("maxBytes"),
                )
            }
        }
    }

    fn build_random_valid_v2_plan(pair: &CheckedCatalogPair, rng: &mut SplitMix64) -> String {
        let (kind, direction) = match rng.next_usize(4) {
            0 => ("inner", "forward"),
            1 => ("left", "forward"),
            2 => ("anti", "forward"),
            _ => ("anti", "reverse"),
        };
        let pair_count = 1 + rng.next_usize(4);
        let pairs: Vec<Value> = (0..pair_count)
            .map(|i| json!({ "leftField": format!("lk_{i}"), "rightField": format!("rk_{i}") }))
            .collect();
        let mut doc = base_purchase_v2_value(pair);
        doc["root"]["kind"] = json!(kind);
        doc["root"]["direction"] = json!(direction);
        doc["root"]["equalityPairs"] = Value::Array(pairs);
        if rng.next_usize(2) == 0 {
            let inner_right = doc["root"]["right"].clone();
            doc["root"]["right"] = json!({
                "op": "filter",
                "predicate": {
                    "op": "compare",
                    "cmp": "eq",
                    "left": { "op": "field", "field_id": "region", "semantic_type": "string" },
                    "right": { "op": "literal", "value": { "kind": "string", "value": format!("r{}", rng.next_usize(10)) } }
                },
                "input": inner_right
            });
        }
        doc.to_string()
    }

    mod golden {
        use super::*;

        #[test]
        fn purchase_fixture_decodes_under_v2_with_exec_v2_and_checked_catalog_pair() {
            let pair = checked_purchase_pair();

            let decoded = decode_query_ir_v2_for_catalog_pair(V2_PURCHASE_LOCAL_FILTER_JSON, &pair)
                .expect("canonical purchase join fixture must decode against checked catalog pair");

            assert_eq!(decoded.version, DATA_QUERY_IR_V2_VERSION);
            assert_eq!(decoded.execution_profile, JOIN_EXECUTION_PROFILE_V2);
            assert_eq!(decoded.numeric_profile, EXACT_PROFILE_ID);
            assert_eq!(decoded.companion_digest, pair.companion_digest());

            let join = decoded.join_node();
            assert_eq!(join.kind, JoinKind::Left);
            assert_eq!(join.relationship, "purchase");
            assert_eq!(join.direction, JoinDirection::Forward);
            assert_eq!(join.left.scan_relation().layer, Layer::Silver);
            assert_eq!(join.left.scan_relation().name, "Order");
            assert_eq!(join.right.scan_relation().layer, Layer::Silver);
            assert_eq!(join.right.scan_relation().name, "Customer");
            assert_eq!(join.left.local_filters().len(), 1);
            assert_eq!(join.right.local_filters().len(), 1);
            assert_eq!(
                join.equality_pairs,
                vec![JoinEqualityPair {
                    left_field: "buyer".to_owned(),
                    right_field: "id".to_owned(),
                }]
            );

            // Oracle: independent Python RFC 8785 JCS + SHA-256 under `data-query-ir/v2`.
            let digest = query_ir_v2_digest_hex(&decoded).expect("v2 digest");
            assert_eq!(DATA_QUERY_IR_V2_DOMAIN, "data-query-ir/v2");
            assert_eq!(digest, EXPECTED_V2_PURCHASE_LOCAL_DIGEST);

            // Formatting and top-level object key order must not affect digest.
            let compact = serde_json::to_string(&decoded).expect("serialize decoded v2");
            let reparsed = decode_query_ir_v2_json(&compact).expect("reparse compact v2");
            assert_eq!(reparsed, decoded);
            assert_eq!(query_ir_v2_digest_hex(&reparsed).expect("digest"), digest);

            // Opt-in versioned dispatcher recognizes v2 without touching legacy v1.
            let versioned = decode_versioned_query_ir_json(V2_PURCHASE_LOCAL_FILTER_JSON)
                .expect("versioned decoder accepts v2");
            assert!(matches!(versioned, VersionedQueryIr::V2(_)));
            assert_eq!(versioned.digest_hex().expect("versioned digest"), digest);
        }

        #[test]
        fn moving_filter_across_left_join_changes_query_digest() {
            let pair = checked_purchase_pair();

            let local_right =
                decode_query_ir_v2_for_catalog_pair(V2_PURCHASE_LOCAL_FILTER_JSON, &pair)
                    .expect("local right filter fixture decodes");
            let post_join =
                decode_query_ir_v2_for_catalog_pair(V2_PURCHASE_POST_FILTER_JSON, &pair)
                    .expect("post-join filter fixture decodes");

            assert_eq!(local_right.join_node().right.local_filters().len(), 1);
            assert_eq!(post_join.join_node().right.local_filters().len(), 0);
            assert!(matches!(
                &post_join.root,
                QueryNodeV2::Project { input, .. }
                    if matches!(input.as_ref(), QueryNodeV2::Filter { .. })
            ));

            let local_digest = query_ir_v2_digest_hex(&local_right).expect("local digest");
            let post_digest = query_ir_v2_digest_hex(&post_join).expect("post digest");

            // Oracle: independent Python RFC 8785 JCS + SHA-256 digests.
            assert_eq!(local_digest, EXPECTED_V2_PURCHASE_LOCAL_DIGEST);
            assert_eq!(post_digest, EXPECTED_V2_PURCHASE_POST_DIGEST);
            assert_ne!(
                local_digest, post_digest,
                "moving a filter across a left join must change the query digest"
            );
        }

        #[test]
        fn supports_outer_operators_negative_zero_normalization_and_semantic_digest_sensitivity() {
            let pair = checked_purchase_pair();
            let ir = composite_outer_v2_plan(&pair);
            let base_digest = query_ir_v2_digest_hex(&ir).expect("valid composite v2 plan");

            let mut pos_zero = ir.clone();
            pos_zero
                .parameters
                .insert("zero".to_owned(), LiteralValue::Binary64Finite(0.0));
            assert_eq!(
                query_ir_v2_digest_hex(&pos_zero).expect("pos zero"),
                base_digest
            );

            let mut swapped_pairs = ir.clone();
            join_node_mut(&mut swapped_pairs.root)
                .equality_pairs
                .reverse();
            assert_ne!(
                query_ir_v2_digest_hex(&swapped_pairs).expect("swapped pairs"),
                base_digest
            );

            let mut reverse_anti = ir.clone();
            let join = join_node_mut(&mut reverse_anti.root);
            join.kind = JoinKind::Anti;
            join.direction = JoinDirection::Reverse;
            assert_ne!(
                query_ir_v2_digest_hex(&reverse_anti).expect("reverse anti"),
                base_digest
            );

            let mut other_companion = ir;
            other_companion.companion_digest = "a".repeat(64);
            assert_ne!(
                query_ir_v2_digest_hex(&other_companion).expect("other companion"),
                base_digest
            );
        }

        #[test]
        fn negative_zero_in_local_and_post_filters_normalizes_identically_to_positive_zero() {
            let pair = checked_purchase_pair();
            let make_plan = |zero: f64| QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: pair.companion_digest().to_owned(),
                numeric_profile: KEN_BINARY64_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::from([("p".to_owned(), LiteralValue::Binary64Finite(zero))]),
                root: QueryNodeV2::Filter {
                    predicate: ExprV2::Compare {
                        cmp: CompareOp::Gte,
                        left: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::Binary64Finite,
                        }),
                        right: Box::new(ExprV2::Literal {
                            value: LiteralValue::Binary64Finite(zero),
                        }),
                    },
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Left,
                        relationship: "purchase".to_owned(),
                        direction: JoinDirection::Forward,
                        left: JoinOperand::Filter {
                            predicate: Expr::Compare {
                                cmp: CompareOp::Gte,
                                left: Box::new(Expr::Field {
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::Binary64Finite,
                                }),
                                right: Box::new(Expr::Literal {
                                    value: LiteralValue::Binary64Finite(zero),
                                }),
                            },
                            input: Box::new(JoinOperand::Scan {
                                relation: RelationRef {
                                    layer: Layer::Silver,
                                    name: "Order".to_owned(),
                                    schema_digest: None,
                                },
                            }),
                        },
                        right: JoinOperand::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "Customer".to_owned(),
                                schema_digest: None,
                            },
                        },
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    })),
                },
            };

            let neg = make_plan(-0.0);
            let pos = make_plan(0.0);
            assert_eq!(
                query_ir_v2_digest_hex(&neg).expect("neg zero digest"),
                query_ir_v2_digest_hex(&pos).expect("pos zero digest")
            );
        }

        #[test]
        fn opt_in_versioned_decoder_accepts_v1_regression_without_changing_domain() {
            let versioned =
                decode_versioned_query_ir_json(V1_REGRESSION_JSON).expect("versioned v1 decodes");
            assert!(matches!(versioned, VersionedQueryIr::V1(_)));
            assert_eq!(
                versioned.digest_hex().expect("v1 digest"),
                EXPECTED_V1_REGRESSION_DIGEST
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn joined_v1_document_fails_in_v1_and_versioned_decoders_with_zero_provider_calls() {
            let gateway = GuardedProviderGateway::new();

            let joined_v1 = json!({
                "version": DATA_QUERY_IR_VERSION,
                "numericProfile": EXACT_PROFILE_ID,
                "executionProfile": DEFAULT_EXECUTION_PROFILE,
                "parameters": {},
                "root": {
                    "op": "join",
                    "kind": "left",
                    "relationship": "purchase",
                    "direction": "forward",
                    "equalityPairs": [{ "leftField": "buyer", "rightField": "id" }],
                    "left": { "op": "scan", "relation": { "layer": "silver", "name": "Order" } },
                    "right": { "op": "scan", "relation": { "layer": "silver", "name": "Customer" } }
                }
            })
            .to_string();

            assert!(matches!(
                gateway.decode_v1_and_touch_provider(&joined_v1),
                Err(IrError::InvalidShape(_))
            ));
            assert!(matches!(
                gateway.decode_versioned_and_touch_provider(&joined_v1),
                Err(VersionedIrError::V1(IrError::InvalidShape(_)))
            ));

            // Run the canonical v2 purchase plan directly through the original v1 decoder.
            assert!(matches!(
                gateway.decode_v1_and_touch_provider(V2_PURCHASE_LOCAL_FILTER_JSON),
                Err(IrError::InvalidShape(_) | IrError::UnsupportedVersion { .. })
            ));

            // V1 footprint derivation also rejects a joined v1 plan and a v2 plan.
            let dummy_subject = ken_compiler::evidence::EvidenceSubject {
                provider_kind: "parley-vous".to_owned(),
                namespace: "storeA".to_owned(),
                native_cut_digest: "1".repeat(64),
                resolver_version: "ken.resolver/v1".to_owned(),
                catalog_digest: "2".repeat(64),
                evidence_catalog_digest: None,
                numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                numeric_profile_digest: "3".repeat(64),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                scope_digest: "4".repeat(64),
            };
            let empty_catalog = BTreeMap::new();
            let req = ken_compiler::FootprintRequest::query(
                &dummy_subject,
                &empty_catalog,
                vec![ken_compiler::evidence::ObservationKind::Values],
            );
            assert!(derive_footprint_from_json(&joined_v1, &req).is_err());
            assert!(derive_footprint_from_json(V2_PURCHASE_LOCAL_FILTER_JSON, &req).is_err());

            assert_eq!(gateway.call_count(), 0);
        }

        #[test]
        fn sql_join_syntax_fails_with_zero_provider_calls() {
            let gateway = GuardedProviderGateway::new();
            let queries = [
                "SELECT id FROM Order JOIN Customer ON Order.buyer = Customer.id",
                "SELECT id FROM silver.Order INNER JOIN silver.Customer ON buyer = id",
                "SELECT id FROM silver.Order LEFT JOIN silver.Customer ON buyer = id",
                "SELECT id FROM silver.Order LEFT OUTER JOIN silver.Customer ON buyer = id",
                "SELECT id FROM silver.Order ANTI JOIN silver.Customer ON buyer = id",
                "SELECT id FROM silver.Order CROSS JOIN silver.Customer",
            ];

            for sql in queries {
                let err = gateway
                    .parse_sql_and_touch_provider(sql)
                    .expect_err("SQL JOIN must remain rejected");
                assert!(
                    matches!(err, SqlError::UnexpectedToken { .. }),
                    "expected UnexpectedToken for {sql:?}, got {err:?}"
                );
            }

            assert_eq!(gateway.call_count(), 0);
        }

        #[test]
        fn second_join_node_fails_with_zero_provider_calls() {
            let pair = checked_purchase_pair();
            let gateway = GuardedProviderGateway::new();

            let nested_join = json!({
                "op": "join",
                "kind": "inner",
                "relationship": "purchase",
                "direction": "forward",
                "equalityPairs": [{ "leftField": "buyer", "rightField": "id" }],
                "left": { "op": "scan", "relation": { "layer": "silver", "name": "Order" } },
                "right": { "op": "scan", "relation": { "layer": "silver", "name": "Customer" } }
            });

            let mut left_nested = base_purchase_v2_value(&pair);
            left_nested["root"]["left"] = nested_join.clone();
            assert_eq!(
                gateway.decode_v2_and_touch_provider(&left_nested.to_string(), &pair),
                Err(IrV2Error::MultipleJoinNodes)
            );

            let mut right_nested = base_purchase_v2_value(&pair);
            right_nested["root"]["right"] = nested_join.clone();
            assert_eq!(
                gateway.decode_v2_and_touch_provider(&right_nested.to_string(), &pair),
                Err(IrV2Error::MultipleJoinNodes)
            );

            let mut filter_wrapped = base_purchase_v2_value(&pair);
            filter_wrapped["root"]["left"] = json!({
                "op": "filter",
                "predicate": { "op": "literal", "value": { "kind": "bool", "value": true } },
                "input": nested_join
            });
            assert_eq!(
                gateway.decode_v2_and_touch_provider(&filter_wrapped.to_string(), &pair),
                Err(IrV2Error::MultipleJoinNodes)
            );
            assert!(matches!(
                gateway.decode_versioned_and_touch_provider(&filter_wrapped.to_string()),
                Err(VersionedIrError::V2(IrV2Error::MultipleJoinNodes))
            ));

            assert_eq!(gateway.call_count(), 0);
        }

        #[test]
        fn existing_v1_vectors_retain_their_exact_digests() {
            let v1 = decode_query_ir_json(V1_REGRESSION_JSON).expect("v1 regression decodes");
            assert_eq!(
                query_ir_digest_hex(&v1).expect("v1 digest"),
                EXPECTED_V1_REGRESSION_DIGEST
            );

            for (name, raw, expected_digest) in FOOTPRINT_V1_VECTORS {
                let doc: Value = serde_json::from_str(raw).expect("fixture JSON parses");
                let ir_raw = serde_json::to_string(&doc["ir"]).expect("serialize v1 IR");
                let decoded = decode_query_ir_json(&ir_raw)
                    .unwrap_or_else(|err| panic!("{name} failed v1 decode: {err}"));
                let got = query_ir_digest_hex(&decoded)
                    .unwrap_or_else(|err| panic!("{name} failed v1 digest: {err}"));
                assert_eq!(got, expected_digest, "{name} drifted v1 digest");

                let versioned = decode_versioned_query_ir_json(&ir_raw)
                    .unwrap_or_else(|err| panic!("{name} failed versioned decode: {err}"));
                assert!(matches!(versioned, VersionedQueryIr::V1(_)));
                assert_eq!(
                    versioned.digest_hex().expect("versioned digest"),
                    expected_digest
                );
            }
        }

        #[test]
        fn rejects_missing_join_wrong_version_wrong_profile_and_companion_mismatch() {
            let pair = checked_purchase_pair();
            let gateway = GuardedProviderGateway::new();

            let mut bare_scan = base_purchase_v2_value(&pair);
            bare_scan["root"] =
                json!({ "op": "scan", "relation": { "layer": "silver", "name": "Order" } });
            assert_eq!(
                gateway.decode_v2_and_touch_provider(&bare_scan.to_string(), &pair),
                Err(IrV2Error::MissingJoinNode)
            );

            let mut filtered_scan = base_purchase_v2_value(&pair);
            filtered_scan["root"] = json!({
                "op": "filter",
                "predicate": { "op": "literal", "value": { "kind": "bool", "value": true } },
                "input": { "op": "scan", "relation": { "layer": "silver", "name": "Order" } }
            });
            assert_eq!(
                gateway.decode_v2_and_touch_provider(&filtered_scan.to_string(), &pair),
                Err(IrV2Error::MissingJoinNode)
            );

            let mut wrong_ver = base_purchase_v2_value(&pair);
            wrong_ver["version"] = json!("data-query-ir/v3");
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&wrong_ver.to_string(), &pair),
                Err(IrV2Error::UnsupportedVersion { .. })
            ));
            assert!(matches!(
                gateway.decode_versioned_and_touch_provider(&wrong_ver.to_string()),
                Err(VersionedIrError::UnsupportedVersion { .. })
            ));

            let mut wrong_exec = base_purchase_v2_value(&pair);
            wrong_exec["executionProfile"] = json!(DEFAULT_EXECUTION_PROFILE);
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&wrong_exec.to_string(), &pair),
                Err(IrV2Error::UnsupportedExecutionProfile { .. })
            ));

            let mut bad_digest = base_purchase_v2_value(&pair);
            bad_digest["companionDigest"] = json!("A".repeat(64));
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&bad_digest.to_string(), &pair),
                Err(IrV2Error::InvalidCompanionDigest { .. })
            ));

            let mut wrong_pair_digest = base_purchase_v2_value(&pair);
            wrong_pair_digest["companionDigest"] = json!("0".repeat(64));
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&wrong_pair_digest.to_string(), &pair),
                Err(IrV2Error::CompanionDigestMismatch { .. })
            ));

            assert_eq!(gateway.call_count(), 0);
        }

        #[test]
        fn rejects_non_silver_self_join_bad_operands_and_local_aggregates() {
            let pair = checked_purchase_pair();
            let gateway = GuardedProviderGateway::new();

            let mut bronze_left = base_purchase_v2_value(&pair);
            bronze_left["root"]["left"]["relation"]["layer"] = json!("bronze");
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&bronze_left.to_string(), &pair),
                Err(IrV2Error::NonSilverJoinOperand {
                    side: JoinSide::Left,
                    layer: Layer::Bronze,
                    ..
                })
            ));

            let mut gold_right = base_purchase_v2_value(&pair);
            gold_right["root"]["right"]["relation"]["layer"] = json!("gold");
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&gold_right.to_string(), &pair),
                Err(IrV2Error::NonSilverJoinOperand {
                    side: JoinSide::Right,
                    layer: Layer::Gold,
                    ..
                })
            ));

            let mut group_in_left = base_purchase_v2_value(&pair);
            group_in_left["root"]["left"] = json!({
                "op": "group",
                "keys": [],
                "measures": [],
                "input": { "op": "scan", "relation": { "layer": "silver", "name": "Order" } }
            });
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&group_in_left.to_string(), &pair),
                Err(IrV2Error::UnsupportedJoinOperandOperator {
                    side: JoinSide::Left,
                    ..
                })
            ));

            let mut self_join = base_purchase_v2_value(&pair);
            self_join["root"]["right"]["relation"]["name"] = json!("Order");
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&self_join.to_string(), &pair),
                Err(IrV2Error::SelfJoinNotSupported { .. })
            ));

            let mut agg_in_local = base_purchase_v2_value(&pair);
            agg_in_local["root"]["left"] = json!({
                "op": "filter",
                "predicate": {
                    "op": "compare",
                    "cmp": "gt",
                    "left": {
                        "op": "aggregate_ref",
                        "alias": "total",
                        "agg": "SUM",
                        "semantic_type": "exact_int"
                    },
                    "right": { "op": "literal", "value": { "kind": "exact_int", "value": "0" } }
                },
                "input": { "op": "scan", "relation": { "layer": "silver", "name": "Order" } }
            });
            assert_eq!(
                gateway.decode_v2_and_touch_provider(&agg_in_local.to_string(), &pair),
                Err(IrV2Error::AggregateInLocalFilter {
                    side: JoinSide::Left
                })
            );

            assert_eq!(gateway.call_count(), 0);
        }

        #[test]
        fn rejects_invalid_equality_pairs_duplicate_aliases_unknown_fields_and_unqualified_post_fields()
         {
            let pair = checked_purchase_pair();
            let gateway = GuardedProviderGateway::new();

            let mut empty_pairs = base_purchase_v2_value(&pair);
            empty_pairs["root"]["equalityPairs"] = json!([]);
            assert_eq!(
                gateway.decode_v2_and_touch_provider(&empty_pairs.to_string(), &pair),
                Err(IrV2Error::EmptyEqualityPairs)
            );

            let mut dup_left = base_purchase_v2_value(&pair);
            dup_left["root"]["equalityPairs"] = json!([
                { "leftField": "buyer", "rightField": "id" },
                { "leftField": "buyer", "rightField": "region" }
            ]);
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&dup_left.to_string(), &pair),
                Err(IrV2Error::DuplicateEqualityPairField {
                    side: JoinSide::Left,
                    ..
                })
            ));

            let mut dup_right = base_purchase_v2_value(&pair);
            dup_right["root"]["equalityPairs"] = json!([
                { "leftField": "buyer", "rightField": "id" },
                { "leftField": "id", "rightField": "id" }
            ]);
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&dup_right.to_string(), &pair),
                Err(IrV2Error::DuplicateEqualityPairField {
                    side: JoinSide::Right,
                    ..
                })
            ));

            let mut dup_alias = base_purchase_v2_value(&pair);
            let join_node = dup_alias["root"].clone();
            dup_alias["root"] = json!({
                "op": "project",
                "fields": [
                    { "alias": "id", "expr": { "op": "join_field", "side": "left", "field_id": "id", "semantic_type": "string" }, "semanticType": "string" },
                    { "alias": "id", "expr": { "op": "join_field", "side": "right", "field_id": "id", "semantic_type": "string" }, "semanticType": "string" }
                ],
                "input": join_node
            });
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&dup_alias.to_string(), &pair),
                Err(IrV2Error::DuplicateAlias {
                    context: "project",
                    ..
                })
            ));

            let mut extra_field = base_purchase_v2_value(&pair);
            extra_field["root"]["cutDigest"] = json!("f".repeat(64));
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&extra_field.to_string(), &pair),
                Err(IrV2Error::InvalidShape(_))
            ));

            // Unqualified v1 `op: "field"` is rejected in post-join expressions.
            let mut unqualified_post_field = base_purchase_v2_value(&pair);
            let inner = unqualified_post_field["root"].clone();
            unqualified_post_field["root"] = json!({
                "op": "filter",
                "predicate": {
                    "op": "compare",
                    "cmp": "eq",
                    "left": { "op": "field", "field_id": "id", "semantic_type": "string" },
                    "right": { "op": "literal", "value": { "kind": "string", "value": "A" } }
                },
                "input": inner
            });
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&unqualified_post_field.to_string(), &pair),
                Err(IrV2Error::InvalidShape(_))
            ));

            assert_eq!(gateway.call_count(), 0);
        }

        #[test]
        fn rejects_bad_boolean_arity_unratified_stats_and_malformed_literals() {
            let pair = checked_purchase_pair();
            let gateway = GuardedProviderGateway::new();

            let bad_local_not = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Left,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: JoinOperand::Filter {
                        input: Box::new(JoinOperand::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "Order".to_owned(),
                                schema_digest: None,
                            },
                        }),
                        predicate: Expr::Boolean {
                            bool_op: BooleanOp::Not,
                            args: vec![],
                        },
                    },
                    right: JoinOperand::Filter {
                        input: Box::new(JoinOperand::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "Customer".to_owned(),
                                schema_digest: None,
                            },
                        }),
                        predicate: Expr::Compare {
                            cmp: CompareOp::Eq,
                            left: Box::new(Expr::Field {
                                field_id: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            }),
                            right: Box::new(Expr::Literal {
                                value: LiteralValue::String("us-west".to_owned()),
                            }),
                        },
                    },
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                }),
            };
            assert!(matches!(
                query_ir_v2_digest_hex(&bad_local_not),
                Err(IrV2Error::InvalidBooleanArity { op: "not", .. })
            ));

            let mut unratified_stat = base_purchase_v2_value(&pair);
            let inner = unratified_stat["root"].clone();
            unratified_stat["root"] = json!({
                "op": "group",
                "keys": [],
                "measures": [{ "alias": "corr", "op": "CORRELATION", "semanticType": "binary64_finite" }],
                "input": inner
            });
            assert!(matches!(
                gateway.decode_v2_and_touch_provider(&unratified_stat.to_string(), &pair),
                Err(IrV2Error::Profile(_))
            ));

            let mut nan_v2 = composite_outer_v2_plan(&pair);
            nan_v2
                .parameters
                .insert("bad".to_owned(), LiteralValue::Binary64Finite(f64::NAN));
            assert_eq!(
                query_ir_v2_digest_hex(&nan_v2),
                Err(IrV2Error::NonFiniteLiteral)
            );

            let mut bad_rat_v2 = composite_outer_v2_plan(&pair);
            bad_rat_v2.parameters.insert(
                "bad".to_owned(),
                LiteralValue::ExactRational("1/0".to_owned()),
            );
            assert!(matches!(
                query_ir_v2_digest_hex(&bad_rat_v2),
                Err(IrV2Error::InvalidExactLiteral { .. })
            ));

            assert_eq!(gateway.call_count(), 0);
        }

        #[test]
        fn rejects_wide_expression_exceeding_max_expr_nodes() {
            let pair = checked_purchase_pair();
            let tight_limits = IrV2Limits {
                max_expr_nodes: 10,
                ..IrV2Limits::DEFAULT
            };
            let wide_args: Vec<Value> = (0..6)
                .map(|i| {
                    json!({
                        "op": "compare",
                        "cmp": "eq",
                        "left": { "op": "join_field", "side": "left", "field_id": format!("f_{i}"), "semantic_type": "string" },
                        "right": { "op": "literal", "value": { "kind": "string", "value": "v" } }
                    })
                })
                .collect();
            let mut wide_expr = base_purchase_v2_value(&pair);
            let inner = wide_expr["root"].clone();
            wide_expr["root"] = json!({
                "op": "filter",
                "predicate": { "op": "boolean", "bool_op": "and", "args": wide_args },
                "input": inner
            });
            assert!(matches!(
                decode_query_ir_v2_json_with_limits(&wide_expr.to_string(), &tight_limits),
                Err(IrV2Error::LimitExceeded {
                    limit: "maxExprNodes",
                    ..
                })
            ));
        }

        #[test]
        fn in_memory_over_deep_limit_chain_returns_limit_exceeded_without_cloning_overflow() {
            // Oracle: CR-8 (`ir_v2.rs`): `query_ir_v2_digest_hex*` must enforce `max_node_depth`
            // before cloning or normalizing the AST so a deep in-memory `Limit` chain returns
            // `LimitExceeded` rather than overflowing the stack in recursive `Clone`.
            let pair = checked_purchase_pair();
            let companion_digest = pair.companion_digest().to_owned();

            let handle = std::thread::Builder::new()
                .name("cr8-deep-limit-chain".to_owned())
                .stack_size(512 * 1024)
                .spawn(move || {
                    let mut root = QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Left,
                        relationship: "purchase".to_owned(),
                        direction: JoinDirection::Forward,
                        left: JoinOperand::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "Order".to_owned(),
                                schema_digest: None,
                            },
                        },
                        right: JoinOperand::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "Customer".to_owned(),
                                schema_digest: None,
                            },
                        },
                        equality_pairs: vec![JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        }],
                    });

                    // Build iteratively so construction never recurses.
                    for _ in 0..20_000usize {
                        root = QueryNodeV2::Limit {
                            input: Box::new(root),
                            count: 10,
                        };
                    }

                    let ir = QueryIrV2 {
                        version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                        companion_digest,
                        numeric_profile: EXACT_PROFILE_ID.to_owned(),
                        execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                        parameters: BTreeMap::new(),
                        root,
                    };

                    let default_res = query_ir_v2_digest_hex(&ir);
                    let tight_limits = IrV2Limits {
                        max_node_depth: 4,
                        ..IrV2Limits::DEFAULT
                    };
                    let tight_res = query_ir_v2_digest_hex_with_limits(&ir, &tight_limits);

                    // Dismantle iteratively so `Drop` never recurses across 20,000 frames.
                    let mut cursor = ir.root;
                    while let QueryNodeV2::Limit { input, .. } = cursor {
                        cursor = *input;
                    }
                    drop(cursor);

                    assert!(matches!(
                        default_res,
                        Err(IrV2Error::LimitExceeded {
                            limit: "maxNodeDepth",
                            observed: 65,
                            max: 64,
                            ..
                        })
                    ));
                    assert!(matches!(
                        tight_res,
                        Err(IrV2Error::LimitExceeded {
                            limit: "maxNodeDepth",
                            observed: 5,
                            max: 4,
                            ..
                        })
                    ));
                })
                .expect("spawn bounded-stack worker thread");

            handle
                .join()
                .expect("over-deep limit chain must return LimitExceeded without stack overflow");
        }

        #[test]
        fn rejects_reverse_direction_for_inner_and_left_joins_while_allowing_reverse_anti() {
            // Oracle: RFC-11 §J03 (`docs/adr/rfc-11-wesley-joins.md:107`):
            // inner and left joins follow forward direction; only anti-joins may reverse.
            let pair = checked_purchase_pair();
            let gateway = GuardedProviderGateway::new();

            for (json_kind, kind) in [("inner", JoinKind::Inner), ("left", JoinKind::Left)] {
                let expected = Err(IrV2Error::ReverseDirectionNotAllowed {
                    relationship: "purchase".to_owned(),
                    kind,
                    direction: JoinDirection::Reverse,
                });

                let mut doc = base_purchase_v2_value(&pair);
                doc["root"]["kind"] = json!(json_kind);
                doc["root"]["direction"] = json!("reverse");

                assert_eq!(
                    gateway.decode_v2_and_touch_provider(&doc.to_string(), &pair),
                    expected,
                    "reverse {json_kind} join JSON must be rejected with ReverseDirectionNotAllowed"
                );

                let mut in_memory = composite_outer_v2_plan(&pair);
                let join = join_node_mut(&mut in_memory.root);
                join.kind = kind;
                join.direction = JoinDirection::Reverse;

                assert_eq!(
                    validate_ir_v2(&in_memory),
                    expected.clone().map(|_: String| ()),
                    "reverse {kind:?} join in-memory validation must fail"
                );
                assert_eq!(
                    query_ir_v2_digest_hex(&in_memory),
                    expected,
                    "reverse {kind:?} join digesting must fail"
                );
            }

            assert_eq!(gateway.call_count(), 0);

            for (json_kind, expected_kind, json_dir, expected_dir) in [
                ("inner", JoinKind::Inner, "forward", JoinDirection::Forward),
                ("left", JoinKind::Left, "forward", JoinDirection::Forward),
                ("anti", JoinKind::Anti, "forward", JoinDirection::Forward),
                ("anti", JoinKind::Anti, "reverse", JoinDirection::Reverse),
            ] {
                let mut doc = base_purchase_v2_value(&pair);
                doc["root"]["kind"] = json!(json_kind);
                doc["root"]["direction"] = json!(json_dir);
                let decoded = decode_query_ir_v2_for_catalog_pair(&doc.to_string(), &pair)
                    .unwrap_or_else(|err| {
                        panic!("legal ({json_kind}, {json_dir}) join must decode: {err}")
                    });
                assert_eq!(decoded.join_node().kind, expected_kind);
                assert_eq!(decoded.join_node().direction, expected_dir);
                assert!(validate_ir_v2(&decoded).is_ok());
                assert!(query_ir_v2_digest_hex(&decoded).is_ok());
            }
        }

        #[test]
        fn fuzz_and_stress_invalid_versions_duplicate_keys_excessive_nesting_and_empty_equality_lists()
         {
            // Replay seed: 0x5601_0003_2026_1229.
            const SEED: u64 = 0x5601_0003_2026_1229;
            let mut rng = SplitMix64::new(SEED);
            let pair = checked_purchase_pair();
            let gateway = GuardedProviderGateway::new();
            let limits = IrV2Limits {
                max_bytes: 32_768,
                max_json_depth: 24,
                max_node_depth: 12,
                max_expr_depth: 12,
                max_expr_nodes: 64,
                max_equality_pairs: 8,
                max_parameters: 16,
                max_fields: 16,
                max_identifier_bytes: 64,
            };

            let mut counts = [0usize; 5];

            for iter in 0..200usize {
                match iter % 5 {
                    0 => {
                        let bad_ver = match rng.next_usize(4) {
                            0 => format!("data-query-ir/v{}", 3 + rng.next_usize(996)),
                            1 => DATA_QUERY_IR_VERSION.to_owned(),
                            2 => String::new(),
                            _ => format!("data-query-ir/v2-beta-{}", rng.next_usize(999)),
                        };
                        let mut doc = base_purchase_v2_value(&pair);
                        doc["version"] = json!(bad_ver);
                        let raw = doc.to_string();
                        assert!(matches!(
                            decode_query_ir_v2_json_with_limits(&raw, &limits),
                            Err(IrV2Error::UnsupportedVersion { .. })
                        ));
                        assert!(gateway.decode_v2_and_touch_provider(&raw, &pair).is_err());
                        counts[0] += 1;
                    }
                    1 => {
                        let raw = duplicate_key_v2_json(&pair, rng.next_usize(4));
                        assert!(matches!(
                            decode_query_ir_v2_json_with_limits(&raw, &limits),
                            Err(IrV2Error::Canon(_))
                        ));
                        assert!(gateway.decode_v2_and_touch_provider(&raw, &pair).is_err());
                        counts[1] += 1;
                    }
                    2 => {
                        let (raw, expected) =
                            build_excessive_nesting_case(&pair, &limits, &mut rng);
                        assert!(matches!(
                            decode_query_ir_v2_json_with_limits(&raw, &limits),
                            Err(IrV2Error::LimitExceeded { limit, .. })
                                if expected.is_none_or(|exp| exp == limit)
                        ));
                        counts[2] += 1;
                    }
                    3 => {
                        let mut doc = base_purchase_v2_value(&pair);
                        if rng.next_usize(2) == 0 {
                            doc["root"]["equalityPairs"] = json!([]);
                            assert_eq!(
                                decode_query_ir_v2_json_with_limits(&doc.to_string(), &limits),
                                Err(IrV2Error::EmptyEqualityPairs)
                            );
                        } else {
                            let n = limits.max_equality_pairs + 1 + rng.next_usize(4);
                            doc["root"]["equalityPairs"] = Value::Array(
                                (0..n)
                                    .map(|i| json!({ "leftField": format!("l_{i}"), "rightField": format!("r_{i}") }))
                                    .collect(),
                            );
                            assert!(matches!(
                                decode_query_ir_v2_json_with_limits(&doc.to_string(), &limits),
                                Err(IrV2Error::LimitExceeded {
                                    limit: "maxEqualityPairs",
                                    ..
                                })
                            ));
                        }
                        counts[3] += 1;
                    }
                    _ => {
                        let raw = build_random_valid_v2_plan(&pair, &mut rng);
                        let decoded = decode_query_ir_v2_json_with_limits(&raw, &limits)
                            .unwrap_or_else(|err| panic!("seed={SEED:#x} iter={iter}: {err}"));
                        let d1 = query_ir_v2_digest_hex(&decoded).expect("d1");
                        let reencoded = serde_json::to_string(&decoded).expect("reencode");
                        let decoded2 = decode_query_ir_v2_json_with_limits(&reencoded, &limits)
                            .expect("roundtrip");
                        assert_eq!(d1, query_ir_v2_digest_hex(&decoded2).expect("d2"));
                        counts[4] += 1;
                    }
                }
            }

            assert!(counts.iter().all(|&c| c >= 35), "counts={counts:?}");
            assert_eq!(gateway.call_count(), 0);
        }
    }
}
