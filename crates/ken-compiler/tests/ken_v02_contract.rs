//! Contract tests for `V02` (`RFC-11` §J03, §J05–J06; `ADR-0002`): static
//! relationship type-checking, ordered composite key & scoped identity domain
//! matching, direction/grain/measure-law enforcement, and zero-scan admission.
//!
//! Structured into `ken_v02_contract::golden` and `ken_v02_contract::boundary`
//! so `cargo test --test ken_v02_contract`, `cargo test ken_v02_contract::golden`,
//! and `cargo test ken_v02_contract::boundary` run the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_v02_contract {
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        AggregateOp, AuthorizedJoin, CompareOp, DATA_QUERY_IR_V2_VERSION, ERR_NON_ADDITIVE_SUM,
        Expr, ExprV2, GroupKeyV2, IrV2Error, IrV2Limits, JOIN_EXECUTION_PROFILE_V2,
        JoinAuthorizationPolicy, JoinDirection, JoinEqualityPair, JoinInputSubject, JoinKind,
        JoinNode, JoinOperand, JoinSide, JoinStaticAdmissionOutcome, JoinTypeCheckContext,
        JoinTypeCheckError, Layer, LiteralValue, MeasureLaw, MeasureV2, ObligationStatus,
        ProjectedFieldV2, QueryIrV2, QueryNodeV2, RelationRef, SemanticType, TypeCheckError,
        TypedJoinPlan, admit_join_static, admit_join_static_json,
        decode_query_ir_v2_for_catalog_pair, enter_coverage_analysis_if_typed,
        execution_gate_status, run_join_if_admitted, typecheck_query_ir_v2,
    };
    use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};
    use serde_json::{Value, json};

    const SINGLE_KEY_BASE_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const SINGLE_KEY_COMPANION_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const V2_PURCHASE_LOCAL_FILTER_JSON: &str =
        include_str!("../../../vectors/query_ir_v2_purchase_join.json");
    const V2_PURCHASE_POST_FILTER_JSON: &str =
        include_str!("../../../vectors/query_ir_v2_purchase_join_post_filter.json");

    const MULTITENANT_BASE_JSON: &str =
        include_str!("../../../fixtures/joins/j03_multitenant_catalog_base_v2.json");
    const MULTITENANT_COMPANION_JSON: &str =
        include_str!("../../../fixtures/joins/j03_multitenant_catalog_companion_v1.json");
    const J03_CASES_JSON: &str =
        include_str!("../../../fixtures/joins/j03_relationship_typecheck_cases.json");

    const CUT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CUT_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn single_key_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(SINGLE_KEY_BASE_JSON, SINGLE_KEY_COMPANION_JSON)
            .expect("single-key customer/order catalog pair must validate")
    }

    fn multitenant_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(MULTITENANT_BASE_JSON, MULTITENANT_COMPANION_JSON)
            .expect("multitenant J03 catalog pair must validate")
    }

    fn same_subject(namespace: &str, cut: &str) -> JoinInputSubject {
        JoinInputSubject {
            provider_kind: "parley-vous".to_owned(),
            namespace: namespace.to_owned(),
            native_cut_digest: cut.to_owned(),
            resolver_version: "ken.resolver/v1".to_owned(),
        }
    }

    /// Counting substitute at BOTH trust boundaries:
    /// 1. Coverage analysis entry (must be 0 on refused plans, 1 on typed plans).
    /// 2. Provider scan execution (must ALWAYS be 0 in V02 because typed joins
    ///    remain blocked until V03 discharges input obligations).
    struct CountingJoinGate {
        coverage_entries: Cell<usize>,
        provider_scans: Cell<usize>,
    }

    impl CountingJoinGate {
        const fn new() -> Self {
            Self {
                coverage_entries: Cell::new(0),
                provider_scans: Cell::new(0),
            }
        }

        fn coverage_entries(&self) -> usize {
            self.coverage_entries.get()
        }

        fn provider_scans(&self) -> usize {
            self.provider_scans.get()
        }

        fn admit_and_probe(
            &self,
            ir: &QueryIrV2,
            ctx: &JoinTypeCheckContext<'_>,
        ) -> JoinStaticAdmissionOutcome {
            let outcome = admit_join_static(ir, ctx);
            let _ = enter_coverage_analysis_if_typed(&outcome, |plan| {
                self.coverage_entries.set(self.coverage_entries.get() + 1);
                plan.query_ir_digest.clone()
            });
            let _ = run_join_if_admitted(&outcome, |_| {
                self.provider_scans.set(self.provider_scans.get() + 1);
            });
            outcome
        }

        fn admit_json_and_probe(
            &self,
            raw_json: &str,
            ctx: &JoinTypeCheckContext<'_>,
        ) -> JoinStaticAdmissionOutcome {
            let outcome = admit_join_static_json(raw_json, ctx);
            let _ = enter_coverage_analysis_if_typed(&outcome, |plan| {
                self.coverage_entries.set(self.coverage_entries.get() + 1);
                plan.query_ir_digest.clone()
            });
            let _ = run_join_if_admitted(&outcome, |_| {
                self.provider_scans.set(self.provider_scans.get() + 1);
            });
            outcome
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

    fn scan(name: &str) -> JoinOperand {
        JoinOperand::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: name.to_owned(),
                schema_digest: None,
            },
        }
    }

    fn wrap_v2(pair: &CheckedCatalogPair, root: QueryNodeV2) -> QueryIrV2 {
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: pair.companion_digest().to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            parameters: BTreeMap::new(),
            root,
        }
    }

    fn forward_single_purchase_ir(pair: &CheckedCatalogPair, kind: JoinKind) -> QueryIrV2 {
        wrap_v2(
            pair,
            QueryNodeV2::Join(JoinNode {
                kind,
                relationship: "purchase".to_owned(),
                direction: JoinDirection::Forward,
                left: scan("Order"),
                right: scan("Customer"),
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "buyer".to_owned(),
                    right_field: "id".to_owned(),
                }],
            }),
        )
    }

    fn reverse_single_purchase_ir(pair: &CheckedCatalogPair, kind: JoinKind) -> QueryIrV2 {
        wrap_v2(
            pair,
            QueryNodeV2::Join(JoinNode {
                kind,
                relationship: "purchase".to_owned(),
                direction: JoinDirection::Reverse,
                left: scan("Customer"),
                right: scan("Order"),
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "id".to_owned(),
                    right_field: "buyer".to_owned(),
                }],
            }),
        )
    }

    fn multitenant_forward_join_node(kind: JoinKind) -> JoinNode {
        JoinNode {
            kind,
            relationship: "tenant_purchase".to_owned(),
            direction: JoinDirection::Forward,
            left: scan("Order"),
            right: scan("Customer"),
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
        }
    }

    fn parse_policy(entries: &[Value]) -> JoinAuthorizationPolicy {
        let mut policy = JoinAuthorizationPolicy::deny_all();
        for entry in entries {
            let auth: AuthorizedJoin =
                serde_json::from_value(entry.clone()).expect("fixture authorized entry parses");
            policy.allowed.insert(auth);
        }
        policy
    }

    fn refusal_tag(err: &JoinTypeCheckError) -> &'static str {
        match err {
            JoinTypeCheckError::ReverseDirectionNotAllowed { .. } => {
                "reverse_direction_not_allowed"
            }
            JoinTypeCheckError::MissingJoinKeyComponents { .. } => "missing_join_key_components",
            JoinTypeCheckError::JoinKeyOrderMismatch { .. } => "join_key_order_mismatch",
            JoinTypeCheckError::IdentityDomainMismatch { .. } => "identity_domain_mismatch",
            JoinTypeCheckError::CrossProviderJoin { .. } => "cross_provider_join",
            JoinTypeCheckError::FloatingJoinKey { .. } => "floating_join_key",
            JoinTypeCheckError::RightSideMeasureRollupForbidden { .. } => {
                "right_side_measure_rollup_forbidden"
            }
            _ => "other",
        }
    }

    fn assert_typed_blocked_plan(plan: &TypedJoinPlan) {
        assert!(
            plan.is_execution_blocked(),
            "safe intermediate state: typed join must remain blocked until V03 discharges obligations"
        );
        assert!(
            !plan.pending_obligations.is_empty(),
            "typed join must emit pending coverage obligations"
        );
        assert!(
            plan.pending_obligations
                .iter()
                .all(|o| o.status == ObligationStatus::RequiresEvidence),
            "all pending obligations must have RequiresEvidence status before V03"
        );
    }

    mod golden {
        use super::*;

        #[test]
        fn order_buyer_to_customer_id_admits_forward_shape_and_stays_blocked_for_execution() {
            let pair = single_key_pair();
            let subject = same_subject("storeA", CUT_A);
            let policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward)
                    .with_allowed("purchase", JoinKind::Left, JoinDirection::Forward)
                    .with_allowed("purchase", JoinKind::Anti, JoinDirection::Forward);
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);

            for kind in [JoinKind::Inner, JoinKind::Left, JoinKind::Anti] {
                let gate = CountingJoinGate::new();
                let ir = forward_single_purchase_ir(&pair, kind);
                let outcome = gate.admit_and_probe(&ir, &ctx);

                assert_eq!(gate.coverage_entries(), 1);
                assert_eq!(gate.provider_scans(), 0);
                assert_eq!(
                    execution_gate_status(&outcome),
                    ObligationStatus::RequiresEvidence
                );

                let JoinStaticAdmissionOutcome::ReadyForCoverage(plan) = outcome else {
                    panic!("forward {kind:?} Order.buyer -> Customer.id must admit to coverage");
                };
                assert_typed_blocked_plan(&plan);
                assert_eq!(plan.relationship, "purchase");
                assert_eq!(plan.kind, kind);
                assert_eq!(plan.direction, JoinDirection::Forward);
                assert_eq!(plan.left_relation, "Order");
                assert_eq!(plan.right_relation, "Customer");
                assert_eq!(plan.left_grain, vec!["id".to_owned()]);
                assert_eq!(plan.right_grain, vec!["id".to_owned()]);
                assert_eq!(plan.resolved_key_pairs.len(), 1);
                let key = &plan.resolved_key_pairs[0];
                assert_eq!(key.left_field, "buyer");
                assert_eq!(key.right_field, "id");
                assert_eq!(key.physical_type, "String");
                assert_eq!(key.semantic_type, SemanticType::String);
                assert_eq!(key.quantity_kind, "CustomerId");
                assert_eq!(key.identity_domain, "storeA.customer/v1");
                assert!(key.left_nullable);
                assert!(!key.right_nullable);
            }

            // Frozen V01 local-filter and post-join-filter fixtures both type-check cleanly.
            for (name, raw, expected_right_local, expected_post) in [
                ("local_filter", V2_PURCHASE_LOCAL_FILTER_JSON, 1usize, false),
                ("post_filter", V2_PURCHASE_POST_FILTER_JSON, 0usize, true),
            ] {
                let gate = CountingJoinGate::new();
                let ir = decode_query_ir_v2_for_catalog_pair(raw, &pair)
                    .expect("frozen V01 fixture decodes");
                let outcome = gate.admit_and_probe(&ir, &ctx);
                assert_eq!(gate.coverage_entries(), 1, "{name} must reach coverage");
                assert_eq!(gate.provider_scans(), 0, "{name} must perform zero scans");
                let JoinStaticAdmissionOutcome::ReadyForCoverage(plan) = outcome else {
                    panic!("{name} must be statically well-typed");
                };
                assert_eq!(plan.left_local_filter_count, 1);
                assert_eq!(plan.right_local_filter_count, expected_right_local);
                assert_eq!(plan.has_post_join_filter, expected_post);
            }
        }

        #[test]
        fn reverse_anti_resolves_inverse_mapping_without_granting_reverse_inner_or_left() {
            let pair = single_key_pair();
            let subject = same_subject("storeA", CUT_A);

            // Even if an execution policy grants reverse anti AND mistakenly lists
            // reverse inner / reverse left, only reverse anti is statically lawful.
            let permissive_policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse)
                    .with_allowed("purchase", JoinKind::Inner, JoinDirection::Reverse)
                    .with_allowed("purchase", JoinKind::Left, JoinDirection::Reverse);
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &permissive_policy);

            let anti_gate = CountingJoinGate::new();
            let anti_ir = reverse_single_purchase_ir(&pair, JoinKind::Anti);
            let anti_outcome = anti_gate.admit_and_probe(&anti_ir, &ctx);
            assert_eq!(anti_gate.coverage_entries(), 1);
            assert_eq!(anti_gate.provider_scans(), 0);

            let JoinStaticAdmissionOutcome::ReadyForCoverage(plan) = anti_outcome else {
                panic!("reverse anti Customer.id -> Order.buyer must admit to coverage");
            };
            assert_typed_blocked_plan(&plan);
            assert_eq!(plan.kind, JoinKind::Anti);
            assert_eq!(plan.direction, JoinDirection::Reverse);
            assert_eq!(plan.left_relation, "Customer");
            assert_eq!(plan.right_relation, "Order");
            assert_eq!(plan.left_grain, vec!["id".to_owned()]);
            assert_eq!(plan.right_grain, vec!["id".to_owned()]);
            assert_eq!(plan.resolved_key_pairs.len(), 1);
            let key = &plan.resolved_key_pairs[0];
            assert_eq!(key.left_field, "id");
            assert_eq!(key.right_field, "buyer");
            assert_eq!(key.identity_domain, "storeA.customer/v1");
            assert!(!key.left_nullable);
            assert!(key.right_nullable);

            // Reverse inner and reverse left must ALWAYS be refused with zero scans.
            for disallowed in [JoinKind::Inner, JoinKind::Left] {
                let gate = CountingJoinGate::new();
                let ir = reverse_single_purchase_ir(&pair, disallowed);
                let outcome = gate.admit_and_probe(&ir, &ctx);
                assert_eq!(gate.coverage_entries(), 0);
                assert_eq!(gate.provider_scans(), 0);
                assert_eq!(execution_gate_status(&outcome), ObligationStatus::Rejected);
                assert!(
                    matches!(
                        outcome,
                        JoinStaticAdmissionOutcome::Refused {
                            error: JoinTypeCheckError::ReverseDirectionNotAllowed {
                                kind,
                                direction: JoinDirection::Reverse,
                                ..
                            },
                            ..
                        } if kind == disallowed
                    ),
                    "reverse {disallowed:?} must be refused as ReverseDirectionNotAllowed, got {outcome:?}"
                );
            }
        }

        #[test]
        fn multitenant_composite_key_and_left_side_sum_admit_to_coverage() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);

            let forward_sum = wrap_v2(
                &pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    keys: vec![GroupKeyV2 {
                        alias: "buyer_region".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![
                        MeasureV2 {
                            alias: "total_cents".to_owned(),
                            op: AggregateOp::Sum,
                            expr: Some(ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactInt,
                        },
                        MeasureV2 {
                            alias: "order_count".to_owned(),
                            op: AggregateOp::Count,
                            expr: None,
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                },
            );
            let plan = typecheck_query_ir_v2(&forward_sum, &ctx)
                .expect("forward composite join with left-side SUM(cents) must type-check");
            assert_eq!(plan.resolved_key_pairs.len(), 2);
            assert_eq!(plan.resolved_key_pairs[0].left_field, "tenant_id");
            assert_eq!(plan.resolved_key_pairs[0].right_field, "tenant_id");
            assert_eq!(
                plan.resolved_key_pairs[0].identity_domain,
                "tenantA.scope/v1"
            );
            assert_eq!(plan.resolved_key_pairs[1].left_field, "buyer");
            assert_eq!(plan.resolved_key_pairs[1].right_field, "id");
            assert_eq!(
                plan.resolved_key_pairs[1].identity_domain,
                "tenantA.customer/v1"
            );
        }

        #[test]
        fn reverse_anti_allows_summing_left_customer_balance_without_fan_out() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Anti,
                JoinDirection::Reverse,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);

            let reverse_anti_sum = wrap_v2(
                &pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(JoinNode {
                        kind: JoinKind::Anti,
                        relationship: "tenant_purchase".to_owned(),
                        direction: JoinDirection::Reverse,
                        left: scan("Customer"),
                        right: scan("Order"),
                        equality_pairs: vec![
                            JoinEqualityPair {
                                left_field: "tenant_id".to_owned(),
                                right_field: "tenant_id".to_owned(),
                            },
                            JoinEqualityPair {
                                left_field: "id".to_owned(),
                                right_field: "buyer".to_owned(),
                            },
                        ],
                    })),
                    keys: vec![GroupKeyV2 {
                        alias: "customer_region".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "nonbuyer_balance".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "balance".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            let rev_plan = typecheck_query_ir_v2(&reverse_anti_sum, &ctx)
                .expect("reverse anti summing left Customer.balance must type-check");
            assert_eq!(rev_plan.left_relation, "Customer");
            assert_eq!(rev_plan.right_relation, "Order");
            assert_typed_blocked_plan(&rev_plan);
        }

        fn exact_integer_catalog_pair() -> CheckedCatalogPair {
            let int_field = |id: &str, kind: &str| {
                json!({
                    "id": id,
                    "physicalType": "Int64",
                    "semanticType": {
                        "quantityKind": kind,
                        "unit": "id",
                        "currency": null,
                        "temporalRole": null,
                        "law": "NON_ADDITIVE",
                        "additiveAcross": [],
                        "zeroDenominator": null
                    }
                })
            };
            let base = json!({
                "format": "wesley-data-catalog/v2",
                "semanticProfile": "ken.semantic/v1",
                "numericProfiles": ["bunny.exact/v1"],
                "lawIds": ["D01", "S01"],
                "relations": [
                    { "name": "Account", "layer": "silver", "grain": ["account_num"], "fields": [int_field("account_num", "AccountNum")] },
                    { "name": "LedgerEntry", "layer": "silver", "grain": ["entry_id"], "fields": [int_field("entry_id", "EntryId"), int_field("account_num", "AccountNum")] }
                ]
            });
            let base_cat = ken_catalog::load_catalog_v2_json(&base.to_string()).unwrap();
            let base_digest = ken_catalog::catalog_digest_hex(&base_cat).unwrap();
            let companion = json!({
                "format": "ken.evidence-catalog/v1",
                "baseCatalogDigest": base_digest,
                "relations": {
                    "Account": {
                        "privacyUnit": { "domain": "bankA.account/v1", "key": ["account_num"] },
                        "fields": { "account_num": { "nullable": false, "domain": "bankA.account/v1", "roles": ["pseudonymous"] } }
                    },
                    "LedgerEntry": {
                        "privacyUnit": { "domain": "bankA.account/v1", "key": ["account_num"] },
                        "fields": {
                            "entry_id": { "nullable": false, "domain": "bankA.entry/v1", "roles": ["pseudonymous"] },
                            "account_num": { "nullable": false, "domain": "bankA.account/v1", "roles": ["pseudonymous"] }
                        }
                    }
                },
                "relationships": {
                    "entry_account": {
                        "from": { "relation": "LedgerEntry", "key": ["account_num"] },
                        "to": { "relation": "Account", "key": ["account_num"] },
                        "cardinality": "MANY_TO_ONE",
                        "alignment": "SAME_CUT",
                        "roles": ["sensitive"]
                    }
                }
            });
            load_checked_catalog_pair_json(&base.to_string(), &companion.to_string()).unwrap()
        }

        #[test]
        fn exact_integer_join_keys_admit_to_coverage() {
            // Oracle: RFC-11 §J03 — initial profile compares UTF-8 strings by exact
            // bytes and exact integers by value.
            let pair = exact_integer_catalog_pair();
            let subject = same_subject("bankA", CUT_A);
            let policy = JoinAuthorizationPolicy::allow(
                "entry_account",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let ir = wrap_v2(
                &pair,
                QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Inner,
                    relationship: "entry_account".to_owned(),
                    direction: JoinDirection::Forward,
                    left: scan("LedgerEntry"),
                    right: scan("Account"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "account_num".to_owned(),
                        right_field: "account_num".to_owned(),
                    }],
                }),
            );
            let plan = typecheck_query_ir_v2(&ir, &ctx).expect("Int64 key pair must admit");
            assert_eq!(plan.resolved_key_pairs[0].physical_type, "Int64");
            assert_eq!(
                plan.resolved_key_pairs[0].semantic_type,
                SemanticType::ExactInt
            );
        }

        #[test]
        fn j03_fixture_matrix_matches_expected_outcomes_and_zero_provider_scans() {
            let single = single_key_pair();
            let multi = multitenant_pair();
            let doc: Value =
                serde_json::from_str(J03_CASES_JSON).expect("J03 cases fixture parses");
            let cases = doc["cases"].as_array().expect("cases array");
            assert!(
                cases.len() >= 10,
                "fixture matrix must cover golden and boundary cases"
            );

            for case in cases {
                let id = case["id"].as_str().expect("case id");
                let pair = match case["catalog"].as_str().expect("catalog selector") {
                    "singleKey" => &single,
                    "multitenant" => &multi,
                    other => panic!("unexpected catalog selector {other:?}"),
                };
                let left_subject: JoinInputSubject =
                    serde_json::from_value(case["leftSubject"].clone()).expect("leftSubject");
                let right_subject: JoinInputSubject =
                    serde_json::from_value(case["rightSubject"].clone()).expect("rightSubject");
                let policy = parse_policy(case["authorized"].as_array().expect("authorized"));
                let ctx = JoinTypeCheckContext::new(pair, &left_subject, &right_subject, &policy);
                let raw_ir = serde_json::to_string(&case["ir"]).expect("serialize case IR");

                let gate = CountingJoinGate::new();
                let outcome = gate.admit_json_and_probe(&raw_ir, &ctx);

                let expected_cov =
                    usize::try_from(case["expectedCoverageCalls"].as_u64().unwrap()).unwrap();
                let expected_scans =
                    usize::try_from(case["expectedProviderScans"].as_u64().unwrap()).unwrap();
                assert_eq!(
                    gate.coverage_entries(),
                    expected_cov,
                    "case {id} coverage calls"
                );
                assert_eq!(
                    gate.provider_scans(),
                    expected_scans,
                    "case {id} provider scans"
                );

                match case["expectedOutcome"].as_str().expect("expectedOutcome") {
                    "ready_for_coverage" => {
                        assert_eq!(
                            execution_gate_status(&outcome),
                            ObligationStatus::RequiresEvidence,
                            "case {id} execution gate"
                        );
                        let JoinStaticAdmissionOutcome::ReadyForCoverage(plan) = outcome else {
                            panic!("case {id} expected ReadyForCoverage, got {outcome:?}");
                        };
                        assert_typed_blocked_plan(&plan);
                    }
                    "refused" => {
                        assert_eq!(
                            execution_gate_status(&outcome),
                            ObligationStatus::Rejected,
                            "case {id} execution gate"
                        );
                        let expected_refusal =
                            case["expectedRefusal"].as_str().expect("expectedRefusal");
                        let JoinStaticAdmissionOutcome::Refused {
                            error, obligations, ..
                        } = outcome
                        else {
                            panic!("case {id} expected Refused, got {outcome:?}");
                        };
                        assert_eq!(
                            refusal_tag(&error),
                            expected_refusal,
                            "case {id} refusal mismatch: {error:?}"
                        );
                        assert!(
                            obligations
                                .iter()
                                .all(|o| o.status == ObligationStatus::Rejected),
                            "case {id} refusal obligations must be Rejected"
                        );
                    }
                    other => panic!("unexpected expectedOutcome {other:?}"),
                }
            }
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn missing_tenant_component_fails_before_any_scan() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Left,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let mut node = multitenant_forward_join_node(JoinKind::Left);
            node.equality_pairs = vec![JoinEqualityPair {
                left_field: "buyer".to_owned(),
                right_field: "id".to_owned(),
            }];
            let outcome = gate.admit_and_probe(&wrap_v2(&pair, QueryNodeV2::Join(node)), &ctx);

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
            assert!(matches!(
                outcome,
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::MissingJoinKeyComponents {
                        ref missing_pairs,
                        ..
                    },
                    ..
                } if missing_pairs == &vec![JoinEqualityPair {
                    left_field: "tenant_id".to_owned(),
                    right_field: "tenant_id".to_owned(),
                }]
            ));
        }

        #[test]
        fn flipped_pair_order_swapped_sides_and_swapped_operands_fail_before_any_scan() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            )
            .with_allowed("tenant_purchase", JoinKind::Anti, JoinDirection::Reverse);
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            // 1. Composite tuple order flipped: [(buyer, id), (tenant_id, tenant_id)].
            let mut flipped_order = multitenant_forward_join_node(JoinKind::Inner);
            flipped_order.equality_pairs.reverse();
            let out_order =
                gate.admit_and_probe(&wrap_v2(&pair, QueryNodeV2::Join(flipped_order)), &ctx);
            assert!(matches!(
                out_order,
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::JoinKeyOrderMismatch { .. },
                    ..
                }
            ));

            // 2. Single pair left/right swapped on reverse anti: [(tenant_id, tenant_id), (buyer, id)].
            let flipped_reverse = wrap_v2(
                &pair,
                QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
                    relationship: "tenant_purchase".to_owned(),
                    direction: JoinDirection::Reverse,
                    left: scan("Customer"),
                    right: scan("Order"),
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
                }),
            );
            let out_rev = gate.admit_and_probe(&flipped_reverse, &ctx);
            assert!(matches!(
                out_rev,
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::UnknownField {
                        side: JoinSide::Left,
                        ..
                    },
                    ..
                }
            ));

            // 3. Swapped operand relations on forward inner: Customer left, Order right.
            let swapped_operands = wrap_v2(
                &pair,
                QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Inner,
                    relationship: "tenant_purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: scan("Customer"),
                    right: scan("Order"),
                    equality_pairs: vec![
                        JoinEqualityPair {
                            left_field: "tenant_id".to_owned(),
                            right_field: "tenant_id".to_owned(),
                        },
                        JoinEqualityPair {
                            left_field: "id".to_owned(),
                            right_field: "buyer".to_owned(),
                        },
                    ],
                }),
            );
            let out_ops = gate.admit_and_probe(&swapped_operands, &ctx);
            assert!(matches!(
                out_ops,
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::EndpointRelationMismatch { .. },
                    ..
                }
            ));

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn changed_tenant_domain_with_identical_storage_types_fails_before_any_scan() {
            // Oracle: Issue #121 — "Change just the tenant component while retaining
            // storage types. Checking only physical types can mix unrelated identifiers."
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            // `Order.other_tenant_id` has identical physicalType ("String") and
            // quantityKind ("TenantId") as `Customer.tenant_id`, but domain "tenantB.scope/v1".
            let mut wrong_tenant_domain = multitenant_forward_join_node(JoinKind::Inner);
            wrong_tenant_domain.equality_pairs[0].left_field = "other_tenant_id".to_owned();
            let outcome = gate.admit_and_probe(
                &wrap_v2(&pair, QueryNodeV2::Join(wrong_tenant_domain)),
                &ctx,
            );
            assert!(matches!(
                outcome,
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::IdentityDomainMismatch {
                        pair_index: 0,
                        ref left_domain,
                        ref right_domain,
                        ..
                    },
                    ..
                } if left_domain == "tenantB.scope/v1" && right_domain == "tenantA.scope/v1"
            ));

            // Joining `Order.id` (domain tenantA.order/v1, String) with `Customer.id`
            // (domain tenantA.customer/v1, String) also fails before scanning.
            let mut mixed_ids = multitenant_forward_join_node(JoinKind::Inner);
            mixed_ids.equality_pairs[1].left_field = "id".to_owned();
            let out_mixed =
                gate.admit_and_probe(&wrap_v2(&pair, QueryNodeV2::Join(mixed_ids)), &ctx);
            assert!(matches!(
                out_mixed,
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::JoinKeyNominalTypeMismatch { .. }
                        | JoinTypeCheckError::IdentityDomainMismatch { .. },
                    ..
                }
            ));

            // Joining a field with a null identity domain (`Customer.region`) fails before scanning.
            let mut null_domain = multitenant_forward_join_node(JoinKind::Inner);
            null_domain.equality_pairs[1].right_field = "region".to_owned();
            let out_null =
                gate.admit_and_probe(&wrap_v2(&pair, QueryNodeV2::Join(null_domain)), &ctx);
            assert!(matches!(
                out_null,
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::JoinKeyNominalTypeMismatch { .. }
                        | JoinTypeCheckError::NullIdentityDomain { .. },
                    ..
                }
            ));

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn cross_provider_cross_namespace_and_misaligned_cut_fail_before_any_scan() {
            let pair = single_key_pair();
            let policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let ir = forward_single_purchase_ir(&pair, JoinKind::Left);
            let gate = CountingJoinGate::new();

            // 1. Cross-provider input.
            let left_sub = same_subject("storeA", CUT_A);
            let mut right_other_provider = left_sub.clone();
            right_other_provider.provider_kind = "external-sql".to_owned();
            let ctx_prov =
                JoinTypeCheckContext::new(&pair, &left_sub, &right_other_provider, &policy);
            assert!(matches!(
                gate.admit_and_probe(&ir, &ctx_prov),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::CrossProviderJoin { .. },
                    ..
                }
            ));

            // 2. Cross-namespace input.
            let right_other_ns = same_subject("storeB", CUT_A);
            let ctx_ns = JoinTypeCheckContext::new(&pair, &left_sub, &right_other_ns, &policy);
            assert!(matches!(
                gate.admit_and_probe(&ir, &ctx_ns),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::CrossNamespaceJoin { .. },
                    ..
                }
            ));

            // 3. Misaligned cut on SAME_CUT relationship.
            let right_other_cut = same_subject("storeA", CUT_B);
            let ctx_cut = JoinTypeCheckContext::new(&pair, &left_sub, &right_other_cut, &policy);
            assert!(matches!(
                gate.admit_and_probe(&ir, &ctx_cut),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::MisalignedJoinCut { .. },
                    ..
                }
            ));

            // 4. Mismatched resolver version.
            let mut right_other_res = left_sub.clone();
            right_other_res.resolver_version = "ken.resolver/v2".to_owned();
            let ctx_res = JoinTypeCheckContext::new(&pair, &left_sub, &right_other_res, &policy);
            assert!(matches!(
                gate.admit_and_probe(&ir, &ctx_res),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ResolverVersionMismatch { .. },
                    ..
                }
            ));

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn floating_join_key_fails_before_any_scan() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "score_link",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let mut ir = wrap_v2(
                &pair,
                QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Inner,
                    relationship: "score_link".to_owned(),
                    direction: JoinDirection::Forward,
                    left: scan("MetricOrder"),
                    right: scan("MetricCustomer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer_score".to_owned(),
                        right_field: "score_id".to_owned(),
                    }],
                }),
            );
            ir.numeric_profile = KEN_BINARY64_PROFILE_ID.to_owned();

            let outcome = gate.admit_and_probe(&ir, &ctx);
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
            assert!(matches!(
                outcome,
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::FloatingJoinKey {
                        ref physical_type,
                        ..
                    },
                    ..
                } if physical_type == "Float64"
            ));
        }

        #[test]
        fn repeated_customer_balance_sum_direct_fails_before_any_scan() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Left,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let direct_sum = wrap_v2(
                &pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Left,
                    ))),
                    keys: vec![GroupKeyV2 {
                        alias: "buyer_region".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "inflated_balance".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "balance".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&direct_sum, &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::RightSideMeasureRollupForbidden {
                        op: AggregateOp::Sum,
                        ref field_id,
                        ref relation,
                        ..
                    },
                    ..
                } if field_id == "balance" && relation == "Customer"
            ));
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn repeated_customer_balance_sum_via_project_alias_fails_before_any_scan() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let aliased_sum = wrap_v2(
                &pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Project {
                        input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                            JoinKind::Inner,
                        ))),
                        fields: vec![
                            ProjectedFieldV2 {
                                alias: "buyer_region".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "region".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedFieldV2 {
                                alias: "cust_balance".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "balance".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                    }),
                    keys: vec![GroupKeyV2 {
                        alias: "buyer_region".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "buyer_region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "sneaky_balance_sum".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: "cust_balance".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&aliased_sum, &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::RightSideMeasureRollupForbidden {
                        op: AggregateOp::Sum,
                        ref field_id,
                        ..
                    },
                    ..
                } if field_id == "balance"
            ));
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn preserves_rfc01_e042_diagnostics_on_left_side_non_additive_rollups() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let non_additive_left = wrap_v2(
                &pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    keys: vec![GroupKeyV2 {
                        alias: "buyer_region".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "bad_visitors".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "unique_visitors".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );

            let outcome = gate.admit_and_probe(&non_additive_left, &ctx);
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
            match outcome {
                JoinStaticAdmissionOutcome::Refused { error, reason, .. } => {
                    assert!(matches!(
                        error,
                        JoinTypeCheckError::TypeCheck(TypeCheckError::NonAdditiveSum {
                            ref field_id,
                            law: MeasureLaw::NonAdditive,
                            ..
                        }) if field_id == "unique_visitors"
                    ));
                    assert!(
                        reason.contains(ERR_NON_ADDITIVE_SUM),
                        "must preserve E042 code in refusal reason: {reason}"
                    );
                }
                JoinStaticAdmissionOutcome::ReadyForCoverage(_) => {
                    panic!("non-additive left SUM must fail with E042");
                }
            }
        }

        #[test]
        fn unauthorized_and_undeclared_relationships_fail_before_any_scan() {
            let pair = single_key_pair();
            let subject = same_subject("storeA", CUT_A);
            let gate = CountingJoinGate::new();

            // 1. Empty deny-by-default authorization policy refuses declared relationship.
            let empty_policy = JoinAuthorizationPolicy::deny_all();
            let ctx_empty = JoinTypeCheckContext::new(&pair, &subject, &subject, &empty_policy);
            assert!(matches!(
                gate.admit_and_probe(&forward_single_purchase_ir(&pair, JoinKind::Left), &ctx_empty),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::UnauthorizedRelationship {
                        ref relationship,
                        kind: JoinKind::Left,
                        direction: JoinDirection::Forward,
                    },
                    ..
                } if relationship == "purchase"
            ));

            // 2. Granting forward inner does NOT grant forward left or reverse anti.
            let inner_only =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
            let ctx_inner = JoinTypeCheckContext::new(&pair, &subject, &subject, &inner_only);
            assert!(matches!(
                gate.admit_and_probe(
                    &forward_single_purchase_ir(&pair, JoinKind::Left),
                    &ctx_inner
                ),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::UnauthorizedRelationship { .. },
                    ..
                }
            ));
            assert!(matches!(
                gate.admit_and_probe(
                    &reverse_single_purchase_ir(&pair, JoinKind::Anti),
                    &ctx_inner
                ),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::UnauthorizedRelationship { .. },
                    ..
                }
            ));

            // 3. Undeclared relationship refuses even if listed in policy.
            let ghost_policy = JoinAuthorizationPolicy::allow(
                "undeclared_link",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx_ghost = JoinTypeCheckContext::new(&pair, &subject, &subject, &ghost_policy);
            let mut ghost_ir = forward_single_purchase_ir(&pair, JoinKind::Inner);
            if let QueryNodeV2::Join(ref mut j) = ghost_ir.root {
                j.relationship = "undeclared_link".to_owned();
            }
            assert!(matches!(
                gate.admit_and_probe(&ghost_ir, &ctx_ghost),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::UnknownRelationship { ref relationship },
                    ..
                } if relationship == "undeclared_link"
            ));

            // 4. Companion digest mismatch refuses before scanning.
            let ok_policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let ctx_ok = JoinTypeCheckContext::new(&pair, &subject, &subject, &ok_policy);
            let mut stale_ir = forward_single_purchase_ir(&pair, JoinKind::Left);
            stale_ir.companion_digest = "0".repeat(64);
            assert!(matches!(
                gate.admit_and_probe(&stale_ir, &ctx_ok),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::IrV2(IrV2Error::CompanionDigestMismatch { .. }),
                    ..
                }
            ));

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn ambiguous_aliases_fail_before_any_scan() {
            let pair = single_key_pair();
            let subject = same_subject("storeA", CUT_A);
            let policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            for (left_alias, right_alias) in [("id", "id"), ("id", " id ")] {
                let ir = wrap_v2(
                    &pair,
                    QueryNodeV2::Project {
                        input: Box::new(forward_single_purchase_ir(&pair, JoinKind::Left).root),
                        fields: vec![
                            ProjectedFieldV2 {
                                alias: left_alias.to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedFieldV2 {
                                alias: right_alias.to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                        ],
                    },
                );
                assert!(matches!(
                    gate.admit_and_probe(&ir, &ctx),
                    JoinStaticAdmissionOutcome::Refused {
                        error: JoinTypeCheckError::AmbiguousAlias { .. },
                        ..
                    }
                ));
            }
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn anti_right_field_and_out_of_scope_references_fail_before_any_scan() {
            let pair = single_key_pair();
            let subject = same_subject("storeA", CUT_A);
            let policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward)
                    .with_allowed("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let anti_right_ref = wrap_v2(
                &pair,
                QueryNodeV2::Project {
                    input: Box::new(reverse_single_purchase_ir(&pair, JoinKind::Anti).root),
                    fields: vec![ProjectedFieldV2 {
                        alias: "leaked_order_id".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "id".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&anti_right_ref, &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::RightFieldUnavailableInAntiJoin { ref field_id },
                    ..
                } if field_id == "id"
            ));

            let out_of_scope_join_field = wrap_v2(
                &pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Project {
                        input: Box::new(forward_single_purchase_ir(&pair, JoinKind::Left).root),
                        fields: vec![ProjectedFieldV2 {
                            alias: "order_id".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "id".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    }),
                    predicate: ExprV2::IsNull {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        negated: true,
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&out_of_scope_join_field, &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::JoinFieldOutOfScope {
                        side: JoinSide::Right,
                        ref field_id,
                    },
                    ..
                } if field_id == "region"
            ));

            let unknown_alias = wrap_v2(
                &pair,
                QueryNodeV2::Filter {
                    input: Box::new(forward_single_purchase_ir(&pair, JoinKind::Left).root),
                    predicate: ExprV2::IsNull {
                        input: Box::new(ExprV2::AliasRef {
                            alias: "ghost_col".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        negated: false,
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&unknown_alias, &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::UnknownAlias { ref alias },
                    ..
                } if alias == "ghost_col"
            ));

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn invalid_subjects_schema_pin_mismatch_and_unsupported_key_types_fail_before_scan() {
            let pair = single_key_pair();
            let valid_subject = same_subject("storeA", CUT_A);
            let policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let ir = forward_single_purchase_ir(&pair, JoinKind::Left);
            let gate = CountingJoinGate::new();

            // 1. Malformed cut digest in input subject.
            let mut bad_cut_subject = valid_subject.clone();
            bad_cut_subject.native_cut_digest = "not-a-sha256".to_owned();
            let ctx_bad_cut =
                JoinTypeCheckContext::new(&pair, &bad_cut_subject, &valid_subject, &policy);
            assert!(matches!(
                gate.admit_and_probe(&ir, &ctx_bad_cut),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::InvalidInputSubject {
                        side: JoinSide::Left,
                        field: "nativeCutDigest",
                        ..
                    },
                    ..
                }
            ));

            // 2. Stale schemaDigest on scan operand.
            let mut stale_schema_ir = ir.clone();
            if let QueryNodeV2::Join(ref mut j) = stale_schema_ir.root {
                j.left = JoinOperand::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "Order".to_owned(),
                        schema_digest: Some("0".repeat(64)),
                    },
                };
            }
            let ctx_ok = JoinTypeCheckContext::new(&pair, &valid_subject, &valid_subject, &policy);
            assert!(matches!(
                gate.admit_and_probe(&stale_schema_ir, &ctx_ok),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::SchemaDigestMismatch {
                        side: JoinSide::Left,
                        ..
                    },
                    ..
                }
            ));

            // 3. Physical type mismatch (Int64 vs String) on equality pair.
            let mut phys_mismatch = ir;
            if let QueryNodeV2::Join(ref mut j) = phys_mismatch.root {
                j.equality_pairs[0].left_field = "cents".to_owned();
            }
            assert!(matches!(
                gate.admit_and_probe(&phys_mismatch, &ctx_ok),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::JoinKeyPhysicalTypeMismatch { .. },
                    ..
                }
            ));

            // 4. JoinInputSubject converts cleanly from EvidenceSubject.
            let ev_subject = ken_compiler::evidence::EvidenceSubject {
                provider_kind: "parley-vous".to_owned(),
                namespace: "storeA".to_owned(),
                native_cut_digest: CUT_A.to_owned(),
                resolver_version: "ken.resolver/v1".to_owned(),
                catalog_digest: pair.base_digest().to_owned(),
                evidence_catalog_digest: Some(pair.companion_digest().to_owned()),
                numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                numeric_profile_digest: "3".repeat(64),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                scope_digest: "4".repeat(64),
            };
            let converted = JoinInputSubject::from(&ev_subject);
            assert_eq!(converted, valid_subject);

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn implicit_casts_and_locale_folding_fail_before_any_scan() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let mut cast_node = multitenant_forward_join_node(JoinKind::Inner);
            cast_node.left = JoinOperand::Filter {
                input: Box::new(scan("Order")),
                predicate: Expr::Compare {
                    cmp: CompareOp::Gte,
                    left: Box::new(Expr::Field {
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::Binary64Finite,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::Binary64Finite(100.0),
                    }),
                },
            };
            assert!(matches!(
                gate.admit_and_probe(&wrap_v2(&pair, QueryNodeV2::Join(cast_node)), &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                    ..
                }
            ));

            let mut ilike_node = multitenant_forward_join_node(JoinKind::Inner);
            ilike_node.right = JoinOperand::Filter {
                input: Box::new(scan("Customer")),
                predicate: Expr::Like {
                    input: Box::new(Expr::Field {
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    pattern: "us-%".to_owned(),
                    case_insensitive: true,
                    negated: false,
                },
            };
            assert!(matches!(
                gate.admit_and_probe(&wrap_v2(&pair, QueryNodeV2::Join(ilike_node)), &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::LocaleFoldingNotSupported { .. },
                    ..
                }
            ));

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        #[test]
        fn range_joins_and_arbitrary_cross_side_predicates_fail_before_any_scan() {
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let range_join = wrap_v2(
                &pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    predicate: ExprV2::Compare {
                        cmp: CompareOp::Lt,
                        left: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        right: Box::new(ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "balance".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&range_join, &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::RangeJoinNotSupported { cmp: CompareOp::Lt },
                    ..
                }
            ));

            let arbitrary_pred = wrap_v2(
                &pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    predicate: ExprV2::Compare {
                        cmp: CompareOp::Eq,
                        left: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "tenant_id".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        right: Box::new(ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "tenant_id".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&arbitrary_pred, &ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ArbitraryJoinPredicateNotSupported { .. },
                    ..
                }
            ));

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        fn build_fuzz_case(
            category: usize,
            rng: &mut SplitMix64,
            pair: &CheckedCatalogPair,
            base_subject: &JoinInputSubject,
        ) -> (QueryIrV2, JoinInputSubject) {
            match category {
                0 => {
                    let mut node = multitenant_forward_join_node(JoinKind::Inner);
                    if rng.next_usize(2) == 0 {
                        node.equality_pairs.reverse();
                    } else {
                        node.equality_pairs.remove(0);
                    }
                    (wrap_v2(pair, QueryNodeV2::Join(node)), base_subject.clone())
                }
                1 => {
                    let mut right_sub = base_subject.clone();
                    match rng.next_usize(3) {
                        0 => right_sub.namespace = format!("tenant_{}", 1 + rng.next_usize(9)),
                        1 => right_sub.provider_kind = format!("prov_{}", rng.next_usize(5)),
                        _ => CUT_A.clone_into(&mut right_sub.native_cut_digest),
                    }
                    let ir = wrap_v2(
                        pair,
                        QueryNodeV2::Join(multitenant_forward_join_node(JoinKind::Left)),
                    );
                    (ir, right_sub)
                }
                2 => {
                    let alias = format!("col_{}", rng.next_usize(4));
                    let second = if rng.next_usize(2) == 0 {
                        alias.clone()
                    } else {
                        format!(" {alias} ")
                    };
                    let ir = wrap_v2(
                        pair,
                        QueryNodeV2::Project {
                            input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                                JoinKind::Inner,
                            ))),
                            fields: vec![
                                ProjectedFieldV2 {
                                    alias,
                                    expr: ExprV2::JoinField {
                                        side: JoinSide::Left,
                                        field_id: "id".to_owned(),
                                        semantic_type: SemanticType::String,
                                    },
                                    semantic_type: SemanticType::String,
                                },
                                ProjectedFieldV2 {
                                    alias: second,
                                    expr: ExprV2::JoinField {
                                        side: JoinSide::Right,
                                        field_id: "id".to_owned(),
                                        semantic_type: SemanticType::String,
                                    },
                                    semantic_type: SemanticType::String,
                                },
                            ],
                        },
                    );
                    (ir, base_subject.clone())
                }
                3 => {
                    let mut node = multitenant_forward_join_node(JoinKind::Inner);
                    if rng.next_usize(2) == 0 {
                        "other_tenant_id".clone_into(&mut node.equality_pairs[0].left_field);
                    } else {
                        "id".clone_into(&mut node.equality_pairs[1].left_field);
                    }
                    (wrap_v2(pair, QueryNodeV2::Join(node)), base_subject.clone())
                }
                _ => {
                    let kind = if rng.next_usize(2) == 0 {
                        JoinKind::Inner
                    } else {
                        JoinKind::Left
                    };
                    let ir = wrap_v2(
                        pair,
                        QueryNodeV2::Join(JoinNode {
                            kind,
                            relationship: "tenant_purchase".to_owned(),
                            direction: JoinDirection::Reverse,
                            left: scan("Customer"),
                            right: scan("Order"),
                            equality_pairs: vec![
                                JoinEqualityPair {
                                    left_field: "tenant_id".to_owned(),
                                    right_field: "tenant_id".to_owned(),
                                },
                                JoinEqualityPair {
                                    left_field: "id".to_owned(),
                                    right_field: "buyer".to_owned(),
                                },
                            ],
                        }),
                    );
                    (ir, base_subject.clone())
                }
            }
        }

        #[test]
        fn seeded_fuzz_permutations_of_tuple_order_tenant_scopes_aliases_and_domains_never_scan() {
            // Oracle: Issue #121 Test plan — permute tuple order, tenant scopes,
            // duplicate aliases and equal-looking names with distinct domains.
            const SEED: u64 = 0x5630_325F_4A30_3301;
            let mut rng = SplitMix64::new(SEED);
            let pair = multitenant_pair();
            let base_subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            )
            .with_allowed("tenant_purchase", JoinKind::Left, JoinDirection::Forward)
            .with_allowed("tenant_purchase", JoinKind::Anti, JoinDirection::Reverse);

            let gate = CountingJoinGate::new();
            let mut counts = [0usize; 5];

            for iteration in 0..200 {
                let category = rng.next_usize(5);
                counts[category] += 1;
                let (ir, right_subject) = build_fuzz_case(category, &mut rng, &pair, &base_subject);
                let ctx = JoinTypeCheckContext::new(&pair, &base_subject, &right_subject, &policy)
                    .with_limits(IrV2Limits::DEFAULT);
                let outcome = gate.admit_and_probe(&ir, &ctx);
                assert!(
                    matches!(outcome, JoinStaticAdmissionOutcome::Refused { .. }),
                    "seed={SEED:#x} iter={iteration} category={category} must be refused, got {outcome:?}"
                );
            }

            assert!(
                counts.iter().all(|&c| c > 0),
                "all 5 fuzz mutation categories must be exercised: {counts:?}"
            );
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }
    }
}
