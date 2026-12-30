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

    use ken_catalog::{
        CheckedCatalogPair, RelationshipAlignment, RelationshipCardinality,
        load_checked_catalog_pair_json,
    };
    use ken_compiler::{
        AggregateOp, AuthorizedJoin, BooleanOp, CompareOp, DATA_QUERY_IR_V2_VERSION,
        ERR_NON_ADDITIVE_SUM, Expr, ExprV2, GroupKeyV2, IrV2Error, IrV2Limits,
        JOIN_EXECUTION_PROFILE_V2, JoinAuthorizationPolicy, JoinDirection, JoinEqualityPair,
        JoinInputSubject, JoinKind, JoinNode, JoinOperand, JoinSide, JoinStaticAdmissionOutcome,
        JoinTypeCheckContext, JoinTypeCheckError, Layer, LiteralValue, MeasureLaw, MeasureV2,
        NullsOrder, ObligationStatus, ProjectedFieldV2, QueryIrV2, QueryNodeV2, RelationRef,
        SemanticType, SortDirection, SortKeyV2, TypeCheckError, TypedJoinPlan, admit_join_static,
        admit_join_static_json, decode_query_ir_v2_for_catalog_pair,
        enter_coverage_analysis_if_typed, execution_gate_status, run_join_if_admitted,
        typecheck_query_ir_v2,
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
                plan.query_ir_digest().to_owned()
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
                plan.query_ir_digest().to_owned()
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
            !plan.pending_obligations().is_empty(),
            "typed join must emit pending coverage obligations"
        );
        assert!(
            plan.pending_obligations().iter().all(|o| {
                let _ = o.kind();
                o.status() == ObligationStatus::RequiresEvidence
                    && !o.id().is_empty()
                    && !o.relation().is_empty()
                    && !o.reason().is_empty()
            }),
            "all pending obligations must have RequiresEvidence status and populated metadata before V03"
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
                assert_eq!(plan.relationship(), "purchase");
                assert_eq!(plan.kind(), kind);
                assert_eq!(plan.direction(), JoinDirection::Forward);
                assert_eq!(plan.cardinality(), RelationshipCardinality::ManyToOne);
                assert_eq!(plan.alignment(), RelationshipAlignment::SameCut);
                assert_ne!(plan.relationship_roles(), []);
                assert_eq!(plan.left_relation(), "Order");
                assert_eq!(plan.right_relation(), "Customer");
                assert_eq!(plan.left_grain(), &["id".to_owned()]);
                assert_eq!(plan.right_grain(), &["id".to_owned()]);
                assert_eq!(plan.base_catalog_digest(), pair.base_digest());
                assert_eq!(plan.companion_digest(), pair.companion_digest());
                assert_eq!(plan.left_subject(), &subject);
                assert_eq!(plan.right_subject(), &subject);
                assert_eq!(plan.resolved_key_pairs().len(), 1);
                let key = &plan.resolved_key_pairs()[0];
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
                assert_eq!(plan.left_local_filter_count(), 1);
                assert_eq!(plan.right_local_filter_count(), expected_right_local);
                assert_eq!(plan.has_post_join_filter(), expected_post);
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
            assert_eq!(plan.kind(), JoinKind::Anti);
            assert_eq!(plan.direction(), JoinDirection::Reverse);
            assert_eq!(plan.left_relation(), "Customer");
            assert_eq!(plan.right_relation(), "Order");
            assert_eq!(plan.left_grain(), &["id".to_owned()]);
            assert_eq!(plan.right_grain(), &["id".to_owned()]);
            assert_eq!(plan.resolved_key_pairs().len(), 1);
            let key = &plan.resolved_key_pairs()[0];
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
            assert_eq!(plan.resolved_key_pairs().len(), 2);
            assert_eq!(plan.resolved_key_pairs()[0].left_field, "tenant_id");
            assert_eq!(plan.resolved_key_pairs()[0].right_field, "tenant_id");
            assert_eq!(
                plan.resolved_key_pairs()[0].identity_domain,
                "tenantA.scope/v1"
            );
            assert_eq!(plan.resolved_key_pairs()[1].left_field, "buyer");
            assert_eq!(plan.resolved_key_pairs()[1].right_field, "id");
            assert_eq!(
                plan.resolved_key_pairs()[1].identity_domain,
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
            assert_eq!(rev_plan.left_relation(), "Customer");
            assert_eq!(rev_plan.right_relation(), "Order");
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
            assert_eq!(plan.resolved_key_pairs()[0].physical_type, "Int64");
            assert_eq!(
                plan.resolved_key_pairs()[0].semantic_type,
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

        fn assert_d4_project_and_group_null_refusals(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let project_null_cast = wrap_v2(
                pair,
                QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Project {
                        input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                            JoinKind::Inner,
                        ))),
                        fields: vec![ProjectedFieldV2 {
                            alias: "smuggled".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::Null,
                        }],
                    }),
                    fields: vec![ProjectedFieldV2 {
                        alias: "as_str".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "smuggled".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&project_null_cast, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                    ..
                }
            ));

            let project_literal_null = wrap_v2(
                pair,
                QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    fields: vec![ProjectedFieldV2 {
                        alias: "null_col".to_owned(),
                        expr: ExprV2::Literal {
                            value: LiteralValue::Null,
                        },
                        semantic_type: SemanticType::Null,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&project_literal_null, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::NullSemanticTypeNotAllowed { .. },
                    ..
                }
            ));

            let group_key_null = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    keys: vec![GroupKeyV2 {
                        alias: "null_k".to_owned(),
                        expr: ExprV2::Literal {
                            value: LiteralValue::Null,
                        },
                    }],
                    measures: vec![],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&group_key_null, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::NullSemanticTypeNotAllowed { .. },
                    ..
                }
            ));

            let group_count_null = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    keys: vec![],
                    measures: vec![MeasureV2 {
                        alias: "cnt".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::Null,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&group_count_null, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                    ..
                }
            ));
        }

        fn assert_d4_ref_null_refusals(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let alias_ref_null = wrap_v2(
                pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Project {
                        input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                            JoinKind::Inner,
                        ))),
                        fields: vec![ProjectedFieldV2 {
                            alias: "reg".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Right,
                                field_id: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    }),
                    predicate: ExprV2::IsNull {
                        input: Box::new(ExprV2::AliasRef {
                            alias: "reg".to_owned(),
                            semantic_type: SemanticType::Null,
                        }),
                        negated: true,
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&alias_ref_null, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                    ..
                }
            ));

            let agg_ref_null = wrap_v2(
                pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                            JoinKind::Inner,
                        ))),
                        keys: vec![],
                        measures: vec![MeasureV2 {
                            alias: "cnt".to_owned(),
                            op: AggregateOp::Count,
                            expr: None,
                            semantic_type: SemanticType::ExactInt,
                        }],
                    }),
                    predicate: ExprV2::IsNull {
                        input: Box::new(ExprV2::AggregateRef {
                            alias: "cnt".to_owned(),
                            agg: AggregateOp::Count,
                            semantic_type: SemanticType::Null,
                        }),
                        negated: true,
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&agg_ref_null, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                    ..
                }
            ));
        }

        fn assert_d4_like_null_refusals(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let post_like_null = wrap_v2(
                pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    predicate: ExprV2::Like {
                        input: Box::new(ExprV2::Literal {
                            value: LiteralValue::Null,
                        }),
                        pattern: "us-%".to_owned(),
                        case_insensitive: false,
                        negated: false,
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&post_like_null, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                    ..
                }
            ));

            let mut local_like_null = multitenant_forward_join_node(JoinKind::Inner);
            local_like_null.left = JoinOperand::Filter {
                input: Box::new(scan("Order")),
                predicate: Expr::Like {
                    input: Box::new(Expr::Literal {
                        value: LiteralValue::Null,
                    }),
                    pattern: "a%".to_owned(),
                    case_insensitive: false,
                    negated: false,
                },
            };
            assert!(matches!(
                gate.admit_and_probe(&wrap_v2(pair, QueryNodeV2::Join(local_like_null)), ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                    ..
                }
            ));
        }

        #[test]
        fn d4_semantic_type_null_cannot_act_as_implicit_cast_wildcard() {
            // Oracle: D-4 — SemanticType::Null is permitted ONLY for LiteralValue::Null
            // operands in comparisons/membership; it must never act as a wildcard cast
            // or declared non-null alias/output type in Project, Group, AliasRef,
            // AggregateRef, or Like.
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            assert_d4_project_and_group_null_refusals(&pair, &ctx, &gate);
            assert_d4_ref_null_refusals(&pair, &ctx, &gate);
            assert_d4_like_null_refusals(&pair, &ctx, &gate);
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);

            // Positive control: LiteralValue::Null remains valid in Compare and In.
            let compare_null_ok = wrap_v2(
                &pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    predicate: ExprV2::Compare {
                        cmp: CompareOp::Eq,
                        left: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        right: Box::new(ExprV2::Literal {
                            value: LiteralValue::Null,
                        }),
                    },
                },
            );
            assert!(matches!(
                admit_join_static(&compare_null_ok, &ctx),
                JoinStaticAdmissionOutcome::ReadyForCoverage(_)
            ));

            let in_null_ok = wrap_v2(
                &pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    predicate: ExprV2::In {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "id".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        values: vec![
                            ExprV2::Literal {
                                value: LiteralValue::String("o1".to_owned()),
                            },
                            ExprV2::Literal {
                                value: LiteralValue::Null,
                            },
                        ],
                        negated: false,
                    },
                },
            );
            assert!(matches!(
                admit_join_static(&in_null_ok, &ctx),
                JoinStaticAdmissionOutcome::ReadyForCoverage(_)
            ));
        }

        fn d5_cross_side_exprs() -> (ExprV2, ExprV2, ExprV2) {
            let range = ExprV2::Compare {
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
            };
            let eq = ExprV2::Compare {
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
            };
            let in_expr = ExprV2::In {
                input: Box::new(ExprV2::JoinField {
                    side: JoinSide::Left,
                    field_id: "tenant_id".to_owned(),
                    semantic_type: SemanticType::String,
                }),
                values: vec![ExprV2::JoinField {
                    side: JoinSide::Right,
                    field_id: "tenant_id".to_owned(),
                    semantic_type: SemanticType::String,
                }],
                negated: false,
            };
            (range, eq, in_expr)
        }

        fn assert_d5_project_and_alias_filter_bypasses(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let (cross_range, cross_eq, cross_in) = d5_cross_side_exprs();

            for (alias, expr, is_range) in
                [("is_cheap", cross_range, true), ("same_t", cross_eq, false)]
            {
                let ir = wrap_v2(
                    pair,
                    QueryNodeV2::Filter {
                        input: Box::new(QueryNodeV2::Project {
                            input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                                JoinKind::Inner,
                            ))),
                            fields: vec![ProjectedFieldV2 {
                                alias: alias.to_owned(),
                                expr,
                                semantic_type: SemanticType::Bool,
                            }],
                        }),
                        predicate: ExprV2::AliasRef {
                            alias: alias.to_owned(),
                            semantic_type: SemanticType::Bool,
                        },
                    },
                );
                let outcome = gate.admit_and_probe(&ir, ctx);
                if is_range {
                    assert!(matches!(
                        outcome,
                        JoinStaticAdmissionOutcome::Refused {
                            error: JoinTypeCheckError::RangeJoinNotSupported { cmp: CompareOp::Lt },
                            ..
                        }
                    ));
                } else {
                    assert!(matches!(
                        outcome,
                        JoinStaticAdmissionOutcome::Refused {
                            error: JoinTypeCheckError::ArbitraryJoinPredicateNotSupported {
                                context: "compare",
                            },
                            ..
                        }
                    ));
                }
            }

            let project_in = wrap_v2(
                pair,
                QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    fields: vec![ProjectedFieldV2 {
                        alias: "in_t".to_owned(),
                        expr: cross_in,
                        semantic_type: SemanticType::Bool,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&project_in, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ArbitraryJoinPredicateNotSupported { context: "in" },
                    ..
                }
            ));
        }

        fn assert_d5_split_alias_filter_bypass(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let split_alias_range = wrap_v2(
                pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Project {
                        input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                            JoinKind::Inner,
                        ))),
                        fields: vec![
                            ProjectedFieldV2 {
                                alias: "l_cents".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                            ProjectedFieldV2 {
                                alias: "r_bal".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "balance".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                    }),
                    predicate: ExprV2::Compare {
                        cmp: CompareOp::Gte,
                        left: Box::new(ExprV2::AliasRef {
                            alias: "l_cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        right: Box::new(ExprV2::AliasRef {
                            alias: "r_bal".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&split_alias_range, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::RangeJoinNotSupported {
                        cmp: CompareOp::Gte,
                    },
                    ..
                }
            ));
        }

        fn assert_d5_group_and_sort_rejections(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let (cross_range, cross_eq, _) = d5_cross_side_exprs();

            let group_range = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    keys: vec![GroupKeyV2 {
                        alias: "lt_flag".to_owned(),
                        expr: cross_range.clone(),
                    }],
                    measures: vec![],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&group_range, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::RangeJoinNotSupported { cmp: CompareOp::Lt },
                    ..
                }
            ));

            let group_measure_cross = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    keys: vec![],
                    measures: vec![MeasureV2 {
                        alias: "cross_cnt".to_owned(),
                        op: AggregateOp::Count,
                        expr: Some(cross_eq.clone()),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&group_measure_cross, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ArbitraryJoinPredicateNotSupported {
                        context: "compare",
                    },
                    ..
                }
            ));

            let sort_range = wrap_v2(
                pair,
                QueryNodeV2::Sort {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    keys: vec![SortKeyV2 {
                        expr: cross_range,
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&sort_range, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::RangeJoinNotSupported { cmp: CompareOp::Lt },
                    ..
                }
            ));

            let sort_eq = wrap_v2(
                pair,
                QueryNodeV2::Sort {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    keys: vec![SortKeyV2 {
                        expr: cross_eq,
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::First,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&sort_eq, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ArbitraryJoinPredicateNotSupported {
                        context: "compare",
                    },
                    ..
                }
            ));
        }

        #[test]
        fn d5_cross_side_range_and_arbitrary_predicates_rejected_in_project_group_sort_and_alias_filter()
         {
            // Oracle: D-5 — Cross-side Compare/In predicates must be rejected
            // unconditionally across ALL post-join operators (Project, Group, Sort,
            // Filter), closing the Project -> Filter(AliasRef) bypass.
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            assert_d5_project_and_alias_filter_bypasses(&pair, &ctx, &gate);
            assert_d5_split_alias_filter_bypass(&pair, &ctx, &gate);
            assert_d5_group_and_sort_rejections(&pair, &ctx, &gate);
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);

            // Positive control: Boolean AND of independent single-side predicates remains allowed.
            let independent_and = wrap_v2(
                &pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    predicate: ExprV2::Boolean {
                        bool_op: BooleanOp::And,
                        args: vec![
                            ExprV2::Compare {
                                cmp: CompareOp::Gte,
                                left: Box::new(ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                }),
                                right: Box::new(ExprV2::Literal {
                                    value: LiteralValue::ExactInt("100".to_owned()),
                                }),
                            },
                            ExprV2::Compare {
                                cmp: CompareOp::Eq,
                                left: Box::new(ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "region".to_owned(),
                                    semantic_type: SemanticType::String,
                                }),
                                right: Box::new(ExprV2::Literal {
                                    value: LiteralValue::String("us-west".to_owned()),
                                }),
                            },
                        ],
                    },
                },
            );
            assert!(matches!(
                admit_join_static(&independent_and, &ctx),
                JoinStaticAdmissionOutcome::ReadyForCoverage(_)
            ));
        }

        fn unknown_physical_type_catalog_pair() -> CheckedCatalogPair {
            let field = |id: &str, phys: &str, kind: &str, unit: &str| {
                json!({
                    "id": id,
                    "physicalType": phys,
                    "semanticType": {
                        "quantityKind": kind,
                        "unit": unit,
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
                "numericProfiles": ["bunny.exact/v1", "ken.binary64.finite/v1"],
                "lawIds": ["D01", "S01"],
                "relations": [
                    {
                        "name": "Customer",
                        "layer": "silver",
                        "grain": ["id"],
                        "fields": [field("id", "String", "CustomerId", "id")]
                    },
                    {
                        "name": "Order",
                        "layer": "silver",
                        "grain": ["id"],
                        "fields": [
                            field("id", "String", "OrderId", "id"),
                            field("buyer", "String", "CustomerId", "id"),
                            field("mystery_amount", "Decimal128", "Amount", "minor_unit"),
                            field("weight", "Float64", "Weight", "kg")
                        ]
                    }
                ]
            });
            let cat = ken_catalog::load_catalog_v2_json(&base.to_string()).unwrap();
            let digest = ken_catalog::catalog_digest_hex(&cat).unwrap();
            let comp = json!({
                "format": "ken.evidence-catalog/v1",
                "baseCatalogDigest": digest,
                "relations": {
                    "Customer": {
                        "privacyUnit": { "domain": "storeA.customer/v1", "key": ["id"] },
                        "fields": { "id": { "nullable": false, "domain": "storeA.customer/v1", "roles": ["pseudonymous"] } }
                    },
                    "Order": {
                        "privacyUnit": { "domain": "storeA.customer/v1", "key": ["buyer"] },
                        "fields": {
                            "id": { "nullable": false, "domain": "storeA.order/v1", "roles": ["pseudonymous"] },
                            "buyer": { "nullable": false, "domain": "storeA.customer/v1", "roles": ["pseudonymous"] },
                            "mystery_amount": { "nullable": false, "domain": null, "roles": ["public"] },
                            "weight": { "nullable": false, "domain": null, "roles": ["public"] }
                        }
                    }
                },
                "relationships": {
                    "purchase": {
                        "from": { "relation": "Order", "key": ["buyer"] },
                        "to": { "relation": "Customer", "key": ["id"] },
                        "cardinality": "MANY_TO_ONE",
                        "alignment": "SAME_CUT",
                        "roles": ["public"]
                    }
                }
            });
            load_checked_catalog_pair_json(&base.to_string(), &comp.to_string()).unwrap()
        }

        fn assert_d7_star_measure_checks(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            for (op, sem_type) in [
                (AggregateOp::Min, SemanticType::ExactInt),
                (AggregateOp::Max, SemanticType::ExactInt),
                (AggregateOp::Avg, SemanticType::ExactRational),
                (AggregateOp::Median, SemanticType::ExactRational),
                (AggregateOp::Sum, SemanticType::ExactInt),
            ] {
                let star_measure = wrap_v2(
                    pair,
                    QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                            JoinKind::Inner,
                        ))),
                        keys: vec![],
                        measures: vec![MeasureV2 {
                            alias: "m".to_owned(),
                            op,
                            expr: None,
                            semantic_type: sem_type,
                        }],
                    },
                );
                let outcome = gate.admit_and_probe(&star_measure, ctx);
                if op == AggregateOp::Sum {
                    assert!(matches!(
                        outcome,
                        JoinStaticAdmissionOutcome::Refused {
                            error: JoinTypeCheckError::TypeCheck(
                                TypeCheckError::UnsupportedSumExpr { .. }
                            ),
                            ..
                        }
                    ));
                } else {
                    assert!(matches!(
                        outcome,
                        JoinStaticAdmissionOutcome::Refused {
                            error: JoinTypeCheckError::MissingMeasureExpr { op: found_op, .. },
                            ..
                        } if found_op == op
                    ));
                }
            }
        }

        fn assert_d7_avg_median_output_checks(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            for op in [AggregateOp::Avg, AggregateOp::Median] {
                for bad_output in [
                    SemanticType::String,
                    SemanticType::Bool,
                    SemanticType::ExactInt,
                    SemanticType::Binary64Finite,
                    SemanticType::Timestamp,
                    SemanticType::Null,
                ] {
                    let bad_agg = wrap_v2(
                        pair,
                        QueryNodeV2::Group {
                            input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                                JoinKind::Inner,
                            ))),
                            keys: vec![],
                            measures: vec![MeasureV2 {
                                alias: "m".to_owned(),
                                op,
                                expr: Some(ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                }),
                                semantic_type: bad_output,
                            }],
                        },
                    );
                    assert!(matches!(
                        gate.admit_and_probe(&bad_agg, ctx),
                        JoinStaticAdmissionOutcome::Refused {
                            error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                            ..
                        }
                    ));
                }

                let good_agg = wrap_v2(
                    pair,
                    QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                            JoinKind::Inner,
                        ))),
                        keys: vec![],
                        measures: vec![MeasureV2 {
                            alias: "m".to_owned(),
                            op,
                            expr: Some(ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactRational,
                        }],
                    },
                );
                assert!(matches!(
                    admit_join_static(&good_agg, ctx),
                    JoinStaticAdmissionOutcome::ReadyForCoverage(_)
                ));
            }
        }

        fn assert_d7_non_bool_predicate_checks(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let mut non_bool_local = multitenant_forward_join_node(JoinKind::Inner);
            non_bool_local.left = JoinOperand::Filter {
                input: Box::new(scan("Order")),
                predicate: Expr::Field {
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                },
            };
            assert!(matches!(
                gate.admit_and_probe(&wrap_v2(pair, QueryNodeV2::Join(non_bool_local)), ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed {
                        expected: SemanticType::Bool,
                        found: SemanticType::ExactInt,
                        ..
                    },
                    ..
                }
            ));

            let mut non_bool_local_arg = multitenant_forward_join_node(JoinKind::Inner);
            non_bool_local_arg.right = JoinOperand::Filter {
                input: Box::new(scan("Customer")),
                predicate: Expr::Boolean {
                    bool_op: BooleanOp::Not,
                    args: vec![Expr::Field {
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    }],
                },
            };
            assert!(matches!(
                gate.admit_and_probe(&wrap_v2(pair, QueryNodeV2::Join(non_bool_local_arg)), ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed {
                        expected: SemanticType::Bool,
                        found: SemanticType::String,
                        ..
                    },
                    ..
                }
            ));

            let non_bool_post = wrap_v2(
                pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    predicate: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&non_bool_post, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed {
                        expected: SemanticType::Bool,
                        found: SemanticType::ExactInt,
                        ..
                    },
                    ..
                }
            ));

            let non_bool_post_arg = wrap_v2(
                pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                        JoinKind::Inner,
                    ))),
                    predicate: ExprV2::Boolean {
                        bool_op: BooleanOp::And,
                        args: vec![
                            ExprV2::Literal {
                                value: LiteralValue::Bool(true),
                            },
                            ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "id".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        ],
                    },
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&non_bool_post_arg, ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed {
                        expected: SemanticType::Bool,
                        found: SemanticType::String,
                        ..
                    },
                    ..
                }
            ));
        }

        fn assert_d7_unknown_physical_checks(
            unknown_pair: &CheckedCatalogPair,
            u_ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let unknown_phys_project = wrap_v2(
                unknown_pair,
                QueryNodeV2::Project {
                    input: Box::new(forward_single_purchase_ir(unknown_pair, JoinKind::Inner).root),
                    fields: vec![ProjectedFieldV2 {
                        alias: "amt".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "mystery_amount".to_owned(),
                            semantic_type: SemanticType::ExactRational,
                        },
                        semantic_type: SemanticType::ExactRational,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&unknown_phys_project, u_ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::UnsupportedFieldPhysicalType {
                        ref physical_type,
                        ..
                    },
                    ..
                } if physical_type == "Decimal128"
            ));

            let unknown_phys_local = wrap_v2(
                unknown_pair,
                QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Inner,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: JoinOperand::Filter {
                        input: Box::new(scan("Order")),
                        predicate: Expr::IsNull {
                            input: Box::new(Expr::Field {
                                field_id: "mystery_amount".to_owned(),
                                semantic_type: SemanticType::String,
                            }),
                            negated: true,
                        },
                    },
                    right: scan("Customer"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                }),
            );
            assert!(matches!(
                gate.admit_and_probe(&unknown_phys_local, u_ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::UnsupportedFieldPhysicalType {
                        ref physical_type,
                        ..
                    },
                    ..
                } if physical_type == "Decimal128"
            ));
        }

        fn assert_d7_b64_avg_checks(
            unknown_pair: &CheckedCatalogPair,
            u_ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            let mut b64_bad = wrap_v2(
                unknown_pair,
                QueryNodeV2::Group {
                    input: Box::new(forward_single_purchase_ir(unknown_pair, JoinKind::Inner).root),
                    keys: vec![],
                    measures: vec![MeasureV2 {
                        alias: "avg_w".to_owned(),
                        op: AggregateOp::Avg,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "weight".to_owned(),
                            semantic_type: SemanticType::Binary64Finite,
                        }),
                        semantic_type: SemanticType::ExactRational,
                    }],
                },
            );
            KEN_BINARY64_PROFILE_ID.clone_into(&mut b64_bad.numeric_profile);
            assert!(matches!(
                gate.admit_and_probe(&b64_bad, u_ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed { .. },
                    ..
                }
            ));

            let mut b64_ok = b64_bad;
            if let QueryNodeV2::Group {
                ref mut measures, ..
            } = b64_ok.root
            {
                measures[0].semantic_type = SemanticType::Binary64Finite;
            }
            assert!(matches!(
                admit_join_static(&b64_ok, u_ctx),
                JoinStaticAdmissionOutcome::ReadyForCoverage(_)
            ));
        }

        #[test]
        fn d7_rejects_star_non_count_measures_bad_avg_median_output_non_bool_predicates_and_unknown_physical_types()
         {
            // Oracle: D-7 — Static checks reject star non-Count measures, bad Avg/Median
            // output types, non-Bool filter/Boolean predicates, and unknown physicalType.
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            assert_d7_star_measure_checks(&pair, &ctx, &gate);
            assert_d7_avg_median_output_checks(&pair, &ctx, &gate);
            assert_d7_non_bool_predicate_checks(&pair, &ctx, &gate);

            let unknown_pair = unknown_physical_type_catalog_pair();
            let u_subject = same_subject("storeA", CUT_A);
            let u_policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
            let u_ctx = JoinTypeCheckContext::new(&unknown_pair, &u_subject, &u_subject, &u_policy);
            assert_d7_unknown_physical_checks(&unknown_pair, &u_ctx, &gate);
            assert_d7_b64_avg_checks(&unknown_pair, &u_ctx, &gate);

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        fn semi_additive_catalog_pair() -> CheckedCatalogPair {
            let field = |id: &str,
                         phys: &str,
                         kind: &str,
                         unit: &str,
                         law: &str,
                         across: &[&str]| {
                json!({
                    "id": id,
                    "physicalType": phys,
                    "semanticType": {
                        "quantityKind": kind,
                        "unit": unit,
                        "currency": if unit == "cent" { Value::String("USD".to_owned()) } else { Value::Null },
                        "temporalRole": null,
                        "law": law,
                        "additiveAcross": across,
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
                    {
                        "name": "Customer",
                        "layer": "silver",
                        "grain": ["id"],
                        "fields": [
                            field("id", "String", "CustomerId", "id", "NON_ADDITIVE", &[]),
                            field("region", "String", "RegionCode", "code", "NON_ADDITIVE", &[])
                        ]
                    },
                    {
                        "name": "Order",
                        "layer": "silver",
                        "grain": ["day", "id"],
                        "fields": [
                            field("day", "String", "CalendarDay", "day", "NON_ADDITIVE", &[]),
                            field("id", "String", "OrderId", "id", "NON_ADDITIVE", &[]),
                            field("buyer", "String", "CustomerId", "id", "NON_ADDITIVE", &[]),
                            field("snapshot_cents", "Int64", "OrderAmountCents", "cent", "SUM", &["id"])
                        ]
                    }
                ]
            });
            let cat = ken_catalog::load_catalog_v2_json(&base.to_string()).unwrap();
            let digest = ken_catalog::catalog_digest_hex(&cat).unwrap();
            let comp = json!({
                "format": "ken.evidence-catalog/v1",
                "baseCatalogDigest": digest,
                "relations": {
                    "Customer": {
                        "privacyUnit": { "domain": "storeA.customer/v1", "key": ["id"] },
                        "fields": {
                            "id": { "nullable": false, "domain": "storeA.customer/v1", "roles": ["pseudonymous"] },
                            "region": { "nullable": false, "domain": null, "roles": ["public"] }
                        }
                    },
                    "Order": {
                        "privacyUnit": { "domain": "storeA.customer/v1", "key": ["buyer"] },
                        "fields": {
                            "day": { "nullable": false, "domain": null, "roles": ["public"] },
                            "id": { "nullable": false, "domain": "storeA.order/v1", "roles": ["pseudonymous"] },
                            "buyer": { "nullable": false, "domain": "storeA.customer/v1", "roles": ["pseudonymous"] },
                            "snapshot_cents": { "nullable": false, "domain": null, "roles": ["public"] }
                        }
                    }
                },
                "relationships": {
                    "purchase": {
                        "from": { "relation": "Order", "key": ["buyer"] },
                        "to": { "relation": "Customer", "key": ["id"] },
                        "cardinality": "MANY_TO_ONE",
                        "alignment": "SAME_CUT",
                        "roles": ["public"]
                    }
                }
            });
            load_checked_catalog_pair_json(&base.to_string(), &comp.to_string()).unwrap()
        }

        fn assert_refused_e042_non_additive(
            outcome: &JoinStaticAdmissionOutcome,
            expected_law: Option<MeasureLaw>,
            msg: &str,
        ) {
            assert!(
                matches!(
                    outcome,
                    JoinStaticAdmissionOutcome::Refused {
                        error: JoinTypeCheckError::TypeCheck(TypeCheckError::NonAdditiveSum {
                            law,
                            ..
                        }),
                        reason,
                        ..
                    } if expected_law.is_none_or(|exp| *law == exp)
                        && reason.contains(ERR_NON_ADDITIVE_SUM)
                ),
                "{msg}, got {outcome:?}"
            );
        }

        fn assert_db1_non_additive_agg_reentry_rejected(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            for (op, out_ty) in [
                (AggregateOp::Avg, SemanticType::ExactRational),
                (AggregateOp::Median, SemanticType::ExactRational),
                (AggregateOp::Min, SemanticType::ExactInt),
                (AggregateOp::Max, SemanticType::ExactInt),
            ] {
                let group1 = QueryNodeV2::Group {
                    input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                    keys: vec![GroupKeyV2 {
                        alias: "buyer_region".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "agg_cents".to_owned(),
                        op,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: out_ty,
                    }],
                };

                // 3-stage exploit: Group3(SUM) -> Group2(key "id": AggregateRef) -> Group1(op) -> Join
                let chained_sum = wrap_v2(
                    pair,
                    QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Group {
                            input: Box::new(group1.clone()),
                            keys: vec![GroupKeyV2 {
                                alias: "id".to_owned(),
                                expr: ExprV2::AggregateRef {
                                    alias: "agg_cents".to_owned(),
                                    agg: op,
                                    semantic_type: out_ty,
                                },
                            }],
                            measures: vec![],
                        }),
                        keys: vec![],
                        measures: vec![MeasureV2 {
                            alias: "sum_of_non_additive".to_owned(),
                            op: AggregateOp::Sum,
                            expr: Some(ExprV2::AliasRef {
                                alias: "id".to_owned(),
                                semantic_type: out_ty,
                            }),
                            semantic_type: out_ty,
                        }],
                    },
                );
                assert_refused_e042_non_additive(
                    &gate.admit_and_probe(&chained_sum, ctx),
                    Some(MeasureLaw::NonAdditive),
                    &format!("chained SUM of {op:?} via key alias \"id\" must refuse with E042"),
                );

                // Direct Group2(SUM(AggregateRef(agg_cents))) -> Group1(op(Order.cents))
                let direct_sum = wrap_v2(
                    pair,
                    QueryNodeV2::Group {
                        input: Box::new(group1),
                        keys: vec![],
                        measures: vec![MeasureV2 {
                            alias: "direct_sum_of_agg".to_owned(),
                            op: AggregateOp::Sum,
                            expr: Some(ExprV2::AggregateRef {
                                alias: "agg_cents".to_owned(),
                                agg: op,
                                semantic_type: out_ty,
                            }),
                            semantic_type: out_ty,
                        }],
                    },
                );
                assert_refused_e042_non_additive(
                    &gate.admit_and_probe(&direct_sum, ctx),
                    Some(MeasureLaw::NonAdditive),
                    &format!("direct SUM of {op:?} must refuse with E042"),
                );
            }
        }

        fn assert_db1_aggregate_ref_key_never_fabricates_origin(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            // Even when Group1 is SUM (law == Sum) with empty grain, Group2 must not
            // fabricate a raw left origin_field for an AggregateRef key.
            let chained_sum_of_sum = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Group {
                            input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                            keys: vec![],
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
                        }),
                        keys: vec![GroupKeyV2 {
                            alias: "id".to_owned(),
                            expr: ExprV2::AggregateRef {
                                alias: "total_cents".to_owned(),
                                agg: AggregateOp::Sum,
                                semantic_type: SemanticType::ExactInt,
                            },
                        }],
                        measures: vec![],
                    }),
                    keys: vec![],
                    measures: vec![MeasureV2 {
                        alias: "sum_of_sum".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: "id".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            let sum_of_sum_outcome = gate.admit_and_probe(&chained_sum_of_sum, ctx);
            assert!(
                matches!(
                    sum_of_sum_outcome,
                    JoinStaticAdmissionOutcome::Refused {
                        error: JoinTypeCheckError::TypeCheck(
                            TypeCheckError::UnsupportedSumExpr { .. }
                        ),
                        ..
                    }
                ),
                "AggregateRef laundered through GroupKey must not fabricate raw left origin_field, got {sum_of_sum_outcome:?}"
            );
        }

        fn assert_db1_semi_additive_day_alias_spoof_rejected(gate: &CountingJoinGate) {
            // Semi-additive catalog: Order grain = ["day", "id"], snapshot_cents additiveAcross = ["id"].
            // Lossless Group1 aliases Left.day as "id"; Group2 collapses it and tries to SUM snapshot_cents.
            let semi_pair = semi_additive_catalog_pair();
            let semi_subject = same_subject("storeA", CUT_A);
            let semi_policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
            let semi_ctx =
                JoinTypeCheckContext::new(&semi_pair, &semi_subject, &semi_subject, &semi_policy);

            let spoof_day_as_id = wrap_v2(
                &semi_pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(
                            forward_single_purchase_ir(&semi_pair, JoinKind::Inner).root,
                        ),
                        keys: vec![
                            GroupKeyV2 {
                                alias: "real_id".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            },
                            GroupKeyV2 {
                                alias: "id".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "day".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            },
                            GroupKeyV2 {
                                alias: "amt".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "snapshot_cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                            },
                        ],
                        measures: vec![],
                    }),
                    keys: vec![
                        GroupKeyV2 {
                            alias: "real_id".to_owned(),
                            expr: ExprV2::AliasRef {
                                alias: "real_id".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                        GroupKeyV2 {
                            alias: "amt".to_owned(),
                            expr: ExprV2::AliasRef {
                                alias: "amt".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                        },
                    ],
                    measures: vec![MeasureV2 {
                        alias: "spoofed_day_sum".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: "amt".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            let spoof_day_outcome = gate.admit_and_probe(&spoof_day_as_id, &semi_ctx);
            assert!(
                matches!(
                    &spoof_day_outcome,
                    JoinStaticAdmissionOutcome::Refused {
                        error: JoinTypeCheckError::TypeCheck(TypeCheckError::NonAdditiveSum {
                            law: MeasureLaw::Sum,
                            collapsed,
                            ..
                        }),
                        reason,
                        ..
                    } if collapsed == &vec!["day".to_owned()] && reason.contains(ERR_NON_ADDITIVE_SUM)
                ),
                "aliasing Left.day as \"id\" must not spoof additive_across, got {spoof_day_outcome:?}"
            );
        }

        fn assert_db1_right_alias_spoof_rejected(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            // Right-side column Customer.region aliased as "id" on lossless Group1 must not spoof additive_across.
            let spoof_right_as_id = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                        keys: vec![
                            GroupKeyV2 {
                                alias: "real_id".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            },
                            GroupKeyV2 {
                                alias: "id".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "region".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            },
                            GroupKeyV2 {
                                alias: "amt".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                            },
                        ],
                        measures: vec![],
                    }),
                    keys: vec![
                        GroupKeyV2 {
                            alias: "real_id".to_owned(),
                            expr: ExprV2::AliasRef {
                                alias: "real_id".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                        GroupKeyV2 {
                            alias: "amt".to_owned(),
                            expr: ExprV2::AliasRef {
                                alias: "amt".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                        },
                    ],
                    measures: vec![MeasureV2 {
                        alias: "spoofed_right_sum".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: "amt".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            assert_refused_e042_non_additive(
                &gate.admit_and_probe(&spoof_right_as_id, ctx),
                Some(MeasureLaw::Sum),
                "aliasing Right.region as \"id\" must not spoof additive_across",
            );
        }

        fn assert_db1_measure_alias_spoof_rejected(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
        ) {
            // Aliasing Order.cents itself as "id" in Group1 must not allow SUM(DISTINCT Order.cents).
            let spoof_cents_as_id = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                        keys: vec![GroupKeyV2 {
                            alias: "id".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                        }],
                        measures: vec![],
                    }),
                    keys: vec![],
                    measures: vec![MeasureV2 {
                        alias: "distinct_sum".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: "id".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            assert_refused_e042_non_additive(
                &gate.admit_and_probe(&spoof_cents_as_id, ctx),
                None,
                "aliasing Order.cents as \"id\" must not permit SUM(DISTINCT cents)",
            );
        }

        fn assert_db1_lossy_group_key_measure_dedup_rejected(gate: &CountingJoinGate) {
            // Multitenant catalog: Order grain = ["tenant_id", "id"], cents additiveAcross = ["tenant_id", "id"].
            // Lossy Group1 collapses "id" while keeping (tenant_id, cents); Group2 must not SUM deduplicated cents.
            let pair = multitenant_pair();
            let subject = same_subject("tenantA", CUT_B);
            let policy = JoinAuthorizationPolicy::allow(
                "tenant_purchase",
                JoinKind::Inner,
                JoinDirection::Forward,
            );
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);

            let dedup_sum = wrap_v2(
                &pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(QueryNodeV2::Join(multitenant_forward_join_node(
                            JoinKind::Inner,
                        ))),
                        keys: vec![
                            GroupKeyV2 {
                                alias: "t".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "tenant_id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            },
                            GroupKeyV2 {
                                alias: "c".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                            },
                        ],
                        measures: vec![],
                    }),
                    keys: vec![GroupKeyV2 {
                        alias: "c2".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "c".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "dedup_sum".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: "c".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            let outcome = gate.admit_and_probe(&dedup_sum, &ctx);
            assert!(
                matches!(
                    &outcome,
                    JoinStaticAdmissionOutcome::Refused {
                        error: JoinTypeCheckError::TypeCheck(TypeCheckError::NonAdditiveSum {
                            law: MeasureLaw::NonAdditive,
                            ..
                        }),
                        reason,
                        ..
                    } if reason.contains(ERR_NON_ADDITIVE_SUM)
                ),
                "lossy Group1 collapsing \"id\" must downgrade measure key to NonAdditive, got {outcome:?}"
            );
        }

        fn assert_db1_positive_controls(pair: &CheckedCatalogPair, ctx: &JoinTypeCheckContext<'_>) {
            // Positive control 1: lossless Group1 keeping true Left.id + Left.cents allows
            // Group2 to collapse genuine Left.id when summing Left.cents.
            let genuine_chained_sum = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                        keys: vec![
                            GroupKeyV2 {
                                alias: "order_id".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            },
                            GroupKeyV2 {
                                alias: "amt".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "cents".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                            },
                        ],
                        measures: vec![],
                    }),
                    keys: vec![GroupKeyV2 {
                        alias: "amt".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "amt".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "sum_by_amt".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: "amt".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            assert!(matches!(
                admit_join_static(&genuine_chained_sum, ctx),
                JoinStaticAdmissionOutcome::ReadyForCoverage(_)
            ));

            // Positive control 2: AVG output remains usable in non-SUM post-group Filter.
            let avg_filter = wrap_v2(
                pair,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Group {
                        input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                        keys: vec![GroupKeyV2 {
                            alias: "buyer_region".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Right,
                                field_id: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        }],
                        measures: vec![MeasureV2 {
                            alias: "avg_cents".to_owned(),
                            op: AggregateOp::Avg,
                            expr: Some(ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactRational,
                        }],
                    }),
                    predicate: ExprV2::Compare {
                        cmp: CompareOp::Gt,
                        left: Box::new(ExprV2::AggregateRef {
                            alias: "avg_cents".to_owned(),
                            agg: AggregateOp::Avg,
                            semantic_type: SemanticType::ExactRational,
                        }),
                        right: Box::new(ExprV2::Literal {
                            value: LiteralValue::ExactRational("0/1".to_owned()),
                        }),
                    },
                },
            );
            assert!(matches!(
                admit_join_static(&avg_filter, ctx),
                JoinStaticAdmissionOutcome::ReadyForCoverage(_)
            ));
        }

        #[test]
        fn db1_chained_group_sum_of_avg_and_alias_spoofing_cannot_bypass_e042() {
            // Oracle: Blind Baker Street DB-1 (RFC-01 E042 / RFC-11 §J05) —
            // non-additive measures (AVG/MEDIAN/MIN/MAX) downgrade to NonAdditive with
            // empty additive_across, GroupKey never fabricates a raw left origin_field,
            // and user-chosen GroupKey aliases never spoof original catalog grain dims.
            let pair = single_key_pair();
            let subject = same_subject("storeA", CUT_A);
            let policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            assert_db1_non_additive_agg_reentry_rejected(&pair, &ctx, &gate);
            assert_db1_aggregate_ref_key_never_fabricates_origin(&pair, &ctx, &gate);
            assert_db1_semi_additive_day_alias_spoof_rejected(&gate);
            assert_db1_right_alias_spoof_rejected(&pair, &ctx, &gate);
            assert_db1_measure_alias_spoof_rejected(&pair, &ctx, &gate);
            assert_db1_lossy_group_key_measure_dedup_rejected(&gate);
            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);

            assert_db1_positive_controls(&pair, &ctx);
        }

        fn sum_law_typed_catalog_pair(
            physical_type: &str,
            numeric_profile: &str,
        ) -> CheckedCatalogPair {
            let mut base: Value =
                serde_json::from_str(SINGLE_KEY_BASE_JSON).expect("single-key base json parses");
            base["numericProfiles"] = json!([numeric_profile]);
            let relations = base["relations"].as_array_mut().expect("relations array");
            let order = relations
                .iter_mut()
                .find(|r| r["name"] == "Order")
                .expect("Order relation");
            let cents = order["fields"]
                .as_array_mut()
                .expect("Order fields")
                .iter_mut()
                .find(|f| f["id"] == "cents")
                .expect("Order.cents field");
            cents["physicalType"] = Value::String(physical_type.to_owned());

            let base_json = base.to_string();
            let base_cat = ken_catalog::load_catalog_v2_json(&base_json)
                .expect("modified base catalog must validate");
            let base_digest =
                ken_catalog::catalog_digest_hex(&base_cat).expect("base digest computes");

            let mut companion: Value = serde_json::from_str(SINGLE_KEY_COMPANION_JSON)
                .expect("single-key companion json parses");
            companion["baseCatalogDigest"] = Value::String(base_digest);

            load_checked_catalog_pair_json(&base_json, &companion.to_string())
                .expect("catalog pair with custom SUM physicalType must validate")
        }

        fn cr5_group1_with_right_region(pair: &CheckedCatalogPair) -> QueryNodeV2 {
            QueryNodeV2::Group {
                input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                keys: vec![
                    GroupKeyV2 {
                        alias: "order_id".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "id".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    },
                    GroupKeyV2 {
                        alias: "amt".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                    },
                    GroupKeyV2 {
                        alias: "region".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Right,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    },
                ],
                measures: vec![],
            }
        }

        fn cr5_group1_with_derived_expr(pair: &CheckedCatalogPair) -> QueryNodeV2 {
            QueryNodeV2::Group {
                input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                keys: vec![
                    GroupKeyV2 {
                        alias: "order_id".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "id".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    },
                    GroupKeyV2 {
                        alias: "amt".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                    },
                    GroupKeyV2 {
                        alias: "is_pos".to_owned(),
                        expr: ExprV2::Compare {
                            cmp: CompareOp::Gt,
                            left: Box::new(ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            right: Box::new(ExprV2::Literal {
                                value: LiteralValue::ExactInt("0".to_owned()),
                            }),
                        },
                    },
                ],
                measures: vec![],
            }
        }

        fn cr5_sum_amt_group(
            pair: &CheckedCatalogPair,
            input: QueryNodeV2,
            amt_alias: &str,
            extra_key: GroupKeyV2,
        ) -> QueryIrV2 {
            wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(input),
                    keys: vec![
                        GroupKeyV2 {
                            alias: amt_alias.to_owned(),
                            expr: ExprV2::AliasRef {
                                alias: amt_alias.to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                        },
                        extra_key,
                    ],
                    measures: vec![MeasureV2 {
                        alias: "sum_amt".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: amt_alias.to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            )
        }

        fn assert_cr5_retained_keys_admit(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            group1_right: &QueryNodeV2,
            group1_expr: &QueryNodeV2,
        ) {
            // 1. Direct chained Group retaining right-side key via AliasRef("region").
            let retained_right = cr5_sum_amt_group(
                pair,
                group1_right.clone(),
                "amt",
                GroupKeyV2 {
                    alias: "region".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            );
            assert!(
                matches!(
                    admit_join_static(&retained_right, ctx),
                    JoinStaticAdmissionOutcome::ReadyForCoverage(_)
                ),
                "chained Group retaining right-side key via AliasRef must admit SUM across id"
            );

            // 2. Chained Group through intermediate Project with renamed aliases.
            let projected = QueryNodeV2::Project {
                input: Box::new(group1_right.clone()),
                fields: vec![
                    ProjectedFieldV2 {
                        alias: "oid".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "order_id".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    },
                    ProjectedFieldV2 {
                        alias: "a".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "amt".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    },
                    ProjectedFieldV2 {
                        alias: "reg".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    },
                ],
            };
            let retained_via_project = cr5_sum_amt_group(
                pair,
                projected,
                "a",
                GroupKeyV2 {
                    alias: "buyer_region".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "reg".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            );
            assert!(
                matches!(
                    admit_join_static(&retained_via_project, ctx),
                    JoinStaticAdmissionOutcome::ReadyForCoverage(_)
                ),
                "retained right-side key through Project and rename must admit SUM across id"
            );

            // 3. Retained derived expression key via AliasRef (renamed in Group 2).
            let retained_expr = cr5_sum_amt_group(
                pair,
                group1_expr.clone(),
                "amt",
                GroupKeyV2 {
                    alias: "pos_bucket".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "is_pos".to_owned(),
                        semantic_type: SemanticType::Bool,
                    },
                },
            );
            assert!(
                matches!(
                    admit_join_static(&retained_expr, ctx),
                    JoinStaticAdmissionOutcome::ReadyForCoverage(_)
                ),
                "retained derived expression key via AliasRef must admit SUM across id"
            );
        }

        fn assert_cr5_alias_spoofing_rejected(
            pair: &CheckedCatalogPair,
            ctx: &JoinTypeCheckContext<'_>,
            gate: &CountingJoinGate,
            group1_right: &QueryNodeV2,
            group1_expr: &QueryNodeV2,
        ) {
            // 1. Reusing output alias text via Literal (NOT AliasRef) must refuse E042.
            let spoof_right_literal = cr5_sum_amt_group(
                pair,
                group1_right.clone(),
                "amt",
                GroupKeyV2 {
                    alias: "region".to_owned(),
                    expr: ExprV2::Literal {
                        value: LiteralValue::String("US".to_owned()),
                    },
                },
            );
            assert_refused_e042_non_additive(
                &gate.admit_and_probe(&spoof_right_literal, ctx),
                Some(MeasureLaw::Sum),
                "reusing output alias \"region\" with Literal must not spoof retained right key",
            );

            // 2. Reusing derived-expression alias text via Literal must refuse E042.
            let spoof_expr_literal = cr5_sum_amt_group(
                pair,
                group1_expr.clone(),
                "amt",
                GroupKeyV2 {
                    alias: "is_pos".to_owned(),
                    expr: ExprV2::Literal {
                        value: LiteralValue::Bool(true),
                    },
                },
            );
            assert_refused_e042_non_additive(
                &gate.admit_and_probe(&spoof_expr_literal, ctx),
                Some(MeasureLaw::Sum),
                "reusing output alias \"is_pos\" with Literal must not spoof retained derived key",
            );

            // 3. Aliasing order_id as "region" must not satisfy retained right key.
            let spoof_wrong_alias = cr5_sum_amt_group(
                pair,
                group1_right.clone(),
                "amt",
                GroupKeyV2 {
                    alias: "region".to_owned(),
                    expr: ExprV2::AliasRef {
                        alias: "order_id".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            );
            assert_refused_e042_non_additive(
                &gate.admit_and_probe(&spoof_wrong_alias, ctx),
                Some(MeasureLaw::Sum),
                "aliasing order_id as \"region\" must not spoof retained right key",
            );
        }

        #[test]
        fn cr5_chained_group_retains_derived_key_via_alias_provenance_without_alias_spoofing() {
            // Oracle: PR 140 CR-5 (RFC-01 E042 / RFC-11 §J05) — retaining a right-side or
            // derived group key via AliasRef preserves its input grain provenance across
            // chained Group/Project nodes so SUM across permitted left grain dims admits,
            // while reusing output alias text without AliasRef provenance still refuses E042.
            let pair = single_key_pair();
            let subject = same_subject("storeA", CUT_A);
            let policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
            let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
            let gate = CountingJoinGate::new();

            let group1_right = cr5_group1_with_right_region(&pair);
            let group1_expr = cr5_group1_with_derived_expr(&pair);

            assert_cr5_retained_keys_admit(&pair, &ctx, &group1_right, &group1_expr);
            assert_cr5_alias_spoofing_rejected(&pair, &ctx, &gate, &group1_right, &group1_expr);

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);
        }

        fn cr6_sum_field_ir(
            pair: &CheckedCatalogPair,
            field_id: &str,
            sem_type: SemanticType,
            profile: &str,
        ) -> QueryIrV2 {
            let mut ir = wrap_v2(
                pair,
                QueryNodeV2::Group {
                    input: Box::new(forward_single_purchase_ir(pair, JoinKind::Inner).root),
                    keys: vec![],
                    measures: vec![MeasureV2 {
                        alias: "sum_field".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: field_id.to_owned(),
                            semantic_type: sem_type,
                        }),
                        semantic_type: sem_type,
                    }],
                },
            );
            profile.clone_into(&mut ir.numeric_profile);
            ir
        }

        fn assert_cr6_non_numeric_sum_rejected(
            subject: &JoinInputSubject,
            policy: &JoinAuthorizationPolicy,
            gate: &CountingJoinGate,
        ) {
            for (physical_type, sem_type) in [
                ("String", SemanticType::String),
                ("Bool", SemanticType::Bool),
                ("Timestamp", SemanticType::Timestamp),
            ] {
                let pair = sum_law_typed_catalog_pair(physical_type, EXACT_PROFILE_ID);
                let ctx = JoinTypeCheckContext::new(&pair, subject, subject, policy);
                let bad_sum = cr6_sum_field_ir(&pair, "cents", sem_type, EXACT_PROFILE_ID);
                let outcome = gate.admit_and_probe(&bad_sum, &ctx);
                assert!(
                    matches!(
                        outcome,
                        JoinStaticAdmissionOutcome::Refused {
                            error: JoinTypeCheckError::ImplicitCastNotAllowed { found, .. },
                            ..
                        } if found == sem_type
                    ),
                    "SUM over {physical_type} ({sem_type:?}) with law=SUM must refuse before coverage, got {outcome:?}"
                );
            }

            // Projected String field with law: SUM must also refuse before coverage.
            let str_pair = sum_law_typed_catalog_pair("String", EXACT_PROFILE_ID);
            let str_ctx = JoinTypeCheckContext::new(&str_pair, subject, subject, policy);
            let projected_str_sum = wrap_v2(
                &str_pair,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Project {
                        input: Box::new(
                            forward_single_purchase_ir(&str_pair, JoinKind::Inner).root,
                        ),
                        fields: vec![ProjectedFieldV2 {
                            alias: "str_amt".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "cents".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    }),
                    keys: vec![],
                    measures: vec![MeasureV2 {
                        alias: "bad_proj_sum".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(ExprV2::AliasRef {
                            alias: "str_amt".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        semantic_type: SemanticType::String,
                    }],
                },
            );
            assert!(matches!(
                gate.admit_and_probe(&projected_str_sum, &str_ctx),
                JoinStaticAdmissionOutcome::Refused {
                    error: JoinTypeCheckError::ImplicitCastNotAllowed {
                        found: SemanticType::String,
                        ..
                    },
                    ..
                }
            ));
        }

        #[test]
        fn cr6_sum_rejects_non_numeric_operands_even_when_catalog_declares_sum_law() {
            // Oracle: PR 140 CR-6 — SUM requires a numeric operand
            // (ExactInt | ExactRational | Binary64Finite); a String, Bool, or Timestamp
            // catalog field declaring law: SUM must be statically refused before coverage
            // analysis, while numeric SUM fields and existing NON_ADDITIVE checks remain intact.
            let subject = same_subject("storeA", CUT_A);
            let policy =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
            let gate = CountingJoinGate::new();

            assert_cr6_non_numeric_sum_rejected(&subject, &policy, &gate);

            // Existing measure-law check preserved: NON_ADDITIVE String field still refuses E042.
            let default_pair = single_key_pair();
            let default_ctx = JoinTypeCheckContext::new(&default_pair, &subject, &subject, &policy);
            let non_additive_str =
                cr6_sum_field_ir(&default_pair, "id", SemanticType::String, EXACT_PROFILE_ID);
            assert_refused_e042_non_additive(
                &gate.admit_and_probe(&non_additive_str, &default_ctx),
                Some(MeasureLaw::NonAdditive),
                "NON_ADDITIVE String field under SUM must preserve E042 measure-law refusal",
            );

            assert_eq!(gate.coverage_entries(), 0);
            assert_eq!(gate.provider_scans(), 0);

            // Positive controls: ExactInt, ExactRational, and Binary64Finite with law=SUM admit.
            for (physical_type, sem_type, profile) in [
                ("Int64", SemanticType::ExactInt, EXACT_PROFILE_ID),
                ("Rational", SemanticType::ExactRational, EXACT_PROFILE_ID),
                (
                    "Float64",
                    SemanticType::Binary64Finite,
                    KEN_BINARY64_PROFILE_ID,
                ),
            ] {
                let pair = sum_law_typed_catalog_pair(physical_type, profile);
                let ctx = JoinTypeCheckContext::new(&pair, &subject, &subject, &policy);
                let ok_sum = cr6_sum_field_ir(&pair, "cents", sem_type, profile);
                assert!(
                    matches!(
                        admit_join_static(&ok_sum, &ctx),
                        JoinStaticAdmissionOutcome::ReadyForCoverage(_)
                    ),
                    "SUM over numeric {physical_type} ({sem_type:?}) with law=SUM must admit"
                );
            }
        }
    }
}
