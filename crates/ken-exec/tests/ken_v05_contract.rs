//! Contract tests for `V05` (`RFC-11` §J06; `ADR-0002`; `flyingrobots/ken#124`):
//! Require a witnessed absence for each anti-join output.
//!
//! Structured into `ken_v05_contract::golden` and `ken_v05_contract::boundary`
//! so `cargo test --test ken_v05_contract`, `cargo test ken_v05_contract::golden`,
//! and `cargo test ken_v05_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_v05_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::sync::atomic::AtomicBool;

    use ken_canon::ExactInt;
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::containment::{SegmentRow, canonical_segment_rows_digest_hex};
    use ken_compiler::evidence::{
        AuthorityKind, CanonicalValue, CompletenessKind, ObservationKind, witness_digest_hex,
    };
    use ken_compiler::join_coverage::{
        CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
        CheckedJoinExecutionContext, CountingJoinProvider, CutBoundJoinProvider,
        JoinCoverageBudget, JoinCoverageGapReason, JoinCoverageRejectionReason, JoinDispatchError,
        JoinEvidenceProducerAuth, JoinKeyScalar, JoinKeyTuple, JoinMatchCoverageMode,
        JoinMatchWitness, JoinProducerRequest, JoinProducerSigningMode, JoinSubjectBinding,
        LeftInputEvidence, OfflineJoinWitnessVerifier, ProducedJoinEvidence, RightMatchEvidence,
        admit_join_checked, produce_join_evidence,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey,
        UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AggregateOp, AudienceGrant, CheckedAuthorization, CompareOp, DATA_QUERY_IR_V2_VERSION,
        DiagnosticDisclosurePolicy, Expr, ExprV2, GroupKeyV2, JOIN_EXECUTION_PROFILE_V2,
        JoinAuthorizationPolicy, JoinDirection, JoinEqualityPair, JoinKind, JoinNode, JoinOperand,
        JoinSide, Layer, LiteralValue, MeasureV2, NullsOrder, ProjectedFieldV2, QueryIrV2,
        QueryNodeV2, RelationRef, SemanticType, SortDirection, SortKeyV2, query_ir_v2_digest_hex,
    };
    use ken_exec::{
        ANTI_JOIN_DIRECTION_MULTIPLICITY_TABLE, AntiJoinBudget, AntiJoinDispatchRequest,
        AntiJoinError, AntiJoinMultiplicityRule, AntiJoinOutcome, AntiJoinRowBasis, ExecContext,
        InMemoryCutProvider, Row, ScanSpyFault, ScanSpyProvider, Value,
        canonical_anti_join_rows_digest_hex, execute_anti_join,
    };
    use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};
    use serde_json::{Value as JsonValue, json};

    const BASE_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const COMPANION_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const J06_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/joins/j06_anti_join_absence_cases.json");

    const CUT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CUT_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const ADMISSION_POLICY_DIGEST: &str =
        "6666666666666666666666666666666666666666666666666666666666666666";

    const PROVIDER_KIND: &str = "parley-vous";
    const NAMESPACE: &str = "storeA";
    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const BRANCH_MAIN: &str = "branch:main";

    const ISSUER_ID: &str = "ken.join-evidence-attester/v1";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const AUDIENCE: &str = "audience:internal-analytics";
    const POPULATION_SCOPE: &str = "storeA;relations=Customer,Order;layer=silver";
    const KEY_ID: &str = "key-v05-active-2026";
    const SECRET_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const CUT_TIME: &str = "2026-06-15T12:00:00Z";
    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";
    const EXPIRED_TIME: &str = "2027-01-01T00:00:00Z";

    fn ts(raw: &str) -> UtcTimestamp {
        UtcTimestamp::parse(raw).expect("valid UTC timestamp")
    }

    fn int_val(n: i64) -> Value {
        let mut t = ExactTracker::new(ExactBudget::default());
        Value::ExactInt(ExactBigInt::parse_str(&n.to_string(), &mut t).expect("exact int"))
    }

    fn row_to_segment_row(row: &Row) -> SegmentRow {
        let mut values = BTreeMap::new();
        for (k, v) in &row.fields {
            let cv = match v {
                Value::Null => CanonicalValue::Null,
                Value::Bool(b) => CanonicalValue::Bool(*b),
                Value::String(s) => CanonicalValue::String(s.clone()),
                Value::ExactInt(i) => {
                    CanonicalValue::ExactInt(ExactInt::parse(&i.to_canonical_string()).unwrap())
                }
                Value::ExactRational(_) => panic!("not needed in test row conversion"),
                Value::Binary64Finite(f) => CanonicalValue::Binary64Finite(*f),
            };
            values.insert(k.clone(), cv);
        }
        SegmentRow { values }
    }

    fn rfc11_customers() -> Vec<Row> {
        vec![
            Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("A".to_owned())),
                    ("region".to_owned(), Value::String("us-east".to_owned())),
                ]),
                vec!["ev:customer:A".to_owned()],
            ),
            Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("B".to_owned())),
                    ("region".to_owned(), Value::String("us-west".to_owned())),
                ]),
                vec!["ev:customer:B".to_owned()],
            ),
            Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("C".to_owned())),
                    ("region".to_owned(), Value::String("eu-west".to_owned())),
                ]),
                vec!["ev:customer:C".to_owned()],
            ),
        ]
    }

    fn rfc11_orders() -> Vec<Row> {
        vec![
            Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("1".to_owned())),
                    ("buyer".to_owned(), Value::String("A".to_owned())),
                    ("cents".to_owned(), int_val(100)),
                ]),
                vec!["ev:order:1".to_owned()],
            ),
            Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("2".to_owned())),
                    ("buyer".to_owned(), Value::String("A".to_owned())),
                    ("cents".to_owned(), int_val(200)),
                ]),
                vec!["ev:order:2".to_owned()],
            ),
            Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("3".to_owned())),
                    ("buyer".to_owned(), Value::Null),
                    ("cents".to_owned(), int_val(300)),
                ]),
                vec!["ev:order:3".to_owned()],
            ),
        ]
    }

    fn subject_binding(relation: &str, cut_digest: &str) -> JoinSubjectBinding {
        JoinSubjectBinding {
            relation: relation.to_owned(),
            layer: Layer::Silver,
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            native_cut_digest: cut_digest.to_owned(),
            cut_timestamp: ts(CUT_TIME),
            resolver_version: RESOLVER_VERSION.to_owned(),
            branch_id: BRANCH_MAIN.to_owned(),
        }
    }

    fn build_trust_and_verifier_for(
        relations: &[&str],
    ) -> (TrustSnapshot, String, OfflineJoinWitnessVerifier) {
        let mut verifier = OfflineJoinWitnessVerifier::new();
        let active_key_digest = verifier
            .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
            .expect("register active key");
        let scope = AuthorityScope {
            allowed_authority_kinds: vec![AuthorityKind::Attested, AuthorityKind::Reconstructed],
            allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
            allowed_providers: vec![PROVIDER_KIND.to_owned()],
            allowed_namespaces: vec![NAMESPACE.to_owned()],
            allowed_audiences: vec![AUDIENCE.to_owned()],
            allowed_layers: vec![Layer::Silver],
            allowed_relations: relations.iter().map(|r| (*r).to_owned()).collect(),
            allowed_claim_kinds: vec![
                CompletenessKind::CompleteRelation,
                CompletenessKind::CompleteKeySet,
                CompletenessKind::EmptyCompleteRange,
            ],
            allowed_scope_digests: Vec::new(),
        };
        let snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "snap-v05-2026".to_owned(),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: ISSUER_ID.to_owned(),
                scope,
                pinned_keys: vec![TrustedKey {
                    key_id: KEY_ID.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest: active_key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some(VALID_FROM.to_owned()),
                valid_until: Some(VALID_UNTIL.to_owned()),
                revoked: false,
            }],
            revoked_issuers: Vec::new(),
            revoked_key_ids: Vec::new(),
            snapshot_digest: None,
        };
        let digest = trust_snapshot_digest_hex(&snapshot).expect("snapshot digest");
        (snapshot, digest, verifier)
    }

    fn checked_auth_for(
        relations: &[&str],
        policy: DiagnosticDisclosurePolicy,
    ) -> CheckedAuthorization {
        CheckedAuthorization {
            audience: AUDIENCE.to_owned(),
            grant: AudienceGrant::Entitled,
            population_scope: POPULATION_SCOPE.to_owned(),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ]),
            authorized_relations: relations.iter().map(|s| (*s).to_owned()).collect(),
            disclosure_policy: policy,
        }
    }

    struct TestHarness {
        pair: CheckedCatalogPair,
        snapshot: TrustSnapshot,
        snapshot_digest: String,
        verifier: OfflineJoinWitnessVerifier,
        auth: CheckedAuthorization,
    }

    impl TestHarness {
        fn default_customer_order() -> Self {
            let pair = load_checked_catalog_pair_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)
                .expect("customer/order catalog pair");
            Self::from_pair(pair, &["Customer", "Order"])
        }

        fn from_pair(pair: CheckedCatalogPair, relations: &[&str]) -> Self {
            let (snapshot, snapshot_digest, verifier) = build_trust_and_verifier_for(relations);
            Self {
                pair,
                snapshot,
                snapshot_digest,
                verifier,
                auth: checked_auth_for(relations, DiagnosticDisclosurePolicy::FullInternal),
            }
        }

        fn pinned_pair(&self) -> PinnedCatalogPair {
            PinnedCatalogPair::new(self.pair.base_digest(), self.pair.companion_digest())
                .expect("pinned pair")
        }

        fn producer_auth(&self) -> JoinEvidenceProducerAuth {
            JoinEvidenceProducerAuth {
                issuer_id: ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: self.snapshot_digest.clone(),
                valid_from: ts(VALID_FROM),
                valid_until: ts(VALID_UNTIL),
                signing_mode: JoinProducerSigningMode::Attested {
                    key_id: KEY_ID.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    secret_hex: SECRET_HEX.to_owned(),
                },
            }
        }

        fn produce_and_admit_tables(
            &self,
            ir: &QueryIrV2,
            tables: &[(&str, &[Row])],
            mode: JoinMatchCoverageMode,
        ) -> (ProducedJoinEvidence, CheckedJoinExecutionContext) {
            let (left_rel, right_rel) = (
                ir.join_node().left.scan_relation().name.as_str(),
                ir.join_node().right.scan_relation().name.as_str(),
            );
            let left_subject = subject_binding(left_rel, CUT_A);
            let right_subject = subject_binding(right_rel, CUT_A);
            let join_auth = JoinAuthorizationPolicy::allow(
                &ir.join_node().relationship,
                ir.join_node().kind,
                ir.join_node().direction,
            );

            let mut ev_provider = CutBoundJoinProvider::new(
                PROVIDER_KIND,
                NAMESPACE,
                CUT_A,
                ts(CUT_TIME),
                RESOLVER_VERSION,
                BRANCH_MAIN,
            )
            .expect("ev provider");
            for (name, rows) in tables {
                ev_provider
                    .insert_relation(*name, rows.iter().map(row_to_segment_row).collect())
                    .unwrap();
            }
            let spy = CountingJoinProvider::new(&ev_provider);
            let prod_auth = self.producer_auth();
            let cancelled = AtomicBool::new(false);

            let produced = produce_join_evidence(
                &JoinProducerRequest {
                    ir,
                    catalog_pair: &self.pair,
                    left_subject: &left_subject,
                    right_subject: &right_subject,
                    join_authorization: &join_auth,
                    checked_authorization: &self.auth,
                    desired_mode: mode,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &prod_auth,
                    cancelled: &cancelled,
                },
                &spy,
            )
            .expect("produce_join_evidence must succeed");

            let right_full = produced.right_full_witness.as_ref().map(|(w, p)| (w, p));
            let outcome = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir,
                    catalog_pair: &self.pair,
                    left_subject: &left_subject,
                    right_subject: &right_subject,
                    join_authorization: &join_auth,
                    checked_authorization: &self.auth,
                    trust_snapshot: &self.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts(EVAL_TIME),
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &produced.left_witness,
                        proof: &produced.left_proof,
                        rows: &produced.left_rows,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &produced.match_witness,
                        proof: &produced.match_proof,
                        full_right_coverage: right_full,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &self.verifier,
                &self.verifier,
            );
            let CheckedJoinAdmissionOutcome::Admitted(ctx) = outcome else {
                panic!("expected Admitted, got {outcome:?}");
            };
            (produced, *ctx)
        }

        fn produce_and_admit(
            &self,
            ir: &QueryIrV2,
            customers: &[Row],
            orders: &[Row],
            mode: JoinMatchCoverageMode,
        ) -> (ProducedJoinEvidence, CheckedJoinExecutionContext) {
            self.produce_and_admit_tables(ir, &[("Customer", customers), ("Order", orders)], mode)
        }

        fn run_anti_join_tables(
            &self,
            ir: &QueryIrV2,
            checked: &CheckedJoinExecutionContext,
            witness: &JoinMatchWitness,
            tables: Vec<(&str, Vec<Row>)>,
            scopes: &[&str],
            budget: AntiJoinBudget,
        ) -> (
            Result<AntiJoinOutcome, AntiJoinError>,
            ScanSpyProvider<InMemoryCutProvider>,
        ) {
            let mut inner = InMemoryCutProvider::new();
            for (name, rows) in tables {
                inner.insert(CUT_A, name, rows);
            }
            let spy = ScanSpyProvider::new(inner);

            let left_subject = subject_binding(checked.typed_plan().left_relation(), CUT_A);
            let right_subject = subject_binding(checked.typed_plan().right_relation(), CUT_A);
            let pinned = self.pinned_pair();
            let join_auth = JoinAuthorizationPolicy::allow(
                &ir.join_node().relationship,
                ir.join_node().kind,
                ir.join_node().direction,
            );
            let cancelled = AtomicBool::new(false);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_subject,
                right_subject: &right_subject,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &self.auth,
                trust_snapshot_digest: &self.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &cancelled,
            };
            let exec_ctx = ExecContext::with_scopes(scopes.iter().copied());
            let req = AntiJoinDispatchRequest {
                checked,
                match_witness: witness,
                ir,
                contracts: &contracts,
                exec_ctx: &exec_ctx,
                budget,
            };
            let res = execute_anti_join(&req, &spy);
            (res, spy)
        }

        fn run_anti_join(
            &self,
            ir: &QueryIrV2,
            checked: &CheckedJoinExecutionContext,
            witness: &JoinMatchWitness,
            customers: Vec<Row>,
            orders: Vec<Row>,
            budget: AntiJoinBudget,
        ) -> (
            Result<AntiJoinOutcome, AntiJoinError>,
            ScanSpyProvider<InMemoryCutProvider>,
        ) {
            self.run_anti_join_tables(
                ir,
                checked,
                witness,
                vec![("Customer", customers), ("Order", orders)],
                &["Customer", "Order"],
                budget,
            )
        }
    }

    fn reverse_anti_ir(pair: &CheckedCatalogPair) -> QueryIrV2 {
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: pair.companion_digest().to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Anti,
                relationship: "purchase".to_owned(),
                direction: JoinDirection::Reverse,
                left: JoinOperand::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "Customer".to_owned(),
                        schema_digest: None,
                    },
                },
                right: JoinOperand::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "Order".to_owned(),
                        schema_digest: None,
                    },
                },
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "id".to_owned(),
                    right_field: "buyer".to_owned(),
                }],
            }),
        }
    }

    fn forward_anti_ir(pair: &CheckedCatalogPair) -> QueryIrV2 {
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: pair.companion_digest().to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Anti,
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
            }),
        }
    }

    /// Independent nested-loop existence oracle over complete left/right bags (`RFC-11` §J06).
    /// Returns qualifying left grain IDs sorted canonically alongside whether each qualified via NULL key.
    fn nested_loop_anti_oracle(
        left: &[Row],
        right: &[Row],
        grain_field: &str,
        key_pairs: &[(&str, &str)],
    ) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        for lrow in left {
            let grain = match lrow.fields.get(grain_field) {
                Some(Value::String(s)) => s.clone(),
                other => panic!("oracle expects string grain, got {other:?}"),
            };
            let has_null = key_pairs
                .iter()
                .any(|(lf, _)| matches!(lrow.fields.get(*lf), Some(Value::Null)));
            if has_null {
                out.push((grain, true));
                continue;
            }
            let exists = right.iter().any(|rrow| {
                key_pairs.iter().all(|(lf, rf)| {
                    let lv = lrow.fields.get(*lf).expect("left key present");
                    let rv = rrow.fields.get(*rf).expect("right key present");
                    !matches!(rv, Value::Null) && lv == rv
                })
            });
            if !exists {
                out.push((grain, false));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[expect(
        clippy::too_many_lines,
        reason = "inline declarative catalog JSON fixture for status-filtered orders"
    )]
    fn status_catalog_pair() -> CheckedCatalogPair {
        let base_json = serde_json::to_string(&json!({
            "format": "wesley-data-catalog/v2",
            "semanticProfile": "ken.semantic/v1",
            "numericProfiles": ["bunny.exact/v1", "ken.binary64.finite/v1"],
            "lawIds": ["D01", "D02", "D03", "D04", "D05", "D06", "S01"],
            "relations": [
                {
                    "name": "Customer",
                    "layer": "silver",
                    "grain": ["id"],
                    "fields": [
                        {
                            "id": "id",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "CustomerId",
                                "unit": "id",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "region",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "RegionCode",
                                "unit": "code",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        }
                    ]
                },
                {
                    "name": "Order",
                    "layer": "silver",
                    "grain": ["id"],
                    "fields": [
                        {
                            "id": "id",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "OrderId",
                                "unit": "id",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "buyer",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "CustomerId",
                                "unit": "id",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "status",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "OrderStatus",
                                "unit": "code",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "cents",
                            "physicalType": "Int64",
                            "semanticType": {
                                "quantityKind": "OrderAmountCents",
                                "unit": "cent",
                                "currency": "USD",
                                "temporalRole": null,
                                "law": "SUM",
                                "additiveAcross": ["id"],
                                "zeroDenominator": null
                            }
                        }
                    ]
                }
            ]
        }))
        .unwrap();
        let base_doc = ken_catalog::load_catalog_v2_json(&base_json).unwrap();
        let base_digest = ken_catalog::catalog_digest_hex(&base_doc).unwrap();
        let comp_json = serde_json::to_string(&json!({
            "format": "ken.evidence-catalog/v1",
            "baseCatalogDigest": base_digest,
            "relations": {
                "Customer": {
                    "privacyUnit": { "domain": "storeA.customer/v1", "key": ["id"] },
                    "fields": {
                        "id": { "nullable": false, "domain": "storeA.customer/v1", "roles": ["pseudonymous"] },
                        "region": { "nullable": false, "domain": null, "roles": ["quasi"] }
                    }
                },
                "Order": {
                    "privacyUnit": { "domain": "storeA.customer/v1", "key": ["buyer"] },
                    "fields": {
                        "id": { "nullable": false, "domain": "storeA.order/v1", "roles": ["pseudonymous"] },
                        "buyer": { "nullable": true, "domain": "storeA.customer/v1", "roles": ["pseudonymous"] },
                        "status": { "nullable": false, "domain": null, "roles": ["quasi"] },
                        "cents": { "nullable": false, "domain": null, "roles": ["sensitive"] }
                    }
                }
            },
            "relationships": {
                "purchase": {
                    "from": { "relation": "Order", "key": ["buyer"] },
                    "to": { "relation": "Customer", "key": ["id"] },
                    "cardinality": "MANY_TO_ONE",
                    "alignment": "SAME_CUT",
                    "roles": ["sensitive"]
                }
            }
        }))
        .unwrap();
        load_checked_catalog_pair_json(&base_json, &comp_json).expect("status catalog pair")
    }

    #[expect(
        clippy::too_many_lines,
        reason = "inline declarative catalog JSON fixture for composite join keys"
    )]
    fn composite_key_catalog_pair() -> CheckedCatalogPair {
        let base_json = serde_json::to_string(&json!({
            "format": "wesley-data-catalog/v2",
            "semanticProfile": "ken.semantic/v1",
            "numericProfiles": ["bunny.exact/v1", "ken.binary64.finite/v1"],
            "lawIds": ["D01", "D02", "D03", "D04", "D05", "D06", "S01"],
            "relations": [
                {
                    "name": "Customer",
                    "layer": "silver",
                    "grain": ["tenant", "id"],
                    "fields": [
                        {
                            "id": "tenant",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "TenantId",
                                "unit": "id",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "id",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "CustomerId",
                                "unit": "id",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        }
                    ]
                },
                {
                    "name": "Order",
                    "layer": "silver",
                    "grain": ["id"],
                    "fields": [
                        {
                            "id": "id",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "OrderId",
                                "unit": "id",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "tenant",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "TenantId",
                                "unit": "id",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "buyer",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "CustomerId",
                                "unit": "id",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "cents",
                            "physicalType": "Int64",
                            "semanticType": {
                                "quantityKind": "OrderAmountCents",
                                "unit": "cent",
                                "currency": "USD",
                                "temporalRole": null,
                                "law": "SUM",
                                "additiveAcross": ["id"],
                                "zeroDenominator": null
                            }
                        }
                    ]
                }
            ]
        }))
        .unwrap();
        let base_doc = ken_catalog::load_catalog_v2_json(&base_json).unwrap();
        let base_digest = ken_catalog::catalog_digest_hex(&base_doc).unwrap();
        let comp_json = serde_json::to_string(&json!({
            "format": "ken.evidence-catalog/v1",
            "baseCatalogDigest": base_digest,
            "relations": {
                "Customer": {
                    "privacyUnit": { "domain": "multi.customer/v1", "key": ["tenant", "id"] },
                    "fields": {
                        "tenant": { "nullable": false, "domain": "multi.tenant/v1", "roles": ["quasi"] },
                        "id": { "nullable": false, "domain": "multi.customer/v1", "roles": ["pseudonymous"] }
                    }
                },
                "Order": {
                    "privacyUnit": { "domain": "multi.customer/v1", "key": ["tenant", "buyer"] },
                    "fields": {
                        "id": { "nullable": false, "domain": "multi.order/v1", "roles": ["pseudonymous"] },
                        "tenant": { "nullable": true, "domain": "multi.tenant/v1", "roles": ["quasi"] },
                        "buyer": { "nullable": true, "domain": "multi.customer/v1", "roles": ["pseudonymous"] },
                        "cents": { "nullable": false, "domain": null, "roles": ["sensitive"] }
                    }
                }
            },
            "relationships": {
                "purchase": {
                    "from": { "relation": "Order", "key": ["tenant", "buyer"] },
                    "to": { "relation": "Customer", "key": ["tenant", "id"] },
                    "cardinality": "MANY_TO_ONE",
                    "alignment": "SAME_CUT",
                    "roles": ["sensitive"]
                }
            }
        }))
        .unwrap();
        load_checked_catalog_pair_json(&base_json, &comp_json).expect("composite catalog pair")
    }

    fn permutations_3<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        assert_eq!(items.len(), 3);
        let idxs = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        idxs.iter()
            .map(|p| p.iter().map(|&i| items[i].clone()).collect())
            .collect()
    }

    /// Deterministic `SplitMix64` PRNG for seeded fuzz/stress tests (zero external deps).
    struct SeededRng(u64);

    impl SeededRng {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            usize::try_from(self.next_u64() % (bound as u64)).unwrap()
        }
    }

    mod golden {
        use super::*;

        // Oracle: RFC-11 §J06 & flyingrobots/ken#124 Acceptance — Reverse anti emits B and C once each despite two orders for A.
        #[test]
        fn reverse_anti_emits_b_and_c_once_each_despite_two_orders_for_a() {
            let h = TestHarness::default_customer_order();
            let ir = reverse_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let orders = rfc11_orders();
            let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[]).unwrap();

            let oracle = nested_loop_anti_oracle(&customers, &orders, "id", &[("id", "buyer")]);
            assert_eq!(
                oracle,
                vec![("B".to_owned(), false), ("C".to_owned(), false)]
            );

            for mode in [
                JoinMatchCoverageMode::FullRightRelation,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            ] {
                let (produced, checked) = h.produce_and_admit(&ir, &customers, &orders, mode);
                let (res, spy) = h.run_anti_join(
                    &ir,
                    &checked,
                    &produced.match_witness,
                    customers.clone(),
                    orders.clone(),
                    AntiJoinBudget::DEFAULT,
                );
                let outcome = res.expect("reverse anti-join must succeed");
                assert_eq!(spy.scan_count(), 2);
                assert_eq!(outcome.stats.left_scan_count, 1);
                assert_eq!(outcome.stats.right_scan_count, 1);
                assert_eq!(outcome.stats.witnessed_absence_rows, 2);
                assert_eq!(outcome.stats.null_key_rows, 0);
                assert_eq!(outcome.stats.matched_rows_dropped, 1);

                let emitted: Vec<(String, bool)> = outcome
                    .rows
                    .iter()
                    .map(|r| {
                        let id = match r.fields.get("id") {
                            Some(Value::String(s)) => s.clone(),
                            other => panic!("expected string id, got {other:?}"),
                        };
                        let basis = r.absence_basis().expect("row-level absence basis");
                        let w = basis
                            .as_witnessed_zero_match()
                            .expect("nonbuyer must carry WitnessedZeroMatch");
                        assert_eq!(w.match_witness_digest, checked.match_witness_digest());
                        assert_eq!(w.empty_right_bag_digest, empty_bag_digest);
                        assert_eq!(w.coverage_mode, mode);
                        assert_eq!(w.relationship, "purchase");
                        assert_eq!(w.direction, JoinDirection::Reverse);
                        assert_eq!(
                            w.key,
                            JoinKeyTuple::new(vec![JoinKeyScalar::string(&id).unwrap()]).unwrap()
                        );
                        assert_eq!(r.evidence_refs, vec![format!("ev:customer:{id}")]);
                        (id, basis.is_null_key())
                    })
                    .collect();
                assert_eq!(emitted, oracle);
            }
        }

        // Oracle: RFC-11 §J06 & flyingrobots/ken#124 Acceptance — Forward anti emits only order 3.
        #[test]
        fn forward_anti_emits_only_order_3_with_null_key_basis() {
            let h = TestHarness::default_customer_order();
            let ir = forward_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let orders = rfc11_orders();

            let oracle = nested_loop_anti_oracle(&orders, &customers, "id", &[("buyer", "id")]);
            assert_eq!(oracle, vec![("3".to_owned(), true)]);

            for mode in [
                JoinMatchCoverageMode::FullRightRelation,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            ] {
                let (produced, checked) = h.produce_and_admit(&ir, &customers, &orders, mode);
                let (res, spy) = h.run_anti_join(
                    &ir,
                    &checked,
                    &produced.match_witness,
                    customers.clone(),
                    orders.clone(),
                    AntiJoinBudget::DEFAULT,
                );
                let outcome = res.expect("forward anti-join must succeed");
                assert_eq!(spy.scan_count(), 2);
                assert_eq!(outcome.rows.len(), 1);
                assert_eq!(outcome.stats.witnessed_absence_rows, 0);
                assert_eq!(outcome.stats.null_key_rows, 1);
                assert_eq!(outcome.stats.matched_rows_dropped, 2);

                let row = &outcome.rows[0];
                assert_eq!(row.fields.get("id"), Some(&Value::String("3".to_owned())));
                assert_eq!(row.fields.get("buyer"), Some(&Value::Null));
                assert_eq!(row.fields.get("cents"), Some(&int_val(300)));
                assert_eq!(row.evidence_refs, vec!["ev:order:3".to_owned()]);
                let basis = row
                    .absence_basis()
                    .expect("row basis")
                    .as_null_key()
                    .expect("order 3 must carry NullKey basis");
                assert_eq!(basis.null_key_fields, vec!["buyer".to_owned()]);
                assert_eq!(basis.relationship, "purchase");
                assert_eq!(basis.direction, JoinDirection::Forward);
            }
        }

        // Oracle: RFC-11 §J05-§J06 — Forward anti distinguishes genuine NullKey (order 3) from WitnessedZeroMatch (order 4 for buyer D).
        #[test]
        fn forward_anti_distinguishes_null_key_from_witnessed_zero_match() {
            let h = TestHarness::default_customer_order();
            let ir = forward_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let mut orders = rfc11_orders();
            orders.push(Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("4".to_owned())),
                    ("buyer".to_owned(), Value::String("D".to_owned())),
                    ("cents".to_owned(), int_val(400)),
                ]),
                vec!["ev:order:4".to_owned()],
            ));

            let oracle = nested_loop_anti_oracle(&orders, &customers, "id", &[("buyer", "id")]);
            assert_eq!(
                oracle,
                vec![("3".to_owned(), true), ("4".to_owned(), false)]
            );

            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let (res, _) = h.run_anti_join(
                &ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            let outcome = res.expect("forward anti with null + zero-match key must succeed");
            assert_eq!(outcome.rows.len(), 2);
            assert_eq!(outcome.stats.null_key_rows, 1);
            assert_eq!(outcome.stats.witnessed_absence_rows, 1);
            assert!(outcome.rows[0].absence_basis().unwrap().is_null_key());
            let w4 = outcome.rows[1]
                .absence_basis()
                .unwrap()
                .as_witnessed_zero_match()
                .expect("order 4 must carry WitnessedZeroMatch");
            assert_eq!(
                w4.key,
                JoinKeyTuple::new(vec![JoinKeyScalar::string("D").unwrap()]).unwrap()
            );
        }

        // Oracle: RFC-11 §J05-§J06 — Preserve each distinct left grain even when projection makes rows identical.
        #[test]
        fn reverse_anti_preserves_distinct_left_grains_across_identical_projections() {
            let h = TestHarness::default_customer_order();
            let mut ir = reverse_anti_ir(&h.pair);
            ir.root = QueryNodeV2::Project {
                input: Box::new(ir.root),
                fields: vec![ProjectedFieldV2 {
                    alias: "region".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            };

            let customers = vec![
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("A".to_owned())),
                        ("region".to_owned(), Value::String("us-east".to_owned())),
                    ]),
                    vec!["ev:customer:A".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("B".to_owned())),
                        ("region".to_owned(), Value::String("us-west".to_owned())),
                    ]),
                    vec!["ev:customer:B".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("C".to_owned())),
                        ("region".to_owned(), Value::String("us-west".to_owned())),
                    ]),
                    vec!["ev:customer:C".to_owned()],
                ),
            ];
            let orders = rfc11_orders();

            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let (res, _) = h.run_anti_join(
                &ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            let outcome = res.expect("projected reverse anti must preserve both grains");
            assert_eq!(outcome.rows.len(), 2);
            assert_eq!(outcome.rows[0].fields, outcome.rows[1].fields);
            assert_eq!(
                outcome.rows[0].left_grain().unwrap()[0].value,
                Value::String("B".to_owned())
            );
            assert_eq!(
                outcome.rows[1].left_grain().unwrap()[0].value,
                Value::String("C".to_owned())
            );
            assert_ne!(
                outcome.rows[0].absence_basis(),
                outcome.rows[1].absence_basis()
            );
        }

        // Oracle: RFC-11 §J05-§J06 — Post-join Filter, Group, Sort, Limit preserve absence lineage and deterministic tie-break.
        #[test]
        fn post_join_filter_group_sort_limit_preserve_absence_bases_and_left_lineage() {
            let h = TestHarness::default_customer_order();
            let base_join = reverse_anti_ir(&h.pair).root;
            let filtered_join = QueryNodeV2::Filter {
                input: Box::new(base_join),
                predicate: ExprV2::Compare {
                    cmp: CompareOp::Ne,
                    left: Box::new(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    right: Box::new(ExprV2::Literal {
                        value: LiteralValue::String("ap-south".to_owned()),
                    }),
                },
            };
            let group_ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: h.pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Limit {
                    count: 1,
                    input: Box::new(QueryNodeV2::Sort {
                        keys: vec![SortKeyV2 {
                            expr: ExprV2::AliasRef {
                                alias: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            direction: SortDirection::Desc,
                            nulls: NullsOrder::Last,
                        }],
                        input: Box::new(QueryNodeV2::Group {
                            input: Box::new(filtered_join),
                            keys: vec![GroupKeyV2 {
                                alias: "region".to_owned(),
                                expr: ExprV2::JoinField {
                                    side: JoinSide::Left,
                                    field_id: "region".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                            }],
                            measures: vec![MeasureV2 {
                                alias: "nonbuyer_count".to_owned(),
                                op: AggregateOp::Count,
                                expr: None,
                                semantic_type: SemanticType::ExactInt,
                            }],
                        }),
                    }),
                },
            };

            let customers = rfc11_customers();
            let orders = rfc11_orders();
            let (produced, checked) = h.produce_and_admit(
                &group_ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let (res, _) = h.run_anti_join(
                &group_ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            let outcome = res.expect("grouped + sorted + limited anti-join must succeed");
            assert_eq!(outcome.rows.len(), 1);
            let top = &outcome.rows[0];
            assert_eq!(
                top.fields.get("region"),
                Some(&Value::String("us-west".to_owned()))
            );
            assert_eq!(top.fields.get("nonbuyer_count"), Some(&int_val(1)));
            assert_eq!(top.evidence_refs, vec!["ev:customer:B".to_owned()]);
            match &top.absence {
                AntiJoinRowBasis::Grouped {
                    contributing_grains,
                    bases,
                } => {
                    assert_eq!(contributing_grains.len(), 1);
                    assert_eq!(bases.len(), 1);
                    assert!(bases[0].is_witnessed_zero_match());
                }
                AntiJoinRowBasis::Row { .. } => panic!("expected Grouped absence basis"),
            }
        }

        // Oracle: RFC-11 §J04 — Proven empty complete left input L executes ZERO right scans.
        #[test]
        fn empty_left_executes_zero_right_scans() {
            let h = TestHarness::default_customer_order();
            let mut ir = reverse_anti_ir(&h.pair);
            ir.root = QueryNodeV2::Join(JoinNode {
                left: JoinOperand::Filter {
                    input: Box::new(ir.join_node().left.clone()),
                    predicate: Expr::Compare {
                        cmp: CompareOp::Eq,
                        left: Box::new(Expr::Field {
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        right: Box::new(Expr::Literal {
                            value: LiteralValue::String("antarctica".to_owned()),
                        }),
                    },
                },
                ..ir.join_node().clone()
            });

            let customers = rfc11_customers();
            let orders = rfc11_orders();
            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            assert_eq!(
                checked.coverage_mode(),
                JoinMatchCoverageMode::EmptyLeftNoScan
            );
            let (res, spy) = h.run_anti_join(
                &ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            let outcome = res.expect("empty-left anti-join must succeed");
            assert_eq!(outcome.rows.len(), 0);
            assert_eq!(outcome.stats.left_scan_count, 1);
            assert_eq!(outcome.stats.right_scan_count, 0);
            assert_eq!(spy.scan_count(), 1);
        }

        // Oracle: RFC-11 §intro — Narrower question explicitly scoped to shipped orders answers under a distinct query ID.
        #[test]
        fn shipped_only_scoped_query_answers_narrower_question_under_distinct_query_id() {
            let pair = status_catalog_pair();
            let h = TestHarness::from_pair(pair.clone(), &["Customer", "Order"]);
            let all_orders_ir = reverse_anti_ir(&pair);
            let mut shipped_orders_ir = reverse_anti_ir(&pair);
            shipped_orders_ir.root = QueryNodeV2::Join(JoinNode {
                right: JoinOperand::Filter {
                    input: Box::new(shipped_orders_ir.join_node().right.clone()),
                    predicate: Expr::Compare {
                        cmp: CompareOp::Eq,
                        left: Box::new(Expr::Field {
                            field_id: "status".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        right: Box::new(Expr::Literal {
                            value: LiteralValue::String("shipped".to_owned()),
                        }),
                    },
                },
                ..shipped_orders_ir.join_node().clone()
            });

            assert_ne!(
                query_ir_v2_digest_hex(&all_orders_ir).unwrap(),
                query_ir_v2_digest_hex(&shipped_orders_ir).unwrap()
            );

            let customers = rfc11_customers();
            let orders = vec![
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("1".to_owned())),
                        ("buyer".to_owned(), Value::String("A".to_owned())),
                        ("status".to_owned(), Value::String("shipped".to_owned())),
                        ("cents".to_owned(), int_val(100)),
                    ]),
                    vec!["ev:order-status:1".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("2".to_owned())),
                        ("buyer".to_owned(), Value::String("B".to_owned())),
                        ("status".to_owned(), Value::String("pending".to_owned())),
                        ("cents".to_owned(), int_val(200)),
                    ]),
                    vec!["ev:order-status:2".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("3".to_owned())),
                        ("buyer".to_owned(), Value::Null),
                        ("status".to_owned(), Value::String("shipped".to_owned())),
                        ("cents".to_owned(), int_val(300)),
                    ]),
                    vec!["ev:order-status:3".to_owned()],
                ),
            ];

            let (produced, checked) = h.produce_and_admit(
                &shipped_orders_ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let (res, _) = h.run_anti_join(
                &shipped_orders_ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            let outcome = res.expect("explicitly scoped shipped-only anti-join must succeed");
            let ids: Vec<String> = outcome
                .rows
                .iter()
                .map(|r| match r.fields.get("id") {
                    Some(Value::String(s)) => s.clone(),
                    other => panic!("expected id string, got {other:?}"),
                })
                .collect();
            assert_eq!(ids, vec!["B".to_owned(), "C".to_owned()]);
            assert_eq!(
                outcome.query_ir_digest,
                query_ir_v2_digest_hex(&shipped_orders_ir).unwrap()
            );
        }

        // Oracle: RFC-11 §J08 — All 36 input permutations yield identical canonical output and digest.
        #[test]
        fn all_36_input_permutations_produce_identical_canonical_anti_join_output() {
            let h = TestHarness::default_customer_order();
            let base_customers = rfc11_customers();
            let base_orders = rfc11_orders();

            for ir in [reverse_anti_ir(&h.pair), forward_anti_ir(&h.pair)] {
                let (produced, checked) = h.produce_and_admit(
                    &ir,
                    &base_customers,
                    &base_orders,
                    JoinMatchCoverageMode::FullRightRelation,
                );
                let mut baseline_digest: Option<String> = None;
                let mut baseline_rows = None;
                for cust_perm in permutations_3(&base_customers) {
                    for ord_perm in permutations_3(&base_orders) {
                        let (res, _) = h.run_anti_join(
                            &ir,
                            &checked,
                            &produced.match_witness,
                            cust_perm.clone(),
                            ord_perm,
                            AntiJoinBudget::DEFAULT,
                        );
                        let outcome = res.expect("permuted anti-join must succeed");
                        let digest = canonical_anti_join_rows_digest_hex(&outcome.rows).unwrap();
                        if let Some(ref expected) = baseline_digest {
                            assert_eq!(&digest, expected);
                            assert_eq!(Some(&outcome.rows), baseline_rows.as_ref());
                        } else {
                            baseline_digest = Some(digest);
                            baseline_rows = Some(outcome.rows);
                        }
                    }
                }
                assert!(baseline_digest.is_some());
            }
        }

        // Oracle: flyingrobots/ken#124 DoD — Direction-by-multiplicity table matches negative-evidence fixture.
        #[test]
        fn direction_by_multiplicity_table_matches_j06_fixture() {
            let doc: JsonValue = serde_json::from_str(J06_FIXTURE_JSON).expect("parse J06 fixture");
            let fixture_rules: Vec<AntiJoinMultiplicityRule> =
                serde_json::from_value(doc["directionByMultiplicityTable"].clone())
                    .expect("deserialize fixture direction-by-multiplicity table");
            assert_eq!(ANTI_JOIN_DIRECTION_MULTIPLICITY_TABLE.len(), 12);
            assert_eq!(
                fixture_rules.as_slice(),
                ANTI_JOIN_DIRECTION_MULTIPLICITY_TABLE
            );
        }
    }

    mod boundary {
        use super::*;

        // Oracle: flyingrobots/ken#124 Acceptance — A withheld buyer cannot produce the null-key result.
        #[test]
        fn withheld_buyer_cannot_produce_null_key_result() {
            let h = TestHarness::default_customer_order();
            let ir = forward_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let valid_orders = rfc11_orders();

            // 1. At V03 admission: Order 3 with withheld `buyer` column (absent, NOT Value::Null).
            let mut orders_withheld = rfc11_orders();
            orders_withheld[2].fields.remove("buyer");
            let (produced_valid, checked_valid) = h.produce_and_admit(
                &ir,
                &customers,
                &valid_orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let left_sub = subject_binding("Order", CUT_A);
            let right_sub = subject_binding("Customer", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Forward);
            let withheld_seg_rows: Vec<SegmentRow> =
                orders_withheld.iter().map(row_to_segment_row).collect();
            let (withheld_content_digest, _) =
                canonical_segment_rows_digest_hex(&withheld_seg_rows)
                    .expect("canonical withheld rows digest");
            let mut withheld_left_witness = produced_valid.left_witness.clone();
            withheld_left_witness.covered_content_digests = vec![withheld_content_digest];
            withheld_left_witness.witness_digest = None;
            let withheld_w_digest =
                witness_digest_hex(&withheld_left_witness).expect("withheld left witness digest");
            withheld_left_witness.witness_digest = Some(withheld_w_digest);
            let withheld_left_att = OfflineTrustVerifier::sign_attestation(
                &withheld_left_witness,
                &h.snapshot_digest,
                AUDIENCE,
                KEY_ID,
                KEN_HMAC_SHA256_ALG,
                SECRET_HEX,
            )
            .expect("sign withheld left witness");
            let withheld_left_proof = WitnessProof::Attestation(withheld_left_att);
            let admission_res = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left_sub,
                    right_subject: &right_sub,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot: &h.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts(EVAL_TIME),
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &withheld_left_witness,
                        proof: &withheld_left_proof,
                        rows: &withheld_seg_rows,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &produced_valid.match_witness,
                        proof: &produced_valid.match_proof,
                        full_right_coverage: None,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &h.verifier,
                &h.verifier,
            );
            match admission_res {
                CheckedJoinAdmissionOutcome::RequiresEvidence { reasons, .. } => {
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            JoinCoverageGapReason::WithheldKeyField { field_id, .. } if field_id == "buyer"
                        )),
                        "expected WithheldKeyField gap, got {reasons:?}"
                    );
                }
                other => panic!("expected RequiresEvidence(WithheldKeyField), got {other:?}"),
            }

            // 2. At V05 runtime execution: even with an admitted valid context, substituting a
            // runtime Order 3 row lacking `buyer` MUST fail closed (never emit NullKey!).
            let (exec_res, _) = h.run_anti_join(
                &ir,
                &checked_valid,
                &produced_valid.match_witness,
                customers,
                orders_withheld,
                AntiJoinBudget::DEFAULT,
            );
            let err = exec_res.expect_err("withheld buyer at runtime must be refused");
            assert!(
                matches!(
                    err,
                    AntiJoinError::WithheldKeyField {
                        side: JoinSide::Left,
                        ref field_id,
                        ..
                    } if field_id == "buyer"
                ),
                "expected WithheldKeyField(Left, buyer), got {err:?}"
            );
        }

        // Oracle: RFC-11 §J06 — Withheld right buyer in reverse anti cannot fabricate a nonbuyer.
        #[test]
        fn withheld_right_buyer_cannot_fabricate_reverse_nonbuyer() {
            let h = TestHarness::default_customer_order();
            let ir = reverse_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let orders = rfc11_orders();

            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );

            // Runtime Order 1 has its `buyer` column redacted/withheld instead of "A".
            let mut runtime_orders = rfc11_orders();
            runtime_orders[0].fields.remove("buyer");
            let (res, _) = h.run_anti_join(
                &ir,
                &checked,
                &produced.match_witness,
                customers,
                runtime_orders,
                AntiJoinBudget::DEFAULT,
            );
            let err = res.expect_err("withheld right buyer must refuse reverse anti-join");
            assert!(
                matches!(
                    err,
                    AntiJoinError::WithheldKeyField {
                        side: JoinSide::Right,
                        ..
                    }
                ),
                "expected WithheldKeyField(Right), got {err:?}"
            );
        }

        // Oracle: flyingrobots/ken#124 Test Plan (Edges & Fuzz) — Composite NULL vs withheld key.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "end-to-end composite-key partial/full NULL and withheld boundary contract"
        )]
        fn composite_key_distinguishes_partial_and_full_nulls_from_withheld_component() {
            let pair = composite_key_catalog_pair();
            let h = TestHarness::from_pair(pair.clone(), &["Customer", "Order"]);
            let ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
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
                            left_field: "tenant".to_owned(),
                            right_field: "tenant".to_owned(),
                        },
                        JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        },
                    ],
                }),
            };

            let customers = vec![Row::with_evidence(
                BTreeMap::from([
                    ("tenant".to_owned(), Value::String("t1".to_owned())),
                    ("id".to_owned(), Value::String("A".to_owned())),
                ]),
                vec!["ev:c:t1:A".to_owned()],
            )];
            let orders = vec![
                // Matched composite key
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("1".to_owned())),
                        ("tenant".to_owned(), Value::String("t1".to_owned())),
                        ("buyer".to_owned(), Value::String("A".to_owned())),
                        ("cents".to_owned(), int_val(100)),
                    ]),
                    vec!["ev:o:1".to_owned()],
                ),
                // Partial NULL: tenant = NULL, buyer = "A"
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("2".to_owned())),
                        ("tenant".to_owned(), Value::Null),
                        ("buyer".to_owned(), Value::String("A".to_owned())),
                        ("cents".to_owned(), int_val(200)),
                    ]),
                    vec!["ev:o:2".to_owned()],
                ),
                // Partial NULL: tenant = "t1", buyer = NULL
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("3".to_owned())),
                        ("tenant".to_owned(), Value::String("t1".to_owned())),
                        ("buyer".to_owned(), Value::Null),
                        ("cents".to_owned(), int_val(300)),
                    ]),
                    vec!["ev:o:3".to_owned()],
                ),
                // Full NULL: tenant = NULL, buyer = NULL
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("4".to_owned())),
                        ("tenant".to_owned(), Value::Null),
                        ("buyer".to_owned(), Value::Null),
                        ("cents".to_owned(), int_val(400)),
                    ]),
                    vec!["ev:o:4".to_owned()],
                ),
            ];

            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let (res, _) = h.run_anti_join(
                &ir,
                &checked,
                &produced.match_witness,
                customers.clone(),
                orders.clone(),
                AntiJoinBudget::DEFAULT,
            );
            let outcome = res.expect("composite null keys must succeed");
            assert_eq!(outcome.rows.len(), 3);
            assert_eq!(
                outcome.rows[0]
                    .absence_basis()
                    .unwrap()
                    .as_null_key()
                    .unwrap()
                    .null_key_fields,
                vec!["tenant".to_owned()]
            );
            assert_eq!(
                outcome.rows[1]
                    .absence_basis()
                    .unwrap()
                    .as_null_key()
                    .unwrap()
                    .null_key_fields,
                vec!["buyer".to_owned()]
            );
            assert_eq!(
                outcome.rows[2]
                    .absence_basis()
                    .unwrap()
                    .as_null_key()
                    .unwrap()
                    .null_key_fields,
                vec!["tenant".to_owned(), "buyer".to_owned()]
            );

            // Composite (tenant = NULL, buyer = <withheld>) MUST fail closed even though tenant is NULL!
            let mut withheld_composite = orders;
            withheld_composite[3].fields.remove("buyer");
            let (err_res, _) = h.run_anti_join(
                &ir,
                &checked,
                &produced.match_witness,
                customers,
                withheld_composite,
                AntiJoinBudget::DEFAULT,
            );
            assert!(
                matches!(
                    err_res,
                    Err(AntiJoinError::WithheldKeyField {
                        side: JoinSide::Left,
                        ref field_id,
                        ..
                    }) if field_id == "buyer"
                ),
                "NULL in first composite component must never mask withheld second component; got {err_res:?}"
            );
        }

        // Oracle: flyingrobots/ken#124 Acceptance & RFC-11 §intro — Coverage over shipped orders alone cannot prove absence of all orders.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "end-to-end shipped-only vs all-orders admission, dispatch, and runtime contract"
        )]
        fn shipped_only_coverage_cannot_prove_absence_of_all_orders() {
            let pair = status_catalog_pair();
            let h = TestHarness::from_pair(pair.clone(), &["Customer", "Order"]);
            let all_orders_ir = reverse_anti_ir(&pair);
            let mut shipped_orders_ir = reverse_anti_ir(&pair);
            shipped_orders_ir.root = QueryNodeV2::Join(JoinNode {
                right: JoinOperand::Filter {
                    input: Box::new(shipped_orders_ir.join_node().right.clone()),
                    predicate: Expr::Compare {
                        cmp: CompareOp::Eq,
                        left: Box::new(Expr::Field {
                            field_id: "status".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        right: Box::new(Expr::Literal {
                            value: LiteralValue::String("shipped".to_owned()),
                        }),
                    },
                },
                ..shipped_orders_ir.join_node().clone()
            });

            let customers = rfc11_customers();
            let all_orders = vec![
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("1".to_owned())),
                        ("buyer".to_owned(), Value::String("A".to_owned())),
                        ("status".to_owned(), Value::String("shipped".to_owned())),
                        ("cents".to_owned(), int_val(100)),
                    ]),
                    vec!["ev:o:1".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("2".to_owned())),
                        ("buyer".to_owned(), Value::String("B".to_owned())),
                        ("status".to_owned(), Value::String("pending".to_owned())),
                        ("cents".to_owned(), int_val(200)),
                    ]),
                    vec!["ev:o:2".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("3".to_owned())),
                        ("buyer".to_owned(), Value::Null),
                        ("status".to_owned(), Value::String("shipped".to_owned())),
                        ("cents".to_owned(), int_val(300)),
                    ]),
                    vec!["ev:o:3".to_owned()],
                ),
            ];
            let shipped_only_orders: Vec<Row> = all_orders
                .iter()
                .filter(|r| r.fields.get("status") == Some(&Value::String("shipped".to_owned())))
                .cloned()
                .collect();

            let (shipped_produced, shipped_checked) = h.produce_and_admit(
                &shipped_orders_ir,
                &customers,
                &all_orders,
                JoinMatchCoverageMode::FullRightRelation,
            );

            // (a) Presenting shipped-only witness to V03 admission for unfiltered all-orders anti-join -> Rejected!
            let left_sub = subject_binding("Customer", CUT_A);
            let right_sub = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let right_full = shipped_produced
                .right_full_witness
                .as_ref()
                .map(|(w, p)| (w, p));
            let admit_all_with_shipped = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &all_orders_ir,
                    catalog_pair: &pair,
                    left_subject: &left_sub,
                    right_subject: &right_sub,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot: &h.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts(EVAL_TIME),
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &shipped_produced.left_witness,
                        proof: &shipped_produced.left_proof,
                        rows: &shipped_produced.left_rows,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &shipped_produced.match_witness,
                        proof: &shipped_produced.match_proof,
                        full_right_coverage: right_full,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &h.verifier,
                &h.verifier,
            );
            match admit_all_with_shipped {
                CheckedJoinAdmissionOutcome::Rejected { reasons, .. } => {
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            JoinCoverageRejectionReason::PredicateMismatch {
                                side: JoinSide::Right,
                                ..
                            }
                        )),
                        "expected PredicateMismatch(Right), got {reasons:?}"
                    );
                }
                other => panic!("expected Rejected(PredicateMismatch), got {other:?}"),
            }

            // (b) Presenting shipped-only admitted context at V05 dispatch for all-orders IR -> ZERO scans!
            let (dispatch_err, spy_zero) = h.run_anti_join(
                &all_orders_ir,
                &shipped_checked,
                &shipped_produced.match_witness,
                customers.clone(),
                all_orders.clone(),
                AntiJoinBudget::DEFAULT,
            );
            assert_eq!(spy_zero.scan_count(), 0);
            assert!(matches!(
                dispatch_err,
                Err(AntiJoinError::Dispatch(
                    JoinDispatchError::PlanMismatch { .. }
                ))
            ));

            // (c) Admitting all-orders anti-join, then omitting pending orders at runtime (shipped-only partition)!
            // Without runtime bag verification, buyer B would look like a nonbuyer!
            for mode in [
                JoinMatchCoverageMode::FullRightRelation,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            ] {
                let (all_produced, all_checked) =
                    h.produce_and_admit(&all_orders_ir, &customers, &all_orders, mode);
                let (runtime_err, _) = h.run_anti_join(
                    &all_orders_ir,
                    &all_checked,
                    &all_produced.match_witness,
                    customers.clone(),
                    shipped_only_orders.clone(),
                    AntiJoinBudget::DEFAULT,
                );
                let err =
                    runtime_err.expect_err("omitted pending order partition must fail closed");
                assert!(
                    matches!(
                        err,
                        AntiJoinError::RuntimeContentMismatch {
                            side: JoinSide::Right,
                            ..
                        } | AntiJoinError::RuntimeBagCountMismatch { .. }
                            | AntiJoinError::RuntimeBagDigestMismatch { .. }
                    ),
                    "expected runtime right bag mismatch, got {err:?}"
                );
            }
        }

        // Oracle: RFC-11 §J06 — Missing or tampered absence witness, or non-anti plan, refused with ZERO scans.
        #[test]
        fn missing_or_tampered_absence_witness_and_non_anti_refused_with_zero_scans() {
            let h = TestHarness::default_customer_order();
            let ir = reverse_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let orders = rfc11_orders();
            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );

            // (a) Tamper match_witness by dropping zero-match key B
            let mut witness_missing_b = produced.match_witness.clone();
            witness_missing_b
                .key_multiplicities
                .retain(|m| m.key.components != vec![JoinKeyScalar::string("B").unwrap()]);
            let (err_missing_b, spy1) = h.run_anti_join(
                &ir,
                &checked,
                &witness_missing_b,
                customers.clone(),
                orders.clone(),
                AntiJoinBudget::DEFAULT,
            );
            assert_eq!(spy1.scan_count(), 0);
            assert!(matches!(
                err_missing_b,
                Err(AntiJoinError::TamperedAbsenceWitness { .. })
            ));

            // (b) Tamper match_witness by mutating zero-match empty bag digest
            let mut witness_bad_bag = produced.match_witness.clone();
            for m in &mut witness_bad_bag.key_multiplicities {
                if m.right_match_count == 0 {
                    m.right_bag_digest = "f".repeat(64);
                }
            }
            let (err_bad_bag, spy2) = h.run_anti_join(
                &ir,
                &checked,
                &witness_bad_bag,
                customers.clone(),
                orders.clone(),
                AntiJoinBudget::DEFAULT,
            );
            assert_eq!(spy2.scan_count(), 0);
            assert!(matches!(
                err_bad_bag,
                Err(AntiJoinError::TamperedAbsenceWitness { .. })
            ));

            // (c) Non-anti join (Left join) refused with UnsupportedJoinKind and ZERO scans
            let mut left_ir = forward_anti_ir(&h.pair);
            left_ir.root = QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Left,
                ..left_ir.join_node().clone()
            });
            let (left_produced, left_checked) = h.produce_and_admit(
                &left_ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let (err_non_anti, spy3) = h.run_anti_join(
                &left_ir,
                &left_checked,
                &left_produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            assert_eq!(spy3.scan_count(), 0);
            assert!(matches!(
                err_non_anti,
                Err(AntiJoinError::UnsupportedJoinKind {
                    found: JoinKind::Left
                })
            ));
        }

        // Oracle: RFC-11 §J05-§J06 — Forward multiplicity violation (duplicate customer A) rejected with zero output.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "verifies forward multiplicity rejection at both V03 admission and V05 execution"
        )]
        fn forward_multiplicity_violation_rejected_with_zero_output() {
            let h = TestHarness::default_customer_order();
            let ir = forward_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let orders = rfc11_orders();

            let mut dup_customers = rfc11_customers();
            dup_customers.push(Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("A".to_owned())),
                    ("region".to_owned(), Value::String("us-central".to_owned())),
                ]),
                vec!["ev:customer:A-dup".to_owned()],
            ));

            // (a) V03 admission rejects duplicate forward target A.
            let mut ev_provider = CutBoundJoinProvider::new(
                PROVIDER_KIND,
                NAMESPACE,
                CUT_A,
                ts(CUT_TIME),
                RESOLVER_VERSION,
                BRANCH_MAIN,
            )
            .unwrap();
            ev_provider
                .insert_relation(
                    "Customer",
                    dup_customers.iter().map(row_to_segment_row).collect(),
                )
                .unwrap();
            ev_provider
                .insert_relation("Order", orders.iter().map(row_to_segment_row).collect())
                .unwrap();
            let left_sub = subject_binding("Order", CUT_A);
            let right_sub = subject_binding("Customer", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Forward);
            let prod_auth = h.producer_auth();
            let cancelled = AtomicBool::new(false);
            let dup_produced = produce_join_evidence(
                &JoinProducerRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left_sub,
                    right_subject: &right_sub,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &prod_auth,
                    cancelled: &cancelled,
                },
                &ev_provider,
            )
            .unwrap();
            let outcome = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left_sub,
                    right_subject: &right_sub,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot: &h.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts(EVAL_TIME),
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &dup_produced.left_witness,
                        proof: &dup_produced.left_proof,
                        rows: &dup_produced.left_rows,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &dup_produced.match_witness,
                        proof: &dup_produced.match_proof,
                        full_right_coverage: None,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &h.verifier,
                &h.verifier,
            );
            assert!(matches!(
                outcome,
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                if reasons.iter().any(|r| matches!(
                    r,
                    JoinCoverageRejectionReason::ForwardCardinalityViolation {
                        observed_multiplicity: 2,
                        ..
                    }
                ))
            ));

            // (b) Runtime duplicate Customer A in V05 executor is also rejected with zero output (not even Order 3!).
            let (valid_produced, valid_checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let (runtime_err, _) = h.run_anti_join(
                &ir,
                &valid_checked,
                &valid_produced.match_witness,
                dup_customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            assert!(matches!(
                runtime_err,
                Err(AntiJoinError::ForwardMultiplicityViolation {
                    observed_multiplicity: 2,
                    ..
                })
            ));
        }

        // Oracle: RFC-11 §J04, §J08 — Stale token, cut drift, and revoked policy refuse with ZERO scans & redacted diagnostics.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "verifies stale token, misaligned cut, and revoked policy refusals with zero scans"
        )]
        fn stale_token_cut_drift_and_revoked_policy_refused_with_zero_scans() {
            let h = TestHarness::default_customer_order();
            let ir = reverse_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let orders = rfc11_orders();
            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );

            let mut inner = InMemoryCutProvider::new();
            inner.insert(CUT_A, "Customer", customers);
            inner.insert(CUT_A, "Order", orders);
            let spy = ScanSpyProvider::new(inner);
            let pinned = h.pinned_pair();
            let left_sub = subject_binding("Customer", CUT_A);
            let right_sub = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let cancelled = AtomicBool::new(false);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);

            // 1. Stale admission token (expired dispatch_time)
            let stale_contracts = CheckedJoinDispatchContracts {
                left_subject: &left_sub,
                right_subject: &right_sub,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &h.auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(EXPIRED_TIME),
                cancelled: &cancelled,
            };
            let err_stale = execute_anti_join(
                &AntiJoinDispatchRequest::with_default_budget(
                    &checked,
                    &produced.match_witness,
                    &ir,
                    &stale_contracts,
                    &exec_ctx,
                ),
                &spy,
            )
            .expect_err("expired dispatch time must be refused");
            assert_eq!(spy.scan_count(), 0);
            assert!(matches!(
                err_stale,
                AntiJoinError::Dispatch(JoinDispatchError::StaleAdmissionToken { .. })
            ));
            let redacted =
                err_stale.consumer_diagnostic(DiagnosticDisclosurePolicy::RedactedGeneric);
            assert!(!redacted.message.contains(CUT_A));
            assert!(!redacted.message.contains("2027"));

            // 2. Misaligned right cut with identical timestamp
            let right_cut_b = subject_binding("Order", CUT_B);
            let misaligned_contracts = CheckedJoinDispatchContracts {
                left_subject: &left_sub,
                right_subject: &right_cut_b,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &h.auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &cancelled,
            };
            let err_cut = execute_anti_join(
                &AntiJoinDispatchRequest::with_default_budget(
                    &checked,
                    &produced.match_witness,
                    &ir,
                    &misaligned_contracts,
                    &exec_ctx,
                ),
                &spy,
            )
            .expect_err("misaligned cut must be refused");
            assert_eq!(spy.scan_count(), 0);
            assert!(matches!(
                err_cut,
                AntiJoinError::Dispatch(JoinDispatchError::MisalignedCut {
                    same_timestamp: true,
                    ..
                })
            ));

            // 3. Revoked relationship authorization
            let deny_auth = JoinAuthorizationPolicy::deny_all();
            let denied_contracts = CheckedJoinDispatchContracts {
                left_subject: &left_sub,
                right_subject: &right_sub,
                catalog_pair: &pinned,
                join_authorization: &deny_auth,
                checked_authorization: &h.auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &cancelled,
            };
            let err_auth = execute_anti_join(
                &AntiJoinDispatchRequest::with_default_budget(
                    &checked,
                    &produced.match_witness,
                    &ir,
                    &denied_contracts,
                    &exec_ctx,
                ),
                &spy,
            )
            .expect_err("revoked relationship policy must be refused");
            assert_eq!(spy.scan_count(), 0);
            assert!(matches!(
                err_auth,
                AntiJoinError::Dispatch(JoinDispatchError::UnauthorizedRelationship { .. })
            ));
        }

        // Oracle: flyingrobots/ken#124 Approach — Retain absence basis without exposing right payloads or right lineage.
        #[test]
        fn right_payloads_and_right_lineage_never_exposed_in_anti_join_output() {
            let h = TestHarness::default_customer_order();
            let ir = reverse_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let orders = vec![
                Row::with_evidence(
                    BTreeMap::from([
                        (
                            "id".to_owned(),
                            Value::String("SECRET_ORDER_ID_1".to_owned()),
                        ),
                        ("buyer".to_owned(), Value::String("A".to_owned())),
                        ("cents".to_owned(), int_val(999_999)),
                    ]),
                    vec!["ev:secret-right-order-1".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        (
                            "id".to_owned(),
                            Value::String("SECRET_ORDER_ID_2".to_owned()),
                        ),
                        ("buyer".to_owned(), Value::Null),
                        ("cents".to_owned(), int_val(888_888)),
                    ]),
                    vec!["ev:secret-right-order-2".to_owned()],
                ),
            ];

            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let (res, _) = h.run_anti_join(
                &ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            let outcome = res.expect("reverse anti-join must succeed");
            // Non-zero witness count assertion (TESTING_STANDARDS Rule 2)
            assert_eq!(outcome.rows.len(), 2);

            // Harvest full output surface and deny-by-default check for zero right payload leakage
            let mut harvested = String::new();
            for row in &outcome.rows {
                for (k, v) in &row.fields {
                    assert!(
                        k == "id" || k == "region",
                        "unexpected non-left column {k:?} in anti-join output"
                    );
                    let _ = write!(harvested, "{k}={v:?};");
                }
                for ev in &row.evidence_refs {
                    assert!(
                        ev.starts_with("ev:customer:"),
                        "non-left evidence ref leaked: {ev:?}"
                    );
                    harvested.push_str(ev);
                }
                let basis = row.absence_basis().expect("row basis");
                let basis_json = serde_json::to_string(basis).unwrap();
                harvested.push_str(&basis_json);
            }
            for forbidden in [
                "SECRET_ORDER_ID_1",
                "SECRET_ORDER_ID_2",
                "ev:secret-right-order-1",
                "ev:secret-right-order-2",
                "999999",
                "888888",
            ] {
                assert!(
                    !harvested.contains(forbidden),
                    "right payload sentinel {forbidden:?} leaked into anti-join output: {harvested}"
                );
            }
        }

        // Oracle: RFC-11 §J08 — Cooperative cancellation and +1 budget overruns withhold all results.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "verifies cancellation faults and all five +1 execution budget overruns"
        )]
        fn cancellation_and_budget_overruns_withhold_all_results() {
            let h = TestHarness::default_customer_order();
            let ir = reverse_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let orders = rfc11_orders();
            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );

            // 1. Cancellation before and after inner scan via ScanSpyFault
            for fault in [
                ScanSpyFault::CancelBeforeInnerScan,
                ScanSpyFault::CancelAfterInnerScan,
            ] {
                let mut inner = InMemoryCutProvider::new();
                inner.insert(CUT_A, "Customer", customers.clone());
                inner.insert(CUT_A, "Order", orders.clone());
                let spy = ScanSpyProvider::with_fault(inner, fault);
                let pinned = h.pinned_pair();
                let left_sub = subject_binding("Customer", CUT_A);
                let right_sub = subject_binding("Order", CUT_A);
                let join_auth = JoinAuthorizationPolicy::allow(
                    "purchase",
                    JoinKind::Anti,
                    JoinDirection::Reverse,
                );
                let cancelled = AtomicBool::new(false);
                let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
                let contracts = CheckedJoinDispatchContracts {
                    left_subject: &left_sub,
                    right_subject: &right_sub,
                    catalog_pair: &pinned,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot_digest: &h.snapshot_digest,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    dispatch_time: ts(DISPATCH_TIME),
                    cancelled: &cancelled,
                };
                let res = execute_anti_join(
                    &AntiJoinDispatchRequest::with_default_budget(
                        &checked,
                        &produced.match_witness,
                        &ir,
                        &contracts,
                        &exec_ctx,
                    ),
                    &spy,
                );
                assert!(
                    matches!(res, Err(AntiJoinError::Cancelled)),
                    "expected Cancelled for {fault:?}, got {res:?}"
                );
            }

            // 2. +1 budget overruns across scan rows, distinct keys, comparisons, and emitted rows
            let tight_cases: Vec<(&str, AntiJoinBudget)> = vec![
                (
                    "maxLeftScanRows",
                    AntiJoinBudget {
                        max_left_scan_rows: 2,
                        ..AntiJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxRightScanRows",
                    AntiJoinBudget {
                        max_right_scan_rows: 2,
                        ..AntiJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxDistinctKeys",
                    AntiJoinBudget {
                        max_distinct_keys: 2,
                        ..AntiJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxComparisons",
                    AntiJoinBudget {
                        max_comparisons: 1,
                        ..AntiJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxEmittedRows",
                    AntiJoinBudget {
                        max_emitted_rows: 1,
                        ..AntiJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxWorkingMemoryBytes",
                    AntiJoinBudget {
                        max_working_memory_bytes: 64,
                        ..AntiJoinBudget::DEFAULT
                    },
                ),
            ];
            for (expected_limit, budget) in tight_cases {
                let (res, _) = h.run_anti_join(
                    &ir,
                    &checked,
                    &produced.match_witness,
                    customers.clone(),
                    orders.clone(),
                    budget,
                );
                let err = res.expect_err("tight budget must refuse");
                assert!(
                    matches!(
                        err,
                        AntiJoinError::BudgetExceeded { limit, .. } if limit == expected_limit
                    ) || matches!(
                        err,
                        AntiJoinError::TamperedAbsenceWitness { .. } if expected_limit == "maxDistinctKeys"
                    ),
                    "expected budget overrun on {expected_limit}, got {err:?}"
                );
            }
        }

        // Oracle: flyingrobots/ken#124 Test Plan (Fuzz and stress) — Seeded differential oracle over
        // 0/1/many reverse matches, composite nulls, withheld fields, and incomplete right partitions.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "seeded differential fuzz/stress harness checking reverse, forward, and truncated partitions"
        )]
        fn fuzz_stress_differential_oracle_across_generated_bags_composite_nulls_and_incomplete_partitions()
         {
            const SEED: u64 = 0x0000_0005_005E_ED25;
            let mut rng = SeededRng::new(SEED);

            let h = TestHarness::default_customer_order();
            let rev_ir = reverse_anti_ir(&h.pair);
            let fwd_ir = forward_anti_ir(&h.pair);

            let mut saw_zero_match = 0usize;
            let mut saw_one_match = 0usize;
            let mut saw_many_match = 0usize;
            let mut saw_null_key = 0usize;
            let mut saw_incomplete_partition_caught = 0usize;

            for case_idx in 0..24usize {
                let num_customers = 2 + rng.next_usize(5); // 2..=6
                let mut customers = Vec::with_capacity(num_customers);
                let mut customer_ids = Vec::with_capacity(num_customers);
                for c in 0..num_customers {
                    let cid = format!("C{c}");
                    customer_ids.push(cid.clone());
                    customers.push(Row::with_evidence(
                        BTreeMap::from([
                            ("id".to_owned(), Value::String(cid.clone())),
                            ("region".to_owned(), Value::String(format!("r{}", c % 3))),
                        ]),
                        vec![format!("ev:c:{cid}")],
                    ));
                }

                // Generate 0, 1, or 2..=4 orders per customer, plus explicit NULL buyer orders and an optional unmatched buyer.
                let mut orders = Vec::new();
                let mut next_oid = 1usize;
                for cid in &customer_ids {
                    let mult_choice = rng.next_usize(4);
                    let mult = match mult_choice {
                        0 => {
                            saw_zero_match += 1;
                            0
                        }
                        1 => {
                            saw_one_match += 1;
                            1
                        }
                        _ => {
                            saw_many_match += 1;
                            2 + rng.next_usize(3) // 2..=4
                        }
                    };
                    for _ in 0..mult {
                        let oid = format!("O{next_oid}");
                        next_oid += 1;
                        orders.push(Row::with_evidence(
                            BTreeMap::from([
                                ("id".to_owned(), Value::String(oid.clone())),
                                ("buyer".to_owned(), Value::String(cid.clone())),
                                (
                                    "cents".to_owned(),
                                    int_val(i64::try_from(next_oid).unwrap() * 10),
                                ),
                            ]),
                            vec![format!("ev:o:{oid}")],
                        ));
                    }
                }
                if rng.next_usize(2) == 0 {
                    saw_null_key += 1;
                    let oid = format!("O{next_oid}");
                    next_oid += 1;
                    orders.push(Row::with_evidence(
                        BTreeMap::from([
                            ("id".to_owned(), Value::String(oid.clone())),
                            ("buyer".to_owned(), Value::Null),
                            ("cents".to_owned(), int_val(50)),
                        ]),
                        vec![format!("ev:o:{oid}")],
                    ));
                }
                if rng.next_usize(2) == 0 {
                    let oid = format!("O{next_oid}");
                    orders.push(Row::with_evidence(
                        BTreeMap::from([
                            ("id".to_owned(), Value::String(oid.clone())),
                            ("buyer".to_owned(), Value::String("GHOST_BUYER".to_owned())),
                            ("cents".to_owned(), int_val(75)),
                        ]),
                        vec![format!("ev:o:{oid}")],
                    ));
                }

                // 1. Reverse anti differential check
                let rev_mode = if case_idx % 2 == 0 {
                    JoinMatchCoverageMode::FullRightRelation
                } else {
                    JoinMatchCoverageMode::KeyScopedMultiplicities
                };
                let (rev_prod, rev_checked) =
                    h.produce_and_admit(&rev_ir, &customers, &orders, rev_mode);
                let (rev_res, _) = h.run_anti_join(
                    &rev_ir,
                    &rev_checked,
                    &rev_prod.match_witness,
                    customers.clone(),
                    orders.clone(),
                    AntiJoinBudget::DEFAULT,
                );
                let rev_outcome = rev_res.unwrap_or_else(|e| {
                    panic!("seed={SEED:#x} case={case_idx} reverse anti failed: {e:?}")
                });
                let rev_oracle =
                    nested_loop_anti_oracle(&customers, &orders, "id", &[("id", "buyer")]);
                let rev_actual: Vec<(String, bool)> = rev_outcome
                    .rows
                    .iter()
                    .map(|r| {
                        let id = match r.fields.get("id") {
                            Some(Value::String(s)) => s.clone(),
                            other => panic!("expected id, got {other:?}"),
                        };
                        let basis = r.absence_basis().expect("every output requires basis");
                        assert!(
                            basis.is_witnessed_zero_match(),
                            "seed={SEED:#x} case={case_idx} reverse customer {id} must be WitnessedZeroMatch"
                        );
                        (id, false)
                    })
                    .collect();
                assert_eq!(
                    rev_actual, rev_oracle,
                    "seed={SEED:#x} case={case_idx} reverse anti disagreed with nested-loop oracle"
                );

                // 2. Incomplete right partition injection: drop one non-null matched order at runtime!
                if let Some(drop_pos) = orders.iter().position(|o| {
                    matches!(o.fields.get("buyer"), Some(Value::String(b)) if customer_ids.contains(b))
                }) {
                    let mut truncated_orders = orders.clone();
                    truncated_orders.remove(drop_pos);
                    let (trunc_res, _) = h.run_anti_join(
                        &rev_ir,
                        &rev_checked,
                        &rev_prod.match_witness,
                        customers.clone(),
                        truncated_orders,
                        AntiJoinBudget::DEFAULT,
                    );
                    assert!(
                        trunc_res.is_err(),
                        "seed={SEED:#x} case={case_idx} incomplete right partition must fail closed"
                    );
                    saw_incomplete_partition_caught += 1;
                }

                // 3. Forward anti differential check
                let (fwd_prod, fwd_checked) = h.produce_and_admit(
                    &fwd_ir,
                    &customers,
                    &orders,
                    JoinMatchCoverageMode::KeyScopedMultiplicities,
                );
                let (fwd_res, _) = h.run_anti_join(
                    &fwd_ir,
                    &fwd_checked,
                    &fwd_prod.match_witness,
                    customers,
                    orders.clone(),
                    AntiJoinBudget::DEFAULT,
                );
                let fwd_outcome = fwd_res.unwrap_or_else(|e| {
                    panic!("seed={SEED:#x} case={case_idx} forward anti failed: {e:?}")
                });
                let fwd_oracle = nested_loop_anti_oracle(
                    &orders,
                    &rfc11_customers_for_len(num_customers),
                    "id",
                    &[("buyer", "id")],
                );
                let fwd_actual: Vec<(String, bool)> = fwd_outcome
                    .rows
                    .iter()
                    .map(|r| {
                        let id = match r.fields.get("id") {
                            Some(Value::String(s)) => s.clone(),
                            other => panic!("expected id, got {other:?}"),
                        };
                        let basis = r
                            .absence_basis()
                            .expect("every forward anti row requires basis");
                        (id, basis.is_null_key())
                    })
                    .collect();
                assert_eq!(
                    fwd_actual, fwd_oracle,
                    "seed={SEED:#x} case={case_idx} forward anti disagreed with nested-loop oracle"
                );
            }

            // Input classification gate (TESTING_STANDARDS Rule 5): ensure non-trivial coverage across all buckets.
            assert!(saw_zero_match > 0, "generator never hit 0-match bucket");
            assert!(saw_one_match > 0, "generator never hit 1-match bucket");
            assert!(saw_many_match > 0, "generator never hit >=2-match bucket");
            assert!(saw_null_key > 0, "generator never hit null-key bucket");
            assert!(
                saw_incomplete_partition_caught > 0,
                "generator never tested incomplete right partition"
            );
        }

        fn rfc11_customers_for_len(n: usize) -> Vec<Row> {
            (0..n)
                .map(|c| {
                    let cid = format!("C{c}");
                    Row::with_evidence(
                        BTreeMap::from([
                            ("id".to_owned(), Value::String(cid.clone())),
                            ("region".to_owned(), Value::String(format!("r{}", c % 3))),
                        ]),
                        vec![format!("ev:c:{cid}")],
                    )
                })
                .collect()
        }

        #[expect(
            clippy::too_many_lines,
            reason = "inline declarative catalog JSON fixture for binary64 grain and group-key normalization"
        )]
        fn float_score_catalog_pair(score_in_order_grain: bool) -> CheckedCatalogPair {
            let order_grain = if score_in_order_grain {
                json!(["id", "score"])
            } else {
                json!(["id"])
            };
            let base_json = serde_json::to_string(&json!({
                "format": "wesley-data-catalog/v2",
                "semanticProfile": "ken.semantic/v1",
                "numericProfiles": ["bunny.exact/v1", "ken.binary64.finite/v1"],
                "lawIds": ["D01", "D02", "D03", "D04", "D05", "D06", "S01"],
                "relations": [
                    {
                        "name": "Customer",
                        "layer": "silver",
                        "grain": ["id"],
                        "fields": [
                            {
                                "id": "id",
                                "physicalType": "String",
                                "semanticType": {
                                    "quantityKind": "CustomerId",
                                    "unit": "id",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            },
                            {
                                "id": "score",
                                "physicalType": "Float64",
                                "semanticType": {
                                    "quantityKind": "RiskScore",
                                    "unit": "ratio",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            }
                        ]
                    },
                    {
                        "name": "Order",
                        "layer": "silver",
                        "grain": order_grain,
                        "fields": [
                            {
                                "id": "id",
                                "physicalType": "String",
                                "semanticType": {
                                    "quantityKind": "OrderId",
                                    "unit": "id",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            },
                            {
                                "id": "buyer",
                                "physicalType": "String",
                                "semanticType": {
                                    "quantityKind": "CustomerId",
                                    "unit": "id",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            },
                            {
                                "id": "score",
                                "physicalType": "Float64",
                                "semanticType": {
                                    "quantityKind": "RiskScore",
                                    "unit": "ratio",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            }
                        ]
                    }
                ]
            }))
            .unwrap();
            let base_doc = ken_catalog::load_catalog_v2_json(&base_json).unwrap();
            let base_digest = ken_catalog::catalog_digest_hex(&base_doc).unwrap();
            let comp_json = serde_json::to_string(&json!({
                "format": "ken.evidence-catalog/v1",
                "baseCatalogDigest": base_digest,
                "relations": {
                    "Customer": {
                        "privacyUnit": { "domain": "storeA.customer/v1", "key": ["id"] },
                        "fields": {
                            "id": { "nullable": false, "domain": "storeA.customer/v1", "roles": ["pseudonymous"] },
                            "score": { "nullable": false, "domain": null, "roles": ["quasi"] }
                        }
                    },
                    "Order": {
                        "privacyUnit": { "domain": "storeA.customer/v1", "key": ["buyer"] },
                        "fields": {
                            "id": { "nullable": false, "domain": "storeA.order/v1", "roles": ["pseudonymous"] },
                            "buyer": { "nullable": true, "domain": "storeA.customer/v1", "roles": ["pseudonymous"] },
                            "score": { "nullable": false, "domain": null, "roles": ["quasi"] }
                        }
                    }
                },
                "relationships": {
                    "purchase": {
                        "from": { "relation": "Order", "key": ["buyer"] },
                        "to": { "relation": "Customer", "key": ["id"] },
                        "cardinality": "MANY_TO_ONE",
                        "alignment": "SAME_CUT",
                        "roles": ["sensitive"]
                    }
                }
            }))
            .unwrap();
            load_checked_catalog_pair_json(&base_json, &comp_json).expect("float score catalog")
        }

        // Regression G-15a: Unnormalized -0.0 and +0.0 in left grain must trigger DuplicateLeftGrain.
        #[test]
        fn duplicate_left_grain_rejects_negative_and_positive_zero() {
            let pair = float_score_catalog_pair(true);
            let h = TestHarness::from_pair(pair.clone(), &["Customer", "Order"]);
            let ir = forward_anti_ir(&pair);
            let customers = vec![Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("A".to_owned())),
                    ("score".to_owned(), Value::Binary64Finite(1.0)),
                ]),
                vec!["ev:c:A".to_owned()],
            )];
            let orders = vec![
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("O1".to_owned())),
                        ("buyer".to_owned(), Value::Null),
                        ("score".to_owned(), Value::Binary64Finite(-0.0)),
                    ]),
                    vec!["ev:o:1a".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("O1".to_owned())),
                        ("buyer".to_owned(), Value::Null),
                        ("score".to_owned(), Value::Binary64Finite(0.0)),
                    ]),
                    vec!["ev:o:1b".to_owned()],
                ),
            ];

            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let (res, _) = h.run_anti_join(
                &ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            assert!(
                matches!(res, Err(AntiJoinError::DuplicateLeftGrain { ref relation, .. }) if relation == "Order"),
                "expected DuplicateLeftGrain on (-0.0, +0.0) grain collision, got {res:?}"
            );
        }

        // Regression G-15b: Post-join Group must unify -0.0 and +0.0 keys into one bucket with normalized +0.0.
        #[test]
        fn post_join_group_merges_negative_and_positive_zero_into_single_bucket() {
            let pair = float_score_catalog_pair(false);
            let h = TestHarness::from_pair(pair.clone(), &["Customer", "Order"]);
            let base_join = reverse_anti_ir(&pair).root;
            let group_ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Group {
                    input: Box::new(base_join),
                    keys: vec![GroupKeyV2 {
                        alias: "score".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "score".to_owned(),
                            semantic_type: SemanticType::Binary64Finite,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "n".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            };

            let customers = vec![
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("A".to_owned())),
                        ("score".to_owned(), Value::Binary64Finite(1.5)),
                    ]),
                    vec!["ev:c:A".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("B".to_owned())),
                        ("score".to_owned(), Value::Binary64Finite(-0.0)),
                    ]),
                    vec!["ev:c:B".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("C".to_owned())),
                        ("score".to_owned(), Value::Binary64Finite(0.0)),
                    ]),
                    vec!["ev:c:C".to_owned()],
                ),
            ];
            let orders = vec![Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("O1".to_owned())),
                    ("buyer".to_owned(), Value::String("A".to_owned())),
                    ("score".to_owned(), Value::Binary64Finite(1.5)),
                ]),
                vec!["ev:o:1".to_owned()],
            )];

            let (produced, checked) = h.produce_and_admit(
                &group_ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let (res, _) = h.run_anti_join(
                &group_ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget::DEFAULT,
            );
            let outcome = res.expect("grouped -0.0 / +0.0 anti-join must succeed");
            assert_eq!(
                outcome.rows.len(),
                1,
                "-0.0 and +0.0 must unify into one group bucket"
            );
            assert_eq!(outcome.rows[0].fields.get("n"), Some(&int_val(2)));
            match outcome.rows[0].fields.get("score") {
                Some(Value::Binary64Finite(f)) => {
                    assert_eq!(
                        f.to_bits(),
                        0.0_f64.to_bits(),
                        "group key must be normalized to +0.0"
                    );
                }
                other => panic!("expected Binary64Finite(0.0), got {other:?}"),
            }
        }

        // Regression G-15d: Empty global post-join Group must enforce budget.max_emitted_rows == 0.
        #[test]
        fn post_join_empty_group_enforces_max_emitted_rows_zero() {
            let h = TestHarness::default_customer_order();
            let base_join = reverse_anti_ir(&h.pair).root;
            let group_ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: h.pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Group {
                    input: Box::new(base_join),
                    keys: Vec::new(),
                    measures: vec![MeasureV2 {
                        alias: "nonbuyers".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            };
            // Only customer A exists and has an order -> 0 qualifying anti-join rows -> empty global group emits 1 row.
            let customers = vec![rfc11_customers()[0].clone()];
            let orders = rfc11_orders();

            let (produced, checked) = h.produce_and_admit(
                &group_ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let (res, _) = h.run_anti_join(
                &group_ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget {
                    max_emitted_rows: 0,
                    ..AntiJoinBudget::DEFAULT
                },
            );
            assert!(
                matches!(
                    res,
                    Err(AntiJoinError::BudgetExceeded {
                        limit: "maxEmittedRows",
                        observed: 1,
                        max: 0,
                    })
                ),
                "expected maxEmittedRows budget overrun on empty global group, got {res:?}"
            );
        }

        // Regression G-15e: Post-join Sort must charge and enforce budget.max_comparisons.
        #[test]
        fn post_join_sort_enforces_max_comparisons_budget() {
            let h = TestHarness::default_customer_order();
            let base_join = reverse_anti_ir(&h.pair).root;
            let sort_ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: h.pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Sort {
                    input: Box::new(base_join),
                    keys: vec![SortKeyV2 {
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    }],
                },
            };

            let customers = rfc11_customers();
            let orders = rfc11_orders();
            let (produced, checked) = h.produce_and_admit(
                &sort_ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );

            // Join + emission uses 2 (non-null right orders) + 3 (surviving customers) = 5 comparisons.
            // Post-join Sort over the 2 nonbuyers (B, C) requires comparison #6.
            let (res_tight, _) = h.run_anti_join(
                &sort_ir,
                &checked,
                &produced.match_witness,
                customers.clone(),
                orders.clone(),
                AntiJoinBudget {
                    max_comparisons: 5,
                    ..AntiJoinBudget::DEFAULT
                },
            );
            assert!(
                matches!(
                    res_tight,
                    Err(AntiJoinError::BudgetExceeded {
                        limit: "maxComparisons",
                        observed: 6,
                        max: 5,
                    })
                ),
                "expected maxComparisons overrun during post-join Sort, got {res_tight:?}"
            );

            // Allowing 6 comparisons succeeds and reports comparisons_used == 6.
            let (res_ok, _) = h.run_anti_join(
                &sort_ir,
                &checked,
                &produced.match_witness,
                customers,
                orders,
                AntiJoinBudget {
                    max_comparisons: 6,
                    ..AntiJoinBudget::DEFAULT
                },
            );
            let outcome = res_ok.expect("sort with sufficient comparison budget must succeed");
            assert_eq!(outcome.stats.comparisons_used, 6);
        }

        // Regression GB-7 (Oracle: RFC-11 §J03, §J06): Forward MANY_TO_ONE target key equals
        // the right relation's declared non-null grain; SQL NULL right key must fail closed
        // with AntiJoinError::InvalidRightGrain and emit zero output (both single & composite keys).
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "verifies forward MANY_TO_ONE NULL right target grain rejection across single, composite, and coverage modes"
        )]
        fn forward_many_to_one_anti_join_rejects_null_right_target_grain() {
            let h = TestHarness::default_customer_order();
            let ir = forward_anti_ir(&h.pair);
            let orders = rfc11_orders();

            let mut customers_with_null_id = rfc11_customers();
            customers_with_null_id.push(Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::Null),
                    ("region".to_owned(), Value::String("ap-south".to_owned())),
                ]),
                vec!["ev:customer:null".to_owned()],
            ));

            for mode in [
                JoinMatchCoverageMode::FullRightRelation,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            ] {
                let (produced, checked) =
                    h.produce_and_admit(&ir, &customers_with_null_id, &orders, mode);
                let (res, _) = h.run_anti_join(
                    &ir,
                    &checked,
                    &produced.match_witness,
                    customers_with_null_id.clone(),
                    orders.clone(),
                    AntiJoinBudget::DEFAULT,
                );
                let err = res.expect_err(
                    "forward MANY_TO_ONE anti-join must reject SQL NULL right target grain",
                );
                assert!(
                    matches!(
                        &err,
                        AntiJoinError::InvalidRightGrain {
                            relation,
                            field_id,
                            row_index: 3,
                            ..
                        } if relation == "Customer" && field_id == "id"
                    ),
                    "mode={mode:?}: expected InvalidRightGrain for Customer.id at row 3, got {err:?}"
                );
                assert_eq!(err.error_code(), "INVALID_RIGHT_GRAIN");
                let redacted = err.consumer_diagnostic(DiagnosticDisclosurePolicy::RedactedGeneric);
                assert!(
                    !redacted.message.contains("Customer") && !redacted.message.contains("id"),
                    "redacted diagnostic must not leak relation/field names: {redacted:?}"
                );
            }

            // Composite forward MANY_TO_ONE right target grain: partial and full NULL components.
            let comp_pair = composite_key_catalog_pair();
            let comp_h = TestHarness::from_pair(comp_pair.clone(), &["Customer", "Order"]);
            let comp_ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: comp_pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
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
                            left_field: "tenant".to_owned(),
                            right_field: "tenant".to_owned(),
                        },
                        JoinEqualityPair {
                            left_field: "buyer".to_owned(),
                            right_field: "id".to_owned(),
                        },
                    ],
                }),
            };
            let comp_orders = vec![Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("O1".to_owned())),
                    ("tenant".to_owned(), Value::String("t1".to_owned())),
                    ("buyer".to_owned(), Value::String("A".to_owned())),
                    ("cents".to_owned(), int_val(100)),
                ]),
                vec!["ev:o:1".to_owned()],
            )];
            let valid_comp_customer = Row::with_evidence(
                BTreeMap::from([
                    ("tenant".to_owned(), Value::String("t1".to_owned())),
                    ("id".to_owned(), Value::String("A".to_owned())),
                ]),
                vec!["ev:c:t1:A".to_owned()],
            );

            for (bad_customer, expected_field_id) in [
                (
                    Row::with_evidence(
                        BTreeMap::from([
                            ("tenant".to_owned(), Value::String("t1".to_owned())),
                            ("id".to_owned(), Value::Null),
                        ]),
                        vec!["ev:c:t1:null".to_owned()],
                    ),
                    "id",
                ),
                (
                    Row::with_evidence(
                        BTreeMap::from([
                            ("tenant".to_owned(), Value::Null),
                            ("id".to_owned(), Value::Null),
                        ]),
                        vec!["ev:c:null:null".to_owned()],
                    ),
                    "tenant,id",
                ),
            ] {
                let comp_customers = vec![valid_comp_customer.clone(), bad_customer];
                let (produced, checked) = comp_h.produce_and_admit(
                    &comp_ir,
                    &comp_customers,
                    &comp_orders,
                    JoinMatchCoverageMode::KeyScopedMultiplicities,
                );
                let (res, _) = comp_h.run_anti_join(
                    &comp_ir,
                    &checked,
                    &produced.match_witness,
                    comp_customers,
                    comp_orders.clone(),
                    AntiJoinBudget::DEFAULT,
                );
                assert!(
                    matches!(
                        res,
                        Err(AntiJoinError::InvalidRightGrain {
                            ref relation,
                            ref field_id,
                            row_index: 1,
                            ..
                        }) if relation == "Customer" && field_id == expected_field_id
                    ),
                    "expected composite InvalidRightGrain for field_id={expected_field_id:?}, got {res:?}"
                );
            }
        }

        // Regression GB-7 (Oracle: RFC-11 §J06): Reverse anti-join preserves skipping of valid
        // nullable FK right rows (Order.buyer = NULL) without rejecting or matching any customer.
        #[test]
        fn reverse_anti_join_skips_null_right_fk_rows() {
            let h = TestHarness::default_customer_order();
            let ir = reverse_anti_ir(&h.pair);
            let customers = rfc11_customers();
            let mut orders = rfc11_orders();
            orders.push(Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("4".to_owned())),
                    ("buyer".to_owned(), Value::Null),
                    ("cents".to_owned(), int_val(400)),
                ]),
                vec!["ev:order:4".to_owned()],
            ));

            let expected = nested_loop_anti_oracle(&customers, &orders, "id", &[("id", "buyer")]);
            assert_eq!(
                expected,
                vec![("B".to_owned(), false), ("C".to_owned(), false)]
            );

            for mode in [
                JoinMatchCoverageMode::FullRightRelation,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            ] {
                let (produced, checked) = h.produce_and_admit(&ir, &customers, &orders, mode);
                let (res, _) = h.run_anti_join(
                    &ir,
                    &checked,
                    &produced.match_witness,
                    customers.clone(),
                    orders.clone(),
                    AntiJoinBudget::DEFAULT,
                );
                let outcome = res.unwrap_or_else(|e| {
                    panic!("mode={mode:?}: reverse anti-join must cleanly skip NULL right FK rows: {e:?}")
                });
                assert_eq!(outcome.stats.right_rows_scanned, orders.len());
                let actual: Vec<(String, bool)> = outcome
                    .rows
                    .iter()
                    .map(|r| {
                        let id = match r.fields.get("id") {
                            Some(Value::String(s)) => s.clone(),
                            other => panic!("expected Customer.id string, got {other:?}"),
                        };
                        let basis = r.absence_basis().expect("expected absence basis");
                        assert!(
                            basis.is_witnessed_zero_match(),
                            "nonbuyer Customer {id} must carry WitnessedZeroMatch basis"
                        );
                        (id, false)
                    })
                    .collect();
                assert_eq!(actual, expected);
            }
        }

        // Regression CR-6 (Oracle: RFC-11 §J08 bounded working memory): wide string payloads
        // must trip maxWorkingMemoryBytes with a typed BudgetExceeded refusal before copying.
        #[test]
        fn working_memory_budget_refuses_wide_string_payloads() {
            let h = TestHarness::default_customer_order();
            let ir = reverse_anti_ir(&h.pair);
            let wide_payload = "x".repeat(16 * 1024);

            // 1. Wide string on left scan
            let mut wide_customers = rfc11_customers();
            wide_customers[0]
                .fields
                .insert("region".to_owned(), Value::String(wide_payload.clone()));
            let orders = rfc11_orders();
            let (produced_left, checked_left) = h.produce_and_admit(
                &ir,
                &wide_customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let (res_left, _) = h.run_anti_join(
                &ir,
                &checked_left,
                &produced_left.match_witness,
                wide_customers,
                orders,
                AntiJoinBudget {
                    max_working_memory_bytes: 4 * 1024,
                    ..AntiJoinBudget::DEFAULT
                },
            );
            assert!(
                matches!(
                    res_left,
                    Err(AntiJoinError::BudgetExceeded {
                        limit: "maxWorkingMemoryBytes",
                        max,
                        ..
                    }) if max == 4 * 1024
                ),
                "wide left string must fail closed with maxWorkingMemoryBytes, got {res_left:?}"
            );

            // 2. Wide string on right scan (while left rows fit easily within 4 KiB)
            let customers = rfc11_customers();
            let mut wide_orders = rfc11_orders();
            wide_orders[0]
                .fields
                .insert("memo".to_owned(), Value::String(wide_payload));
            let (produced_right, checked_right) = h.produce_and_admit(
                &ir,
                &customers,
                &wide_orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let (res_right, _) = h.run_anti_join(
                &ir,
                &checked_right,
                &produced_right.match_witness,
                customers,
                wide_orders,
                AntiJoinBudget {
                    max_working_memory_bytes: 4 * 1024,
                    ..AntiJoinBudget::DEFAULT
                },
            );
            assert!(
                matches!(
                    res_right,
                    Err(AntiJoinError::BudgetExceeded {
                        limit: "maxWorkingMemoryBytes",
                        max,
                        ..
                    }) if max == 4 * 1024
                ),
                "wide right string must fail closed with maxWorkingMemoryBytes, got {res_right:?}"
            );
        }

        fn build_grouped_anti_ir(
            h: &TestHarness,
            with_inner_desc_sort: bool,
            limit_one: bool,
        ) -> QueryIrV2 {
            let base = reverse_anti_ir(&h.pair).root;
            let group_input = if with_inner_desc_sort {
                QueryNodeV2::Sort {
                    input: Box::new(base),
                    keys: vec![SortKeyV2 {
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "id".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    }],
                }
            } else {
                base
            };
            let grouped = QueryNodeV2::Group {
                input: Box::new(group_input),
                keys: vec![GroupKeyV2 {
                    alias: "region".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![MeasureV2 {
                    alias: "cnt".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                }],
            };
            let sorted = QueryNodeV2::Sort {
                input: Box::new(grouped),
                keys: vec![SortKeyV2 {
                    expr: ExprV2::AggregateRef {
                        alias: "cnt".to_owned(),
                        agg: AggregateOp::Count,
                        semantic_type: SemanticType::ExactInt,
                    },
                    direction: SortDirection::Desc,
                    nulls: NullsOrder::Last,
                }],
            };
            let root = if limit_one {
                QueryNodeV2::Limit {
                    input: Box::new(sorted),
                    count: 1,
                }
            } else {
                sorted
            };
            QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: h.pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root,
            }
        }

        type GroupedSummary = (
            BTreeMap<String, Value>,
            Vec<String>,
            Vec<String>,
            Vec<JoinKeyTuple>,
        );

        fn summarize_grouped_rows(rows: &[ken_exec::AntiJoinOutputRow]) -> Vec<GroupedSummary> {
            rows.iter()
                .map(|row| match &row.absence {
                    AntiJoinRowBasis::Grouped {
                        contributing_grains,
                        bases,
                    } => {
                        let grain_ids: Vec<String> = contributing_grains
                            .iter()
                            .map(|g| match &g[0].value {
                                Value::String(s) => s.clone(),
                                other => panic!("unexpected grain: {other:?}"),
                            })
                            .collect();
                        let basis_keys: Vec<JoinKeyTuple> = bases
                            .iter()
                            .map(|b| b.as_witnessed_zero_match().unwrap().key.clone())
                            .collect();
                        (
                            row.fields.clone(),
                            row.evidence_refs.clone(),
                            grain_ids,
                            basis_keys,
                        )
                    }
                    other @ AntiJoinRowBasis::Row { .. } => {
                        panic!("expected Grouped basis, got {other:?}")
                    }
                })
                .collect()
        }

        // Regression CR-8 (Oracle: RFC-11 §J05-§J06): End-to-end grouped anti-join canonicalizes
        // contributing_grains and bases together so an inner Sort cannot alter Limit(1) tie-break
        // or the canonical result digest.
        #[test]
        fn grouped_anti_join_canonicalizes_grains_and_bases_across_inner_sort() {
            let h = TestHarness::default_customer_order();
            let customers: Vec<Row> = [("A", "X"), ("B", "Y"), ("C", "Y"), ("D", "X")]
                .into_iter()
                .map(|(id, region)| {
                    Row::with_evidence(
                        BTreeMap::from([
                            ("id".to_owned(), Value::String(id.to_owned())),
                            ("region".to_owned(), Value::String(region.to_owned())),
                        ]),
                        vec![format!("ev:customer:{id}")],
                    )
                })
                .collect();
            let orders: Vec<Row> = Vec::new();

            let ir_plain = build_grouped_anti_ir(&h, false, false);
            let ir_inner_desc = build_grouped_anti_ir(&h, true, false);
            let ir_inner_desc_limit = build_grouped_anti_ir(&h, true, true);

            let (prod_plain, chk_plain) = h.produce_and_admit(
                &ir_plain,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let out_plain = h
                .run_anti_join(
                    &ir_plain,
                    &chk_plain,
                    &prod_plain.match_witness,
                    customers.clone(),
                    orders.clone(),
                    AntiJoinBudget::DEFAULT,
                )
                .0
                .expect("plain grouped anti-join must succeed");

            let (prod_desc, chk_desc) = h.produce_and_admit(
                &ir_inner_desc,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let out_desc = h
                .run_anti_join(
                    &ir_inner_desc,
                    &chk_desc,
                    &prod_desc.match_witness,
                    customers.clone(),
                    orders.clone(),
                    AntiJoinBudget::DEFAULT,
                )
                .0
                .expect("inner-sorted grouped anti-join must succeed");

            assert_eq!(
                summarize_grouped_rows(&out_plain.rows),
                summarize_grouped_rows(&out_desc.rows),
                "inner Sort must not change grouped row order, contributing grains, or grain-to-basis pairing"
            );

            let (prod_lim, chk_lim) = h.produce_and_admit(
                &ir_inner_desc_limit,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let out_lim = h
                .run_anti_join(
                    &ir_inner_desc_limit,
                    &chk_lim,
                    &prod_lim.match_witness,
                    customers,
                    orders,
                    AntiJoinBudget::DEFAULT,
                )
                .0
                .expect("inner-sorted grouped limit(1) anti-join must succeed");
            assert_eq!(out_lim.rows.len(), 1);
            assert_eq!(
                out_lim.rows[0].fields.get("region"),
                Some(&Value::String("X".to_owned())),
                "canonical tie-break over [A,D] vs [B,C] must select group X"
            );
        }

        // Regression CR-9 (Oracle: SQL 3VL NOT IN with NULL): End-to-end reverse anti-join
        // emitting B and C followed by `id NOT IN ('A', NULL)` discards both rows.
        #[test]
        fn post_join_not_in_with_null_item_discards_nonbuyers() {
            let h = TestHarness::default_customer_order();
            let ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: h.pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Filter {
                    input: Box::new(reverse_anti_ir(&h.pair).root),
                    predicate: ExprV2::In {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "id".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        values: vec![
                            ExprV2::Literal {
                                value: LiteralValue::String("A".to_owned()),
                            },
                            ExprV2::Literal {
                                value: LiteralValue::Null,
                            },
                        ],
                        negated: true,
                    },
                },
            };
            let customers = rfc11_customers();
            let orders = rfc11_orders();
            let (produced, checked) = h.produce_and_admit(
                &ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let outcome = h
                .run_anti_join(
                    &ir,
                    &checked,
                    &produced.match_witness,
                    customers,
                    orders,
                    AntiJoinBudget::DEFAULT,
                )
                .0
                .expect("anti-join with NOT IN ('A', NULL) must succeed");
            assert!(
                outcome.rows.is_empty(),
                "id NOT IN ('A', NULL) must evaluate to SQL NULL and discard B and C, got {:?}",
                outcome.rows
            );
        }

        // Regression CR-10 (Oracle: SQL LIKE wildcard precedence): End-to-end post-join LIKE
        // retains `'%abc'` as well as `'abc'` when matching `LIKE '%c'`.
        #[test]
        fn post_join_like_retains_percent_prefixed_rows() {
            let h = TestHarness::default_customer_order();
            let customers = vec![
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("%abc".to_owned())),
                        ("region".to_owned(), Value::String("us".to_owned())),
                    ]),
                    vec!["ev:customer:%abc".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("abc".to_owned())),
                        ("region".to_owned(), Value::String("eu".to_owned())),
                    ]),
                    vec!["ev:customer:abc".to_owned()],
                ),
            ];
            let orders: Vec<Row> = Vec::new();
            let like_ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: h.pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Filter {
                    input: Box::new(reverse_anti_ir(&h.pair).root),
                    predicate: ExprV2::Like {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "id".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        pattern: "%c".to_owned(),
                        case_insensitive: false,
                        negated: false,
                    },
                },
            };
            let (produced, checked) = h.produce_and_admit(
                &like_ir,
                &customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let outcome = h
                .run_anti_join(
                    &like_ir,
                    &checked,
                    &produced.match_witness,
                    customers,
                    orders,
                    AntiJoinBudget::DEFAULT,
                )
                .0
                .expect("LIKE '%c' must succeed");
            let kept: Vec<&str> = outcome
                .rows
                .iter()
                .map(|r| match r.fields.get("id") {
                    Some(Value::String(s)) => s.as_str(),
                    other => panic!("unexpected id: {other:?}"),
                })
                .collect();
            assert_eq!(kept, vec!["%abc", "abc"]);
        }

        // Regression CR-7 (Oracle: RFC-11 §J08 bounded work inside LIKE): End-to-end post-join
        // adversarial LIKE pattern fails closed under tight max_comparisons and succeeds linearly
        // under default budget.
        #[test]
        fn post_join_like_bounds_adversarial_pattern_work() {
            let h = TestHarness::default_customer_order();
            let orders: Vec<Row> = Vec::new();
            let adv_customers = vec![Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String("C1".to_owned())),
                    ("region".to_owned(), Value::String("a".repeat(2 * 1_024))),
                ]),
                vec!["ev:customer:C1".to_owned()],
            )];
            let adv_ir = QueryIrV2 {
                version: DATA_QUERY_IR_V2_VERSION.to_owned(),
                companion_digest: h.pair.companion_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNodeV2::Filter {
                    input: Box::new(reverse_anti_ir(&h.pair).root),
                    predicate: ExprV2::Like {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "region".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        pattern: format!("%{}b%", "a".repeat(1_024)),
                        case_insensitive: false,
                        negated: false,
                    },
                },
            };
            let (adv_prod, adv_chk) = h.produce_and_admit(
                &adv_ir,
                &adv_customers,
                &orders,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let tight_res = h
                .run_anti_join(
                    &adv_ir,
                    &adv_chk,
                    &adv_prod.match_witness,
                    adv_customers.clone(),
                    orders.clone(),
                    AntiJoinBudget {
                        max_comparisons: 50,
                        ..AntiJoinBudget::DEFAULT
                    },
                )
                .0;
            assert!(
                matches!(
                    tight_res,
                    Err(AntiJoinError::BudgetExceeded {
                        limit: "maxComparisons",
                        max: 50,
                        ..
                    })
                ),
                "adversarial LIKE under tight comparison budget must fail closed, got {tight_res:?}"
            );

            let ok_outcome = h
                .run_anti_join(
                    &adv_ir,
                    &adv_chk,
                    &adv_prod.match_witness,
                    adv_customers,
                    orders,
                    AntiJoinBudget::DEFAULT,
                )
                .0
                .expect("adversarial LIKE under default budget must succeed linearly");
            assert_eq!(ok_outcome.rows.len(), 0);
        }
    }
}
