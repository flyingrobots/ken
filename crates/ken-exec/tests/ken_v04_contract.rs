//! Contract tests for `V04` (`RFC-11` §J05, §J08; `ADR-0002`; `flyingrobots/ken#123`):
//! Execute bounded forward `Inner` and `Left` joins with grain preservation,
//! explicit match state separation from nullable payload fields, paired/unmatched
//! lineage, duplicate right-key refusal, canonical ordering across permutations,
//! cooperative cancellation during index build, and resource budgets.
//!
//! Structured into `ken_v04_contract::golden` and `ken_v04_contract::boundary`
//! so `cargo test --test ken_v04_contract`, `cargo test ken_v04_contract::golden`,
//! and `cargo test ken_v04_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_v04_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::AtomicBool;

    use ken_canon::ExactInt;
    use ken_catalog::{
        CheckedCatalogPair, catalog_digest_hex, load_catalog_v2_json,
        load_checked_catalog_pair_json,
    };
    use ken_compiler::containment::SegmentRow;
    use ken_compiler::evidence::{
        AuthorityKind, CanonicalValue, CompletenessKind, ObservationKind,
    };
    use ken_compiler::join_coverage::{
        CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
        CheckedJoinExecutionContext, CountingJoinProvider, CutBoundJoinProvider,
        JoinCoverageBudget, JoinCoverageRejectionReason, JoinEvidenceProducerAuth, JoinKeyScalar,
        JoinKeyTuple, JoinMatchCoverageMode, JoinMatchWitness, JoinProducerRequest,
        JoinProducerSigningMode, JoinSubjectBinding, LeftInputEvidence, OfflineJoinWitnessVerifier,
        ProducedJoinEvidence, RightMatchEvidence, admit_join_checked, produce_join_evidence,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, PinnedCatalogPair,
        TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey, UtcTimestamp,
        trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AdmittedPlan, AggregateOp, AudienceGrant, CheckedAuthorization, CompareOp,
        DATA_QUERY_IR_V2_VERSION, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
        DiagnosticDisclosurePolicy, Expr, ExprV2, GroupKeyV2, JOIN_EXECUTION_PROFILE_V2,
        JoinAuthorizationPolicy, JoinDirection, JoinEqualityPair, JoinKind, JoinNode, JoinOperand,
        JoinSide, Layer, LiteralValue, MeasureV2, NullsOrder, ProjectedFieldV2, QueryIr, QueryIrV2,
        QueryNode, QueryNodeV2, RelationRef, SemanticType, SortDirection, SortKeyV2,
    };
    use ken_exec::forward_join::{BoundedCutProvider, execute_forward_join_bounded};
    use ken_exec::{
        ExecContext, ExecError, ForwardJoinBudget, ForwardJoinDispatchRequest, ForwardJoinError,
        ForwardJoinPhase, ForwardJoinResult, ForwardJoinTraceFault, ForwardJoinTracer, GrainKey,
        GrainScalar, InMemoryCutProvider, JoinMatchState, JoinUnmatchedReason, Row,
        ScanSpyProvider, Value, execute_forward_join, execute_forward_join_traced, execute_linear,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID,
    };
    use serde_json::Value as JsonValue;

    const BASE_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const COMPANION_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const J05_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/joins/j05_forward_join_execution_cases.json");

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
    const KEY_ID: &str = "key-v04-active-2026";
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

    fn exact_int(v: i128) -> Value {
        let tracker = ExactTracker::new(ExactBudget::default());
        Value::ExactInt(ExactBigInt::from_i128(v, &tracker).expect("exact int"))
    }

    fn seg_int(v: i64) -> CanonicalValue {
        CanonicalValue::ExactInt(ExactInt::parse(&v.to_string()).expect("exact int"))
    }

    fn grain_str(field: &str, value: &str) -> GrainKey {
        GrainKey {
            fields: vec![field.to_owned()],
            values: vec![GrainScalar::String(value.to_owned())],
        }
    }

    fn key_tuple_str(value: &str) -> JoinKeyTuple {
        JoinKeyTuple::new(vec![JoinKeyScalar::string(value).expect("valid key")])
            .expect("valid tuple")
    }

    fn subject_binding(relation: &str, cut: &str) -> JoinSubjectBinding {
        JoinSubjectBinding {
            relation: relation.to_owned(),
            layer: Layer::Silver,
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            native_cut_digest: cut.to_owned(),
            cut_timestamp: ts(CUT_TIME),
            resolver_version: RESOLVER_VERSION.to_owned(),
            branch_id: BRANCH_MAIN.to_owned(),
        }
    }

    fn checked_auth() -> CheckedAuthorization {
        CheckedAuthorization {
            audience: AUDIENCE.to_owned(),
            population_scope: POPULATION_SCOPE.to_owned(),
            grant: AudienceGrant::Entitled,
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ]),
            authorized_relations: BTreeSet::from(["Customer".to_owned(), "Order".to_owned()]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        }
    }

    fn build_trust_and_verifier() -> (TrustSnapshot, String, OfflineJoinWitnessVerifier) {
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
            allowed_relations: vec!["Customer".to_owned(), "Order".to_owned()],
            allowed_claim_kinds: vec![
                CompletenessKind::CompleteRelation,
                CompletenessKind::CompleteKeySet,
                CompletenessKind::EmptyCompleteRange,
            ],
            allowed_scope_digests: Vec::new(),
        };
        let snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "trust-v04-2026".to_owned(),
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
        let digest = trust_snapshot_digest_hex(&snapshot).expect("trust snapshot digest");
        (snapshot, digest, verifier)
    }

    struct AdmittedForward {
        checked: CheckedJoinExecutionContext,
        match_witness: JoinMatchWitness,
    }

    impl AdmittedForward {
        fn match_witness_digest(&self) -> &str {
            self.checked.match_witness_digest()
        }
    }

    struct V04Harness {
        pair: CheckedCatalogPair,
        snapshot: TrustSnapshot,
        snapshot_digest: String,
        verifier: OfflineJoinWitnessVerifier,
        auth: CheckedAuthorization,
    }

    impl V04Harness {
        fn new() -> Self {
            Self::from_catalog_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)
        }

        fn with_nullable_customer_region() -> Self {
            let mut companion: JsonValue =
                serde_json::from_str(COMPANION_CATALOG_JSON).expect("parse companion");
            companion["relations"]["Customer"]["fields"]["region"]["nullable"] =
                JsonValue::Bool(true);
            let companion_str = serde_json::to_string(&companion).expect("serialize companion");
            Self::from_catalog_json(BASE_CATALOG_JSON, &companion_str)
        }

        fn from_catalog_json(base_json: &str, companion_json: &str) -> Self {
            let pair = load_checked_catalog_pair_json(base_json, companion_json)
                .expect("catalog pair must validate");
            let (snapshot, snapshot_digest, verifier) = build_trust_and_verifier();
            Self {
                pair,
                snapshot,
                snapshot_digest,
                verifier,
                auth: checked_auth(),
            }
        }

        fn with_order_tag_and_score() -> Self {
            let mut base: JsonValue = serde_json::from_str(BASE_CATALOG_JSON).expect("parse base");
            let order_fields = base["relations"][1]["fields"]
                .as_array_mut()
                .expect("Order fields array");
            order_fields.push(serde_json::json!({
                "id": "tag",
                "physicalType": "String",
                "semanticType": {
                    "quantityKind": "OrderTag",
                    "unit": "code",
                    "currency": null,
                    "temporalRole": null,
                    "law": "NON_ADDITIVE",
                    "additiveAcross": [],
                    "zeroDenominator": null
                }
            }));
            order_fields.push(serde_json::json!({
                "id": "score",
                "physicalType": "Float64",
                "semanticType": {
                    "quantityKind": "OrderScore",
                    "unit": "ratio",
                    "currency": null,
                    "temporalRole": null,
                    "law": "NON_ADDITIVE",
                    "additiveAcross": [],
                    "zeroDenominator": null
                }
            }));
            let base_str = serde_json::to_string(&base).expect("serialize base");
            let parsed_base = load_catalog_v2_json(&base_str).expect("load modified base");
            let base_digest = catalog_digest_hex(&parsed_base).expect("digest modified base");

            let mut companion: JsonValue =
                serde_json::from_str(COMPANION_CATALOG_JSON).expect("parse companion");
            companion["baseCatalogDigest"] = JsonValue::String(base_digest);
            companion["relations"]["Order"]["fields"]["tag"] = serde_json::json!({
                "nullable": false,
                "domain": null,
                "roles": ["quasi"]
            });
            companion["relations"]["Order"]["fields"]["score"] = serde_json::json!({
                "nullable": false,
                "domain": null,
                "roles": ["quasi"]
            });
            let companion_str = serde_json::to_string(&companion).expect("serialize companion");
            Self::from_catalog_json(&base_str, &companion_str)
        }

        fn pinned_pair(&self) -> PinnedCatalogPair {
            PinnedCatalogPair::new(self.pair.base_digest(), self.pair.companion_digest())
                .expect("pinned catalog pair")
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

        fn produce_and_admit_with_evidence(
            &self,
            ir: &QueryIrV2,
            left_rel: &str,
            right_rel: &str,
            orders_seg: Vec<SegmentRow>,
            customers_seg: Vec<SegmentRow>,
            desired_mode: JoinMatchCoverageMode,
        ) -> (CheckedJoinAdmissionOutcome, ProducedJoinEvidence) {
            let mut seg_provider = CutBoundJoinProvider::new(
                PROVIDER_KIND,
                NAMESPACE,
                CUT_A,
                ts(CUT_TIME),
                RESOLVER_VERSION,
                BRANCH_MAIN,
            )
            .expect("cut bound provider");
            seg_provider
                .insert_relation("Order", orders_seg)
                .expect("insert Order");
            seg_provider
                .insert_relation("Customer", customers_seg)
                .expect("insert Customer");
            let spy = CountingJoinProvider::new(&seg_provider);
            let left_subject = subject_binding(left_rel, CUT_A);
            let right_subject = subject_binding(right_rel, CUT_A);
            let join = ir.join_node();
            let join_auth =
                JoinAuthorizationPolicy::allow(&join.relationship, join.kind, join.direction);
            let prod_auth = self.producer_auth();
            let cancelled = AtomicBool::new(false);
            let produced: ProducedJoinEvidence = produce_join_evidence(
                &JoinProducerRequest {
                    ir,
                    catalog_pair: &self.pair,
                    left_subject: &left_subject,
                    right_subject: &right_subject,
                    join_authorization: &join_auth,
                    checked_authorization: &self.auth,
                    desired_mode,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &prod_auth,
                    cancelled: &cancelled,
                },
                &spy,
            )
            .expect("authorized evidence producer must succeed");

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
            (outcome, produced)
        }

        fn produce_and_admit(
            &self,
            ir: &QueryIrV2,
            left_rel: &str,
            right_rel: &str,
            orders_seg: Vec<SegmentRow>,
            customers_seg: Vec<SegmentRow>,
            desired_mode: JoinMatchCoverageMode,
        ) -> CheckedJoinAdmissionOutcome {
            self.produce_and_admit_with_evidence(
                ir,
                left_rel,
                right_rel,
                orders_seg,
                customers_seg,
                desired_mode,
            )
            .0
        }

        fn admit_forward(
            &self,
            ir: &QueryIrV2,
            orders_seg: Vec<SegmentRow>,
            customers_seg: Vec<SegmentRow>,
            desired_mode: JoinMatchCoverageMode,
        ) -> AdmittedForward {
            let (outcome, produced) = self.produce_and_admit_with_evidence(
                ir,
                "Order",
                "Customer",
                orders_seg,
                customers_seg,
                desired_mode,
            );
            match outcome {
                CheckedJoinAdmissionOutcome::Admitted(ctx) => AdmittedForward {
                    checked: *ctx,
                    match_witness: produced.match_witness,
                },
                other => panic!("expected Admitted, got {other:?}"),
            }
        }

        fn execute_forward(
            &self,
            admitted: &AdmittedForward,
            ir: &QueryIrV2,
            provider: &dyn ken_exec::CutProvider,
            budget: ForwardJoinBudget,
        ) -> Result<ForwardJoinResult, ForwardJoinError> {
            let left_subject = subject_binding("Order", CUT_A);
            let right_subject = subject_binding("Customer", CUT_A);
            let pinned = self.pinned_pair();
            let join = ir.join_node();
            let join_auth =
                JoinAuthorizationPolicy::allow(&join.relationship, join.kind, join.direction);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_subject,
                right_subject: &right_subject,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &self.auth,
                trust_snapshot_digest: &self.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &exec_ctx.cancelled,
            };
            let request = ForwardJoinDispatchRequest {
                checked: &admitted.checked,
                match_witness: &admitted.match_witness,
                catalog_pair: &self.pair,
                ir,
                contracts: &contracts,
                exec_ctx: &exec_ctx,
                budget,
            };
            execute_forward_join(&request, provider)
        }
    }

    fn order_row(id: &str, buyer: Option<&str>, cents: i128, ev: &str) -> Row {
        let mut fields = BTreeMap::new();
        fields.insert("id".to_owned(), Value::String(id.to_owned()));
        fields.insert(
            "buyer".to_owned(),
            buyer.map_or(Value::Null, |b| Value::String(b.to_owned())),
        );
        fields.insert("cents".to_owned(), exact_int(cents));
        Row::with_evidence(fields, vec![ev.to_owned()])
    }

    fn order_seg(id: &str, buyer: Option<&str>, cents: i64) -> SegmentRow {
        let mut values = BTreeMap::new();
        values.insert("id".to_owned(), CanonicalValue::String(id.to_owned()));
        values.insert(
            "buyer".to_owned(),
            buyer.map_or(CanonicalValue::Null, |b| {
                CanonicalValue::String(b.to_owned())
            }),
        );
        values.insert("cents".to_owned(), seg_int(cents));
        SegmentRow { values }
    }

    fn customer_row(id: &str, region: Option<&str>, ev: &str) -> Row {
        let mut fields = BTreeMap::new();
        fields.insert("id".to_owned(), Value::String(id.to_owned()));
        fields.insert(
            "region".to_owned(),
            region.map_or(Value::Null, |r| Value::String(r.to_owned())),
        );
        Row::with_evidence(fields, vec![ev.to_owned()])
    }

    fn customer_seg(id: &str, region: Option<&str>) -> SegmentRow {
        let mut values = BTreeMap::new();
        values.insert("id".to_owned(), CanonicalValue::String(id.to_owned()));
        values.insert(
            "region".to_owned(),
            region.map_or(CanonicalValue::Null, |r| {
                CanonicalValue::String(r.to_owned())
            }),
        );
        SegmentRow { values }
    }

    fn canonical_orders() -> (Vec<Row>, Vec<SegmentRow>) {
        (
            vec![
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("2", Some("A"), 200, "ev:order:2"),
                order_row("3", None, 300, "ev:order:3"),
            ],
            vec![
                order_seg("1", Some("A"), 100),
                order_seg("2", Some("A"), 200),
                order_seg("3", None, 300),
            ],
        )
    }

    fn canonical_customers() -> (Vec<Row>, Vec<SegmentRow>) {
        (
            vec![
                customer_row("A", Some("us-east"), "ev:customer:A"),
                customer_row("B", Some("us-west"), "ev:customer:B"),
                customer_row("C", Some("eu-west"), "ev:customer:C"),
            ],
            vec![
                customer_seg("A", Some("us-east")),
                customer_seg("B", Some("us-west")),
                customer_seg("C", Some("eu-west")),
            ],
        )
    }

    fn make_provider(orders: Vec<Row>, customers: Vec<Row>) -> InMemoryCutProvider {
        let mut provider = InMemoryCutProvider::new();
        provider.insert(CUT_A, "Order", orders);
        provider.insert(CUT_A, "Customer", customers);
        provider
    }

    fn base_forward_join_node(kind: JoinKind) -> JoinNode {
        JoinNode {
            kind,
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
        }
    }

    fn wrap_ir(companion_digest: &str, root: QueryNodeV2) -> QueryIrV2 {
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: companion_digest.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            parameters: BTreeMap::new(),
            root,
        }
    }

    fn project_order_and_region(join: JoinNode) -> QueryNodeV2 {
        QueryNodeV2::Project {
            input: Box::new(QueryNodeV2::Join(join)),
            fields: vec![
                ProjectedFieldV2 {
                    alias: "order_id".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "id".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedFieldV2 {
                    alias: "buyer_id".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "buyer".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedFieldV2 {
                    alias: "customer_region".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedFieldV2 {
                    alias: "order_cents".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        }
    }

    fn group_sum_cents(input: QueryNodeV2) -> QueryNodeV2 {
        QueryNodeV2::Group {
            input: Box::new(input),
            keys: Vec::new(),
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
        }
    }

    fn shuffle_seeded<T>(slice: &mut [T], seed: &mut u64) {
        for i in (1..slice.len()).rev() {
            *seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let j =
                usize::try_from((*seed >> 33) % u64::try_from(i + 1).expect("u64")).expect("usize");
            slice.swap(i, j);
        }
    }

    fn rows_to_oracle_tuples(
        rows: &[ken_exec::ForwardJoinOutputRow],
    ) -> Vec<(String, Value, Value, Value, bool, Option<String>)> {
        rows.iter()
            .map(|row| {
                let Value::String(oid) = row.fields.get("order_id").expect("order_id") else {
                    panic!("order_id string");
                };
                let (is_matched, right_id) = match &row.match_state {
                    Some(JoinMatchState::Matched { right_grain }) => {
                        let GrainScalar::String(cid) = &right_grain.values[0] else {
                            panic!("right grain string");
                        };
                        (true, Some(cid.clone()))
                    }
                    Some(JoinMatchState::Unmatched { .. }) => (false, None),
                    None => panic!("ungrouped row must carry match_state"),
                };
                (
                    oid.clone(),
                    row.fields.get("buyer_id").expect("buyer").clone(),
                    row.fields.get("customer_region").expect("region").clone(),
                    row.fields.get("order_cents").expect("cents").clone(),
                    is_matched,
                    right_id,
                )
            })
            .collect()
    }

    fn project_equal_buyer_region_cents() -> QueryNodeV2 {
        QueryNodeV2::Project {
            input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
            fields: vec![
                ProjectedFieldV2 {
                    alias: "buyer_id".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "buyer".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedFieldV2 {
                    alias: "customer_region".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Right,
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedFieldV2 {
                    alias: "amount_cents".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        }
    }

    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..items.len() {
            let mut rest = items.to_vec();
            let picked = rest.remove(i);
            for mut tail in permutations(&rest) {
                let mut seq = Vec::with_capacity(items.len());
                seq.push(picked.clone());
                seq.append(&mut tail);
                out.push(seq);
            }
        }
        out
    }

    /// Independent nested-loop reference oracle for J05 forward Inner/Left joins (`RFC-11` §J05, §J08).
    /// Returns `(order_id, buyer, right_region, cents, is_matched, right_id)` sorted by `order_id`.
    fn nested_loop_oracle(
        kind: JoinKind,
        orders: &[Row],
        customers: &[Row],
    ) -> Vec<(String, Value, Value, Value, bool, Option<String>)> {
        let mut out = Vec::new();
        for order in orders {
            let Value::String(order_id) = order.fields.get("id").expect("id") else {
                panic!("order id must be string");
            };
            let buyer = order.fields.get("buyer").expect("buyer").clone();
            let cents = order.fields.get("cents").expect("cents").clone();

            let matched_right = match &buyer {
                Value::Null => None,
                Value::String(b) => customers
                    .iter()
                    .find(|c| matches!(c.fields.get("id"), Some(Value::String(cid)) if cid == b)),
                other => panic!("unexpected buyer {other:?}"),
            };

            match (kind, matched_right) {
                (_, Some(cust)) => {
                    let Value::String(cid) = cust.fields.get("id").expect("cid") else {
                        panic!("cid must be string");
                    };
                    let region = cust.fields.get("region").expect("region").clone();
                    out.push((
                        order_id.clone(),
                        buyer,
                        region,
                        cents,
                        true,
                        Some(cid.clone()),
                    ));
                }
                (JoinKind::Inner, None) => {}
                (JoinKind::Left, None) => {
                    out.push((order_id.clone(), buyer, Value::Null, cents, false, None));
                }
                (JoinKind::Anti, _) => panic!("oracle only covers forward Inner/Left"),
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    mod golden {
        use super::*;

        #[test]
        fn j05_fixture_file_matches_catalog_digests_and_case_inventory() {
            // Oracle: fixtures/joins/j05_forward_join_execution_cases.json & RFC-11 §J05.
            let fixture: JsonValue =
                serde_json::from_str(J05_FIXTURE_JSON).expect("parse J05 fixture");
            assert_eq!(fixture["probe"], "J05");
            assert_eq!(fixture["issue"], "flyingrobots/ken#123");
            let pair = load_checked_catalog_pair_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)
                .expect("catalog pair");
            assert_eq!(fixture["catalogs"]["baseDigest"], pair.base_digest());
            assert_eq!(
                fixture["catalogs"]["companionDigest"],
                pair.companion_digest()
            );
            assert!(
                fixture["goldenCases"]
                    .as_array()
                    .expect("goldenCases")
                    .len()
                    >= 5
            );
            assert!(
                fixture["boundaryCases"]
                    .as_array()
                    .expect("boundaryCases")
                    .len()
                    >= 5
            );
        }

        #[test]
        fn j05_forward_inner_emits_orders_1_and_2_with_sum_300() {
            // Oracle: RFC-11 §J05 & flyingrobots/ken#123 acceptance criterion.
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(orders, customers);

            // 1. Row-level forward inner join.
            let row_ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Inner)),
            );
            let checked_rows = harness.admit_forward(
                &row_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let spy = ScanSpyProvider::new(provider.clone());
            let row_res = harness
                .execute_forward(&checked_rows, &row_ir, &spy, ForwardJoinBudget::DEFAULT)
                .expect("forward inner rows must succeed");

            assert_eq!(spy.scan_count(), 2);
            assert_eq!(row_res.usage.left_scans, 1);
            assert_eq!(row_res.usage.right_scans, 1);
            assert_eq!(row_res.rows.len(), 2);
            assert_eq!(
                row_res.rows[0].fields.get("order_id"),
                Some(&Value::String("1".to_owned()))
            );
            assert_eq!(
                row_res.rows[0].fields.get("customer_region"),
                Some(&Value::String("us-east".to_owned()))
            );
            assert_eq!(
                row_res.rows[0].preserved_left_grains,
                vec![grain_str("id", "1")]
            );
            assert_eq!(
                row_res.rows[0].match_state,
                Some(JoinMatchState::Matched {
                    right_grain: grain_str("id", "A"),
                })
            );
            assert_eq!(
                row_res.rows[0].evidence_refs,
                vec!["ev:customer:A".to_owned(), "ev:order:1".to_owned()]
            );

            assert_eq!(
                row_res.rows[1].fields.get("order_id"),
                Some(&Value::String("2".to_owned()))
            );
            assert_eq!(
                row_res.rows[1].preserved_left_grains,
                vec![grain_str("id", "2")]
            );
            assert_eq!(
                row_res.rows[1].match_state,
                Some(JoinMatchState::Matched {
                    right_grain: grain_str("id", "A"),
                })
            );
            assert_eq!(
                row_res.rows[1].evidence_refs,
                vec!["ev:customer:A".to_owned(), "ev:order:2".to_owned()]
            );

            // 2. Aggregated forward inner join: SUM(cents) = 300, COUNT(*) = 2, preserving both grains.
            let agg_ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
            );
            let checked_agg = harness.admit_forward(
                &agg_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let agg_res = harness
                .execute_forward(&checked_agg, &agg_ir, &provider, ForwardJoinBudget::DEFAULT)
                .expect("forward inner sum must succeed");

            assert_eq!(agg_res.rows.len(), 1);
            assert_eq!(
                agg_res.rows[0].fields.get("total_cents"),
                Some(&exact_int(300))
            );
            assert_eq!(
                agg_res.rows[0].fields.get("order_count"),
                Some(&exact_int(2))
            );
            assert_eq!(
                agg_res.rows[0].preserved_left_grains,
                vec![grain_str("id", "1"), grain_str("id", "2")]
            );
            assert_eq!(agg_res.rows[0].lineage.len(), 2);
            assert_eq!(
                agg_res.rows[0].evidence_refs,
                vec![
                    "ev:customer:A".to_owned(),
                    "ev:order:1".to_owned(),
                    "ev:order:2".to_owned(),
                ]
            );
        }

        #[test]
        fn j05_forward_left_emits_orders_1_2_3_with_sum_600() {
            // Oracle: RFC-11 §J05 & flyingrobots/ken#123 acceptance criterion.
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(orders, customers);

            // 1. Row-level forward left join.
            let row_ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Left)),
            );
            let checked_rows = harness.admit_forward(
                &row_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let row_res = harness
                .execute_forward(
                    &checked_rows,
                    &row_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("forward left rows must succeed");

            assert_eq!(row_res.rows.len(), 3);
            let ids: Vec<Option<&Value>> = row_res
                .rows
                .iter()
                .map(|r| r.fields.get("order_id"))
                .collect();
            assert_eq!(
                ids,
                vec![
                    Some(&Value::String("1".to_owned())),
                    Some(&Value::String("2".to_owned())),
                    Some(&Value::String("3".to_owned())),
                ]
            );
            assert_eq!(
                row_res.rows[2].fields.get("customer_region"),
                Some(&Value::Null)
            );
            assert_eq!(
                row_res.rows[2].match_state,
                Some(JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::NullJoinKey {
                        null_fields: vec!["buyer".to_owned()],
                    },
                })
            );
            assert_eq!(row_res.rows[2].evidence_refs, vec!["ev:order:3".to_owned()]);

            // 2. Aggregated forward left join: SUM(cents) = 600, COUNT(*) = 3, preserving grains 1, 2, 3.
            let agg_ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(QueryNodeV2::Join(base_forward_join_node(JoinKind::Left))),
            );
            let checked_agg = harness.admit_forward(
                &agg_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let agg_res = harness
                .execute_forward(&checked_agg, &agg_ir, &provider, ForwardJoinBudget::DEFAULT)
                .expect("forward left sum must succeed");

            assert_eq!(agg_res.rows.len(), 1);
            assert_eq!(
                agg_res.rows[0].fields.get("total_cents"),
                Some(&exact_int(600))
            );
            assert_eq!(
                agg_res.rows[0].fields.get("order_count"),
                Some(&exact_int(3))
            );
            assert_eq!(
                agg_res.rows[0].preserved_left_grains,
                vec![
                    grain_str("id", "1"),
                    grain_str("id", "2"),
                    grain_str("id", "3"),
                ]
            );
            assert_eq!(agg_res.rows[0].lineage.len(), 3);
            assert_eq!(
                agg_res.rows[0].lineage[2].match_state,
                JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::NullJoinKey {
                        null_fields: vec!["buyer".to_owned()],
                    },
                }
            );
        }

        #[test]
        fn j05_equal_projected_values_preserve_both_order_grains() {
            // Oracle: RFC-11 §J05 & flyingrobots/ken#123 ("Equal projected values preserve both order grains").
            let harness = V04Harness::new();
            let orders = vec![
                order_row("1", Some("A"), 150, "ev:order:1"),
                order_row("2", Some("A"), 150, "ev:order:2"),
                order_row("3", None, 300, "ev:order:3"),
            ];
            let orders_seg = vec![
                order_seg("1", Some("A"), 150),
                order_seg("2", Some("A"), 150),
                order_seg("3", None, 300),
            ];
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(orders, customers);

            // Project ONLY buyer, region, and cents (hiding Order.id completely).
            let proj_node = project_equal_buyer_region_cents();
            let proj_ir = wrap_ir(harness.pair.companion_digest(), proj_node.clone());
            let checked = harness.admit_forward(
                &proj_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res = harness
                .execute_forward(&checked, &proj_ir, &provider, ForwardJoinBudget::DEFAULT)
                .expect("projected equal rows must preserve multiplicity and grains");

            // Both rows have 100% identical projected fields, yet both survive with distinct grains & lineage.
            assert_eq!(res.rows.len(), 2);
            assert_eq!(res.rows[0].fields, res.rows[1].fields);
            assert_eq!(
                res.rows[0].preserved_left_grains,
                vec![grain_str("id", "1")]
            );
            assert_eq!(
                res.rows[1].preserved_left_grains,
                vec![grain_str("id", "2")]
            );
            assert_ne!(
                res.rows[0].lineage[0].left_evidence_refs,
                res.rows[1].lineage[0].left_evidence_refs
            );

            // Aggregating over the equal projected values sums BOTH orders (150 + 150 = 300).
            let grouped_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Group {
                    input: Box::new(proj_node),
                    keys: vec![GroupKeyV2 {
                        alias: "customer_region".to_owned(),
                        expr: ExprV2::AliasRef {
                            alias: "customer_region".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![
                        MeasureV2 {
                            alias: "sum_cents".to_owned(),
                            op: AggregateOp::Sum,
                            expr: Some(ExprV2::AliasRef {
                                alias: "amount_cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactInt,
                        },
                        MeasureV2 {
                            alias: "cnt".to_owned(),
                            op: AggregateOp::Count,
                            expr: None,
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                },
            );
            let checked_grp = harness.admit_forward(
                &grouped_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let grp_res = harness
                .execute_forward(
                    &checked_grp,
                    &grouped_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("grouped equal projections must preserve both order grains");

            assert_eq!(grp_res.rows.len(), 1);
            assert_eq!(
                grp_res.rows[0].fields.get("sum_cents"),
                Some(&exact_int(300))
            );
            assert_eq!(grp_res.rows[0].fields.get("cnt"), Some(&exact_int(2)));
            assert_eq!(
                grp_res.rows[0].preserved_left_grains,
                vec![grain_str("id", "1"), grain_str("id", "2")]
            );
        }

        #[test]
        fn j05_left_unmatched_verified_absence_carries_witness_digest() {
            // Oracle: RFC-11 §J05 (unmatched non-null key binds verified absence witness).
            let harness = V04Harness::new();
            let orders = vec![
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("3", None, 300, "ev:order:3"),
                order_row("4", Some("D"), 400, "ev:order:4"),
            ];
            let orders_seg = vec![
                order_seg("1", Some("A"), 100),
                order_seg("3", None, 300),
                order_seg("4", Some("D"), 400),
            ];
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(orders, customers);

            let left_ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Left)),
            );
            let checked = harness.admit_forward(
                &left_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let res = harness
                .execute_forward(&checked, &left_ir, &provider, ForwardJoinBudget::DEFAULT)
                .expect("forward left with verified absence must succeed");

            assert_eq!(res.rows.len(), 3);
            assert_eq!(
                res.rows[0].match_state,
                Some(JoinMatchState::Matched {
                    right_grain: grain_str("id", "A"),
                })
            );
            assert_eq!(
                res.rows[1].match_state,
                Some(JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::NullJoinKey {
                        null_fields: vec!["buyer".to_owned()],
                    },
                })
            );
            assert_eq!(
                res.rows[2].match_state,
                Some(JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::VerifiedAbsence {
                        demanded_key: key_tuple_str("D"),
                        match_witness_digest: checked.match_witness_digest().to_owned(),
                    },
                })
            );

            // Inner drops both order 3 (null key) and order 4 (verified absence).
            let inner_ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Inner)),
            );
            let checked_inner = harness.admit_forward(
                &inner_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let inner_res = harness
                .execute_forward(
                    &checked_inner,
                    &inner_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("inner join drops absent and null keys");
            assert_eq!(inner_res.rows.len(), 1);
            assert_eq!(
                inner_res.rows[0].preserved_left_grains,
                vec![grain_str("id", "1")]
            );
        }

        #[test]
        fn j05_proven_empty_left_executes_zero_right_scans() {
            // Oracle: RFC-11 §J04 (proven empty left requires zero right scans).
            let harness = V04Harness::new();
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(Vec::new(), customers);
            let spy = ScanSpyProvider::new(provider);

            let agg_ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(QueryNodeV2::Join(base_forward_join_node(JoinKind::Left))),
            );
            let checked = harness.admit_forward(
                &agg_ir,
                Vec::new(),
                customers_seg,
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let res = harness
                .execute_forward(&checked, &agg_ir, &spy, ForwardJoinBudget::DEFAULT)
                .expect("empty left join must succeed with zero right scans");

            assert_eq!(spy.scan_count(), 1);
            assert_eq!(res.usage.left_scans, 1);
            assert_eq!(res.usage.right_scans, 0);
            assert_eq!(res.rows.len(), 1);
            assert_eq!(res.rows[0].fields.get("order_count"), Some(&exact_int(0)));
            assert_eq!(res.rows[0].fields.get("total_cents"), Some(&Value::Null));
            assert_eq!(res.rows[0].preserved_left_grains, Vec::new());
        }

        #[test]
        fn j05_local_right_filter_vs_post_join_filter_preserves_unmatched_order() {
            // Oracle: flyingrobots/ken#123 Known failure mode & RFC-11 §J03.
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(orders, customers);

            // 1. Local filter inside right operand (`Customer.region = 'us-west'`):
            //    Customer A ('us-east') is filtered out BEFORE index build, so in a LEFT join
            //    orders 1, 2, 3 ALL survive (1 & 2 via VerifiedAbsence, 3 via NullJoinKey) totaling 600.
            let mut local_filtered_join = base_forward_join_node(JoinKind::Left);
            local_filtered_join.right = JoinOperand::Filter {
                input: Box::new(local_filtered_join.right),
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
            };
            let local_ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(QueryNodeV2::Join(local_filtered_join)),
            );
            let checked_local = harness.admit_forward(
                &local_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let local_res = harness
                .execute_forward(
                    &checked_local,
                    &local_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("local right filter must preserve unmatched left rows");
            assert_eq!(
                local_res.rows[0].fields.get("total_cents"),
                Some(&exact_int(600))
            );
            assert_eq!(
                local_res.rows[0].fields.get("order_count"),
                Some(&exact_int(3))
            );
            assert_eq!(
                local_res.rows[0].preserved_left_grains,
                vec![
                    grain_str("id", "1"),
                    grain_str("id", "2"),
                    grain_str("id", "3"),
                ]
            );
            assert!(matches!(
                local_res.rows[0].lineage[0].match_state,
                JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::VerifiedAbsence { .. }
                }
            ));

            // 2. Post-join filter (`right.region = 'us-west'`) AFTER null extension:
            //    Orders 1 & 2 match A ('us-east') -> false; Order 3 is null-extended (NULL) -> unknown.
            //    All 3 orders are erased!
            let post_filter_node = QueryNodeV2::Filter {
                input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Left))),
                predicate: ExprV2::Compare {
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
            };
            let post_ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(post_filter_node),
            );
            let checked_post = harness.admit_forward(
                &post_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let post_res = harness
                .execute_forward(
                    &checked_post,
                    &post_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("post-join filter must run cleanly");
            assert_eq!(
                post_res.rows[0].fields.get("order_count"),
                Some(&exact_int(0))
            );
            assert_eq!(
                post_res.rows[0].fields.get("total_cents"),
                Some(&Value::Null)
            );
        }

        #[test]
        fn j05_all_36_input_permutations_match_independent_nested_loop_oracle() {
            // Oracle: RFC-11 §J05 & §J08 (36 fixture permutations agree with nested-loop oracle).
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let order_perms = permutations(&orders);
            let cust_perms = permutations(&customers);
            assert_eq!(order_perms.len() * cust_perms.len(), 36);

            for kind in [JoinKind::Inner, JoinKind::Left] {
                let expected_oracle = nested_loop_oracle(kind, &orders, &customers);
                let ir = wrap_ir(
                    harness.pair.companion_digest(),
                    project_order_and_region(base_forward_join_node(kind)),
                );
                let checked = harness.admit_forward(
                    &ir,
                    orders_seg.clone(),
                    customers_seg.clone(),
                    JoinMatchCoverageMode::FullRightRelation,
                );

                let mut baseline_rows = None;
                for o_perm in &order_perms {
                    for c_perm in &cust_perms {
                        let provider = make_provider(o_perm.clone(), c_perm.clone());
                        let res = harness
                            .execute_forward(&checked, &ir, &provider, ForwardJoinBudget::DEFAULT)
                            .expect("permuted forward join must succeed");

                        // Compare against independent nested-loop oracle.
                        let observed: Vec<(String, Value, Value, Value, bool, Option<String>)> =
                            res.rows
                                .iter()
                                .map(|row| {
                                    let Value::String(oid) =
                                        row.fields.get("order_id").expect("order_id")
                                    else {
                                        panic!("order_id string");
                                    };
                                    let (is_matched, right_id) = match &row.match_state {
                                        Some(JoinMatchState::Matched { right_grain }) => {
                                            let GrainScalar::String(cid) = &right_grain.values[0]
                                            else {
                                                panic!("right grain string");
                                            };
                                            (true, Some(cid.clone()))
                                        }
                                        Some(JoinMatchState::Unmatched { .. }) => (false, None),
                                        None => panic!("ungrouped row must carry match_state"),
                                    };
                                    (
                                        oid.clone(),
                                        row.fields.get("buyer_id").expect("buyer").clone(),
                                        row.fields.get("customer_region").expect("region").clone(),
                                        row.fields.get("order_cents").expect("cents").clone(),
                                        is_matched,
                                        right_id,
                                    )
                                })
                                .collect();
                        assert_eq!(observed, expected_oracle);

                        // Assert byte-for-byte identical output rows, grains, match_state, and lineage across all 36 perms.
                        if let Some(ref base) = baseline_rows {
                            assert_eq!(&res.rows, base);
                        } else {
                            baseline_rows = Some(res.rows);
                        }
                    }
                }
            }
        }

        #[test]
        fn j05_sort_and_limit_use_canonical_left_grain_tie_break() {
            // Oracle: RFC-11 §J05 (deterministic tie-break using canonical left grain before limit).
            let harness = V04Harness::new();
            let orders_a = vec![
                order_row("2", Some("A"), 100, "ev:order:2"),
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("3", None, 300, "ev:order:3"),
            ];
            let orders_b = vec![
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("2", Some("A"), 100, "ev:order:2"),
                order_row("3", None, 300, "ev:order:3"),
            ];
            let orders_seg = vec![
                order_seg("1", Some("A"), 100),
                order_seg("2", Some("A"), 100),
                order_seg("3", None, 300),
            ];
            let (customers, customers_seg) = canonical_customers();

            // Sort by cents ASC (ties between Order 1 and Order 2 both at 100) then LIMIT 1.
            let ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Limit {
                    count: 1,
                    input: Box::new(QueryNodeV2::Sort {
                        input: Box::new(project_order_and_region(base_forward_join_node(
                            JoinKind::Left,
                        ))),
                        keys: vec![SortKeyV2 {
                            expr: ExprV2::AliasRef {
                                alias: "order_cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            direction: SortDirection::Asc,
                            nulls: NullsOrder::Last,
                        }],
                    }),
                },
            );
            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_a = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(orders_a, customers.clone()),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("sort+limit A");
            let res_b = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(orders_b, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("sort+limit B");

            assert_eq!(res_a.rows, res_b.rows);
            assert_eq!(res_a.rows.len(), 1);
            assert_eq!(
                res_a.rows[0].preserved_left_grains,
                vec![grain_str("id", "1")]
            );
        }

        #[test]
        fn j05_v1_linear_scans_and_wire_rows_remain_compatible() {
            // Oracle: flyingrobots/ken#123 Contracts touched ("V1 scans and wire rows remain compatible").
            let mut provider = InMemoryCutProvider::new();
            provider.insert(
                CUT_A,
                "Order",
                vec![order_row("1", Some("A"), 100, "ev:order:1")],
            );
            let ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "Order".to_owned(),
                        schema_digest: None,
                    },
                },
            };
            let plan = AdmittedPlan {
                query_ir_digest: "0".repeat(64),
                cut_digest: CUT_A.to_owned(),
                catalog_digest: "1".repeat(64),
                obligations: Vec::new(),
            };
            let ctx = ExecContext::with_scopes(["Order"]);
            let rows = execute_linear(&plan, &ir, &provider, &ctx).expect("v1 scan must succeed");
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0].fields.get("id"),
                Some(&Value::String("1".to_owned()))
            );
            assert_eq!(rows[0].evidence_refs, vec!["ev:order:1".to_owned()]);
        }

        #[test]
        fn j05_binary64_profile_forward_join_executes_deterministically() {
            // Oracle: RFC-02 & RFC-11 §J05 (ken.binary64.finite/v1 supported under v2 forward join).
            let harness = V04Harness::new();
            let orders = vec![
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("2", Some("A"), 200, "ev:order:2"),
                order_row("3", None, 300, "ev:order:3"),
            ];
            let orders_seg = vec![
                order_seg("1", Some("A"), 100),
                order_seg("2", Some("A"), 200),
                order_seg("3", None, 300),
            ];
            let (customers, customers_seg) = canonical_customers();
            let mut ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Left)),
            );
            ir.numeric_profile = KEN_BINARY64_PROFILE_ID.to_owned();
            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(orders, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("binary64 profile forward join must succeed");
            assert_eq!(res.rows.len(), 3);
        }

        #[test]
        fn j05_raw_join_output_and_v1_row_projection_and_exact_int_grain_ordering() {
            // Oracle: RFC-11 §J05 (raw join emits side-qualified fields, to_v1_row preserves wire compat,
            // and ExactInt grain scalars order numerically rather than lexicographically).
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let raw_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(base_forward_join_node(JoinKind::Left)),
            );
            let checked = harness.admit_forward(
                &raw_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res = harness
                .execute_forward(
                    &checked,
                    &raw_ir,
                    &make_provider(orders, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("raw forward left join must succeed");
            assert_eq!(res.rows.len(), 3);
            assert_eq!(
                res.rows[0].fields.get("left.id"),
                Some(&Value::String("1".to_owned()))
            );
            assert_eq!(
                res.rows[0].fields.get("right.region"),
                Some(&Value::String("us-east".to_owned()))
            );
            assert_eq!(res.rows[2].fields.get("right.region"), Some(&Value::Null));
            let v1_row = res.rows[0].to_v1_row();
            assert_eq!(v1_row.fields, res.rows[0].fields);
            assert_eq!(v1_row.evidence_refs, res.rows[0].evidence_refs);

            // ExactInt grain ordering must be numeric (-10 < -2 < 2 < 10), not lexicographic.
            let mut scalars = vec![
                GrainScalar::ExactInt("10".to_owned()),
                GrainScalar::ExactInt("-2".to_owned()),
                GrainScalar::ExactInt("2".to_owned()),
                GrainScalar::ExactInt("-10".to_owned()),
            ];
            scalars.sort();
            assert_eq!(
                scalars,
                vec![
                    GrainScalar::ExactInt("-10".to_owned()),
                    GrainScalar::ExactInt("-2".to_owned()),
                    GrainScalar::ExactInt("2".to_owned()),
                    GrainScalar::ExactInt("10".to_owned()),
                ]
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn j05_duplicate_right_key_blocks_aggregation_at_admission_and_runtime() {
            // Oracle: RFC-11 §J05 & flyingrobots/ken#123 ("An extra right row for A blocks aggregation").
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (_, clean_customers_seg) = canonical_customers();

            let agg_ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
            );

            // (a) V03 admission gate rejects duplicate Customer A before any execution occurs.
            let dup_customers_seg = vec![
                customer_seg("A", Some("us-east")),
                customer_seg("A", Some("us-west")),
                customer_seg("B", Some("us-west")),
                customer_seg("C", Some("eu-west")),
            ];
            let outcome = harness.produce_and_admit(
                &agg_ir,
                "Order",
                "Customer",
                orders_seg.clone(),
                dup_customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            match outcome {
                CheckedJoinAdmissionOutcome::Rejected { reasons, .. } => {
                    assert!(reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::ForwardCardinalityViolation {
                            observed_multiplicity: 2,
                            ..
                        }
                    )));
                }
                other => panic!("expected Rejected(ForwardCardinalityViolation), got {other:?}"),
            }

            // (b) Defense-in-depth at V04 runtime: even with an admitted clean context, if the
            //     runtime provider serves an extra right row for A, index build fails closed
            //     BEFORE probing or aggregation with DuplicateRightKey.
            let checked = harness.admit_forward(
                &agg_ir,
                orders_seg,
                clean_customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let dup_customers_runtime = vec![
                customer_row("A", Some("us-east"), "ev:customer:A:1"),
                customer_row("A", Some("us-west"), "ev:customer:A:2"),
                customer_row("B", Some("us-west"), "ev:customer:B"),
                customer_row("C", Some("eu-west"), "ev:customer:C"),
            ];
            let err = harness
                .execute_forward(
                    &checked,
                    &agg_ir,
                    &make_provider(orders, dup_customers_runtime),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("duplicate right key at runtime must block aggregation");

            assert_eq!(err.error_code(), "DUPLICATE_RIGHT_KEY");
            assert!(matches!(
                err,
                ForwardJoinError::DuplicateRightKey {
                    observed_count: 2,
                    ..
                }
            ));
        }

        #[test]
        fn j05_matched_null_payload_field_stays_distinct_from_unmatched_row() {
            // Oracle: RFC-11 §J05 & flyingrobots/ken#123
            // ("An actual match carrying a NULL field stays distinct from an unmatched left row").
            let harness = V04Harness::with_nullable_customer_region();
            let orders = vec![
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("3", None, 300, "ev:order:3"),
                order_row("4", Some("D"), 400, "ev:order:4"),
            ];
            let orders_seg = vec![
                order_seg("1", Some("A"), 100),
                order_seg("3", None, 300),
                order_seg("4", Some("D"), 400),
            ];
            let customers = vec![
                customer_row("A", None, "ev:customer:A:null-region"),
                customer_row("B", Some("us-west"), "ev:customer:B"),
                customer_row("C", Some("eu-west"), "ev:customer:C"),
            ];
            let customers_seg = vec![
                customer_seg("A", None),
                customer_seg("B", Some("us-west")),
                customer_seg("C", Some("eu-west")),
            ];

            let ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Left)),
            );
            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(orders, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("left join with nullable matched right payload must succeed");

            assert_eq!(res.rows.len(), 3);
            // ALL THREE rows have customer_region == Value::Null!
            for row in &res.rows {
                assert_eq!(row.fields.get("customer_region"), Some(&Value::Null));
            }
            // Yet their match_state and lineage are pairwise distinct:
            assert_eq!(
                res.rows[0].match_state,
                Some(JoinMatchState::Matched {
                    right_grain: grain_str("id", "A"),
                })
            );
            assert_eq!(
                res.rows[0].lineage[0].right_evidence_refs,
                vec!["ev:customer:A:null-region".to_owned()]
            );

            assert_eq!(
                res.rows[1].match_state,
                Some(JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::NullJoinKey {
                        null_fields: vec!["buyer".to_owned()],
                    },
                })
            );
            assert_eq!(
                res.rows[1].lineage[0].right_evidence_refs,
                Vec::<String>::new()
            );

            assert_eq!(
                res.rows[2].match_state,
                Some(JoinMatchState::Unmatched {
                    reason: JoinUnmatchedReason::VerifiedAbsence {
                        demanded_key: key_tuple_str("D"),
                        match_witness_digest: checked.match_witness_digest().to_owned(),
                    },
                })
            );
            assert_eq!(
                res.rows[2].lineage[0].right_evidence_refs,
                Vec::<String>::new()
            );

            assert_ne!(res.rows[0].match_state, res.rows[1].match_state);
            assert_ne!(res.rows[0].match_state, res.rows[2].match_state);
            assert_ne!(res.rows[1].match_state, res.rows[2].match_state);
        }

        #[test]
        fn j05_anti_join_and_reverse_direction_refused_with_zero_scans() {
            // Oracle: flyingrobots/ken#123 Out of scope ("Anti-joins belong to flyingrobots/ken#124").
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let spy = ScanSpyProvider::new(make_provider(orders, customers));

            let reverse_anti_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(JoinNode {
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
            );
            let (outcome, produced) = harness.produce_and_admit_with_evidence(
                &reverse_anti_ir,
                "Customer",
                "Order",
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let CheckedJoinAdmissionOutcome::Admitted(checked) = outcome else {
                panic!("reverse anti should admit under V03");
            };

            let left_subject = subject_binding("Customer", CUT_A);
            let right_subject = subject_binding("Order", CUT_A);
            let pinned = harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_subject,
                right_subject: &right_subject,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &harness.auth,
                trust_snapshot_digest: &harness.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &exec_ctx.cancelled,
            };
            let req = ForwardJoinDispatchRequest {
                checked: &checked,
                match_witness: &produced.match_witness,
                catalog_pair: &harness.pair,
                ir: &reverse_anti_ir,
                contracts: &contracts,
                exec_ctx: &exec_ctx,
                budget: ForwardJoinBudget::DEFAULT,
            };
            let err = execute_forward_join(&req, &spy)
                .expect_err("V04 must refuse anti-joins with zero scans");
            assert_eq!(err.error_code(), "UNSUPPORTED_JOIN_MODE");
            assert_eq!(spy.scan_count(), 0);
        }

        #[test]
        fn j05_pre_scan_dispatch_refusals_perform_zero_scans() {
            // Oracle: RFC-11 §J04 (dispatch boundary rechecks every binding before scanning).
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Left)),
            );
            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let base_provider = make_provider(orders, customers);
            let pinned = harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);

            let check_refusal = |cut: &str,
                                 dispatch_time: &str,
                                 scopes: &[&str],
                                 cancel: bool,
                                 expected_code: &str| {
                let spy = ScanSpyProvider::new(base_provider.clone());
                let left_sub = subject_binding("Order", cut);
                let right_sub = subject_binding("Customer", cut);
                let exec_ctx = ExecContext::with_scopes(scopes.iter().copied());
                if cancel {
                    exec_ctx.cancel();
                }
                let contracts = CheckedJoinDispatchContracts {
                    left_subject: &left_sub,
                    right_subject: &right_sub,
                    catalog_pair: &pinned,
                    join_authorization: &join_auth,
                    checked_authorization: &harness.auth,
                    trust_snapshot_digest: &harness.snapshot_digest,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    dispatch_time: ts(dispatch_time),
                    cancelled: &exec_ctx.cancelled,
                };
                let err = execute_forward_join(
                    &ForwardJoinDispatchRequest {
                        checked: &checked.checked,
                        match_witness: &checked.match_witness,
                        catalog_pair: &harness.pair,
                        ir: &ir,
                        contracts: &contracts,
                        exec_ctx: &exec_ctx,
                        budget: ForwardJoinBudget::DEFAULT,
                    },
                    &spy,
                )
                .expect_err("invalid dispatch must be refused");
                assert_eq!(err.error_code(), expected_code);
                assert_eq!(spy.scan_count(), 0);
            };

            check_refusal(
                CUT_B,
                DISPATCH_TIME,
                &["Customer", "Order"],
                false,
                "DISPATCH_REFUSED",
            );
            check_refusal(
                CUT_A,
                EXPIRED_TIME,
                &["Customer", "Order"],
                false,
                "DISPATCH_REFUSED",
            );
            check_refusal(CUT_A, DISPATCH_TIME, &["Order"], false, "SCOPE_MISMATCH");
            check_refusal(
                CUT_A,
                DISPATCH_TIME,
                &["Customer", "Order"],
                true,
                "CANCELLED",
            );
        }

        #[test]
        fn j05_withheld_key_column_fails_closed_never_treated_as_null() {
            // Oracle: RFC-11 §J05 ("A missing value due to redaction is unavailable evidence, never SQL null").
            let harness = V04Harness::new();
            let (_, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Left)),
            );
            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );

            // Omit "buyer" entirely from order 3 (simulating redacted/withheld key column).
            let mut redacted_order_3 = BTreeMap::new();
            redacted_order_3.insert("id".to_owned(), Value::String("3".to_owned()));
            redacted_order_3.insert("cents".to_owned(), exact_int(300));
            let runtime_orders = vec![
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("2", Some("A"), 200, "ev:order:2"),
                Row::with_evidence(redacted_order_3, vec!["ev:order:3".to_owned()]),
            ];

            let err = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(runtime_orders, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("withheld key field must fail closed, never become SQL NULL");
            assert_eq!(err.error_code(), "WITHHELD_KEY_FIELD");
            assert!(matches!(
                err,
                ForwardJoinError::WithheldKeyField {
                    side: JoinSide::Left,
                    ..
                }
            ));
        }

        #[test]
        fn j05_runtime_provider_divergence_fails_closed() {
            // Oracle: RFC-11 §J04 (runtime rows disagreeing with admitted witness fail closed).
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Left)),
            );
            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );

            // 1. Runtime right drops Customer A (contradicting admitted multiplicity A -> 1).
            let missing_a_customers = vec![
                customer_row("B", Some("us-west"), "ev:customer:B"),
                customer_row("C", Some("eu-west"), "ev:customer:C"),
            ];
            let err_right = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(orders.clone(), missing_a_customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("right divergence from admitted multiplicity must fail closed");
            assert_eq!(err_right.error_code(), "RUNTIME_DIVERGENCE");

            // 2. Runtime left substitutes uncovered buyer "Z" (not in admitted demanded_keys K).
            let altered_orders = vec![
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("2", Some("Z"), 200, "ev:order:2"),
                order_row("3", None, 300, "ev:order:3"),
            ];
            let err_left = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(altered_orders, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("uncovered runtime left key must fail closed");
            assert_eq!(err_left.error_code(), "UNCOVERED_DEMANDED_KEY");
        }

        #[test]
        fn j05_cancel_during_index_build_emits_no_complete_result_and_records_trace() {
            // Oracle: RFC-11 §J08 & flyingrobots/ken#123 ("cancel during index build ... No incomplete run emits a complete result").
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(QueryNodeV2::Join(base_forward_join_node(JoinKind::Left))),
            );
            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let provider = make_provider(orders, customers);

            let left_subject = subject_binding("Order", CUT_A);
            let right_subject = subject_binding("Customer", CUT_A);
            let pinned = harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_subject,
                right_subject: &right_subject,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &harness.auth,
                trust_snapshot_digest: &harness.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &exec_ctx.cancelled,
            };
            let req = ForwardJoinDispatchRequest {
                checked: &checked.checked,
                match_witness: &checked.match_witness,
                catalog_pair: &harness.pair,
                ir: &ir,
                contracts: &contracts,
                exec_ctx: &exec_ctx,
                budget: ForwardJoinBudget::DEFAULT,
            };

            let tracer =
                ForwardJoinTracer::with_fault(ForwardJoinTraceFault::CancelDuringIndexBuild {
                    after_inserts: 1,
                });
            let err = execute_forward_join_traced(&req, &provider, &tracer)
                .expect_err("cancellation during right index build must emit no complete result");

            assert_eq!(
                err,
                ForwardJoinError::Cancelled {
                    phase: ForwardJoinPhase::RightIndexBuild,
                }
            );
            assert!(exec_ctx.is_cancelled());

            let trace = tracer.events();
            assert!(
                trace
                    .iter()
                    .any(|e| e.phase == ForwardJoinPhase::PreScanRevalidation)
            );
            assert!(
                trace
                    .iter()
                    .any(|e| e.phase == ForwardJoinPhase::RightIndexBuild && e.cancelled)
            );
            assert!(!trace.iter().any(|e| e.phase == ForwardJoinPhase::Probe));
            assert!(!trace.iter().any(|e| e.phase == ForwardJoinPhase::Completed));

            // Also verify redacted consumer diagnostic hides internal details under RedactedGeneric.
            let redacted = err.consumer_diagnostic(DiagnosticDisclosurePolicy::RedactedGeneric);
            assert_eq!(redacted.code, "UNAVAILABLE");
        }

        #[test]
        fn j05_budget_exhaustion_bounds_fail_closed_with_no_complete_result() {
            // Oracle: RFC-11 §J08 & flyingrobots/ken#123 ("cross memory and output bounds. No incomplete run emits a complete result").
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(orders, customers);
            let ir = wrap_ir(
                harness.pair.companion_digest(),
                project_order_and_region(base_forward_join_node(JoinKind::Left)),
            );
            let checked = harness.admit_forward(
                &ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );

            let budget_cases: &[(&str, ForwardJoinBudget)] = &[
                (
                    "maxDistinctKeys",
                    ForwardJoinBudget {
                        max_distinct_keys: 2,
                        ..ForwardJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxWorkingMemoryBytes",
                    ForwardJoinBudget {
                        max_working_memory_bytes: 32,
                        ..ForwardJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxOutputRows",
                    ForwardJoinBudget {
                        max_output_rows: 2,
                        ..ForwardJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxLeftScanRows",
                    ForwardJoinBudget {
                        max_left_scan_rows: 2,
                        ..ForwardJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxRightScanRows",
                    ForwardJoinBudget {
                        max_right_scan_rows: 2,
                        ..ForwardJoinBudget::DEFAULT
                    },
                ),
                (
                    "maxComparisons",
                    ForwardJoinBudget {
                        max_comparisons: 1,
                        ..ForwardJoinBudget::DEFAULT
                    },
                ),
            ];
            for &(expected_limit, budget) in budget_cases {
                let err = harness
                    .execute_forward(&checked, &ir, &provider, budget)
                    .expect_err("tight budget must fail closed");
                assert!(
                    matches!(
                        err,
                        ForwardJoinError::BudgetExceeded { limit, .. } if limit == expected_limit
                    ),
                    "expected BudgetExceeded({expected_limit}), got {err:?}"
                );
            }

            // Exact numeric budget exceeded during post-join aggregation.
            let agg_ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(QueryNodeV2::Join(base_forward_join_node(JoinKind::Left))),
            );
            let checked_agg = harness.admit_forward(
                &agg_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let err_exact = harness
                .execute_forward(
                    &checked_agg,
                    &agg_ir,
                    &provider,
                    ForwardJoinBudget {
                        exact_budget: ExactBudget {
                            max_ops: 1,
                            ..ExactBudget::default()
                        },
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("tight exact_budget must fail aggregation");
            assert_eq!(err_exact.error_code(), "EXEC_ERROR");
            assert!(matches!(
                err_exact,
                ForwardJoinError::Exec(ken_exec::ExecError::Exact(_))
            ));
        }

        #[test]
        fn j05_seeded_shuffled_fuzz_runs_agree_with_nested_loop_oracle() {
            // Oracle: RFC-11 §J08 metamorphic shuffle invariance + nested-loop reference oracle.
            // Deterministic LCG PRNG with explicit logged seed (zero ambient randomness).
            let harness = V04Harness::with_nullable_customer_region();
            let base_customers = vec![
                customer_row("A", Some("us-east"), "ev:c:A"),
                customer_row("B", None, "ev:c:B"),
                customer_row("C", Some("eu-west"), "ev:c:C"),
                customer_row("E", Some("ap-south"), "ev:c:E"),
            ];
            let base_customers_seg = vec![
                customer_seg("A", Some("us-east")),
                customer_seg("B", None),
                customer_seg("C", Some("eu-west")),
                customer_seg("E", Some("ap-south")),
            ];
            let base_orders = vec![
                order_row("o1", Some("A"), 100, "ev:o:1"),
                order_row("o2", Some("A"), 200, "ev:o:2"),
                order_row("o3", None, 300, "ev:o:3"),
                order_row("o4", Some("B"), 150, "ev:o:4"),
                order_row("o5", Some("D"), 250, "ev:o:5"),
                order_row("o6", Some("B"), 50, "ev:o:6"),
            ];
            let base_orders_seg = vec![
                order_seg("o1", Some("A"), 100),
                order_seg("o2", Some("A"), 200),
                order_seg("o3", None, 300),
                order_seg("o4", Some("B"), 150),
                order_seg("o5", Some("D"), 250),
                order_seg("o6", Some("B"), 50),
            ];

            for kind in [JoinKind::Inner, JoinKind::Left] {
                let expected_oracle = nested_loop_oracle(kind, &base_orders, &base_customers);
                let ir = wrap_ir(
                    harness.pair.companion_digest(),
                    project_order_and_region(base_forward_join_node(kind)),
                );
                let checked = harness.admit_forward(
                    &ir,
                    base_orders_seg.clone(),
                    base_customers_seg.clone(),
                    JoinMatchCoverageMode::FullRightRelation,
                );

                let mut baseline = None;
                let mut state: u64 = 0x5EED_0004_2026_1230;
                for iteration in 0..24 {
                    let mut orders = base_orders.clone();
                    let mut customers = base_customers.clone();
                    shuffle_seeded(&mut orders, &mut state);
                    shuffle_seeded(&mut customers, &mut state);

                    let res = harness
                        .execute_forward(
                            &checked,
                            &ir,
                            &make_provider(orders, customers),
                            ForwardJoinBudget::DEFAULT,
                        )
                        .unwrap_or_else(|e| {
                            panic!("seed iteration {iteration} failed for {kind:?}: {e}")
                        });

                    assert_eq!(
                        rows_to_oracle_tuples(&res.rows),
                        expected_oracle,
                        "oracle mismatch on seed iteration {iteration} ({kind:?})"
                    );
                    if let Some(ref first) = baseline {
                        assert_eq!(
                            &res.rows, first,
                            "canonical output drifted on seed iteration {iteration}"
                        );
                    } else {
                        baseline = Some(res.rows);
                    }
                }
            }
        }

        fn tagged_order_row(
            id: &str,
            buyer: &str,
            cents: i128,
            tag: &str,
            score: f64,
            ev: &str,
        ) -> Row {
            let mut fields = BTreeMap::new();
            fields.insert("id".to_owned(), Value::String(id.to_owned()));
            fields.insert("buyer".to_owned(), Value::String(buyer.to_owned()));
            fields.insert("cents".to_owned(), exact_int(cents));
            fields.insert("tag".to_owned(), Value::String(tag.to_owned()));
            fields.insert("score".to_owned(), Value::Binary64Finite(score));
            Row::with_evidence(fields, vec![ev.to_owned()])
        }

        fn tagged_order_seg(
            id: &str,
            buyer: &str,
            cents: i64,
            tag: &str,
            score: f64,
        ) -> SegmentRow {
            let mut values = BTreeMap::new();
            values.insert("id".to_owned(), CanonicalValue::String(id.to_owned()));
            values.insert("buyer".to_owned(), CanonicalValue::String(buyer.to_owned()));
            values.insert("cents".to_owned(), seg_int(cents));
            values.insert("tag".to_owned(), CanonicalValue::String(tag.to_owned()));
            values.insert(
                "score".to_owned(),
                CanonicalValue::Binary64Finite(if score == 0.0 { 0.0 } else { score }),
            );
            SegmentRow { values }
        }

        fn value_to_canonical_for_test(v: &Value) -> CanonicalValue {
            match v {
                Value::Null => CanonicalValue::Null,
                Value::Bool(b) => CanonicalValue::Bool(*b),
                Value::String(s) => CanonicalValue::String(s.clone()),
                Value::ExactInt(i) => {
                    CanonicalValue::ExactInt(ExactInt::parse(&i.to_canonical_string()).unwrap())
                }
                Value::Binary64Finite(f) => {
                    CanonicalValue::Binary64Finite(if *f == 0.0 { 0.0 } else { *f })
                }
                Value::ExactRational(_) => panic!("unexpected rational in test helper"),
            }
        }

        #[test]
        fn j05_group_bucket_keys_do_not_collide_on_nul_delimiter_strings() {
            // Oracle: G-10 (structured group key tuple never collides on delimiter-like strings;
            // RFC-10/J04 content verification rejects embedded NUL bytes fail-closed at runtime,
            // while unit tests in forward_join::eval cover embedded NUL directly on eval_post_join_node).
            let harness = V04Harness::with_order_tag_and_score();

            let orders = vec![
                tagged_order_row("o1", "C1", 100, "x|b=str:y", 0.0, "ev:o:1"),
                tagged_order_row("o2", "C2", 200, "x", 0.0, "ev:o:2"),
            ];
            let orders_seg = vec![
                tagged_order_seg("o1", "C1", 100, "x|b=str:y", 0.0),
                tagged_order_seg("o2", "C2", 200, "x", 0.0),
            ];
            let customers = vec![
                customer_row("C1", Some("z"), "ev:c:1"),
                customer_row("C2", Some("y|b=str:z"), "ev:c:2"),
            ];
            let customers_seg = vec![
                customer_seg("C1", Some("z")),
                customer_seg("C2", Some("y|b=str:z")),
            ];

            let ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    keys: vec![
                        GroupKeyV2 {
                            alias: "a".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "tag".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                        GroupKeyV2 {
                            alias: "b".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Right,
                                field_id: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                    ],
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
                },
            );

            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(orders, customers.clone()),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("group with delimiter-like string keys must execute");

            assert_eq!(res.rows.len(), 2);
            let totals: BTreeMap<(String, String), Value> = res
                .rows
                .iter()
                .map(|r| match (&r.fields["a"], &r.fields["b"]) {
                    (Value::String(a), Value::String(b)) => {
                        ((a.clone(), b.clone()), r.fields["total_cents"].clone())
                    }
                    other => panic!("expected (String, String), got {other:?}"),
                })
                .collect();
            assert_eq!(
                totals.get(&("x|b=str:y".to_owned(), "z".to_owned())),
                Some(&exact_int(100))
            );
            assert_eq!(
                totals.get(&("x".to_owned(), "y|b=str:z".to_owned())),
                Some(&exact_int(200))
            );

            let nul_orders = vec![
                tagged_order_row("o1", "C1", 100, "x\0b=str:y", 0.0, "ev:o:1"),
                tagged_order_row("o2", "C2", 200, "x", 0.0, "ev:o:2"),
            ];
            let err_nul = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &make_provider(nul_orders, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("runtime string with embedded NUL byte must fail closed");
            assert!(matches!(
                err_nul,
                ForwardJoinError::Exec(ExecError::TypeMismatch { .. })
            ));
        }

        #[test]
        fn j05_group_bucket_keys_merge_negative_and_positive_zero_binary64() {
            // Oracle: G-10 (-0.0 and +0.0 must normalize into one canonical +0.0 group bucket).
            let harness = V04Harness::with_order_tag_and_score();

            let make_order = |id: &str, buyer: &str, score: f64, ev: &str| {
                let mut fields = BTreeMap::new();
                fields.insert("id".to_owned(), Value::String(id.to_owned()));
                fields.insert("buyer".to_owned(), Value::String(buyer.to_owned()));
                fields.insert("cents".to_owned(), Value::Binary64Finite(10.0));
                fields.insert("tag".to_owned(), Value::String("t".to_owned()));
                fields.insert("score".to_owned(), Value::Binary64Finite(score));
                Row::with_evidence(fields, vec![ev.to_owned()])
            };
            let make_order_seg = |id: &str, buyer: &str| {
                let mut values = BTreeMap::new();
                values.insert("id".to_owned(), CanonicalValue::String(id.to_owned()));
                values.insert("buyer".to_owned(), CanonicalValue::String(buyer.to_owned()));
                values.insert("cents".to_owned(), CanonicalValue::Binary64Finite(10.0));
                values.insert("tag".to_owned(), CanonicalValue::String("t".to_owned()));
                values.insert("score".to_owned(), CanonicalValue::Binary64Finite(0.0));
                SegmentRow { values }
            };

            let orders_seg = vec![make_order_seg("o1", "A"), make_order_seg("o2", "A")];
            let (customers, customers_seg) = canonical_customers();

            let mut ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    keys: vec![GroupKeyV2 {
                        alias: "score_key".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "score".to_owned(),
                            semantic_type: SemanticType::Binary64Finite,
                        },
                    }],
                    measures: vec![MeasureV2 {
                        alias: "row_count".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            ir.numeric_profile = KEN_BINARY64_PROFILE_ID.to_owned();

            let checked = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );

            for orders in [
                vec![
                    make_order("o1", "A", -0.0, "ev:o:1"),
                    make_order("o2", "A", 0.0, "ev:o:2"),
                ],
                vec![
                    make_order("o1", "A", 0.0, "ev:o:1"),
                    make_order("o2", "A", -0.0, "ev:o:2"),
                ],
            ] {
                let res = harness
                    .execute_forward(
                        &checked,
                        &ir,
                        &make_provider(orders, customers.clone()),
                        ForwardJoinBudget::DEFAULT,
                    )
                    .expect("binary64 group over -0.0 and +0.0 must succeed");
                assert_eq!(
                    res.rows.len(),
                    1,
                    "-0.0 and +0.0 must collapse into a single group bucket"
                );
                assert_eq!(res.rows[0].fields["row_count"], exact_int(2));
                match res.rows[0].fields["score_key"] {
                    Value::Binary64Finite(f) => {
                        assert_eq!(f, 0.0);
                        assert!(
                            !f.is_sign_negative(),
                            "canonical zero group key must be +0.0"
                        );
                    }
                    ref other => panic!("expected Binary64Finite(0.0), got {other:?}"),
                }
            }
        }

        #[test]
        fn j05_post_join_sort_enforces_comparison_budget_and_propagates_type_mismatch() {
            // Oracle: G-13 (Sort must charge maxComparisons and propagate cmp_non_null TypeMismatch).
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();

            let raw_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(base_forward_join_node(JoinKind::Left)),
            );
            let sort_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Sort {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Left))),
                    keys: vec![SortKeyV2 {
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    }],
                },
            );

            let checked_raw = harness.admit_forward(
                &raw_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let checked_sort = harness.admit_forward(
                &sort_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let provider = make_provider(orders.clone(), customers.clone());
            let raw_res = harness
                .execute_forward(&checked_raw, &raw_ir, &provider, ForwardJoinBudget::DEFAULT)
                .expect("raw join succeeds");
            let sort_res = harness
                .execute_forward(
                    &checked_sort,
                    &sort_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("sorted join succeeds");
            assert!(sort_res.usage.comparisons > raw_res.usage.comparisons);

            let err_budget = harness
                .execute_forward(
                    &checked_sort,
                    &sort_ir,
                    &provider,
                    ForwardJoinBudget {
                        max_comparisons: raw_res.usage.comparisons,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("Sort must fail when maxComparisons is exhausted");
            assert!(matches!(
                err_budget,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    phase: ForwardJoinPhase::PostJoinEval,
                    ..
                }
            ));

            let mut mismatched_orders = orders;
            mismatched_orders[1]
                .fields
                .insert("cents".to_owned(), Value::String("not-an-int".to_owned()));
            let mut mismatched_orders_seg = orders_seg;
            mismatched_orders_seg[1].values.insert(
                "cents".to_owned(),
                CanonicalValue::String("not-an-int".to_owned()),
            );
            let checked_mismatched = harness.admit_forward(
                &sort_ir,
                mismatched_orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let err_ty = harness
                .execute_forward(
                    &checked_mismatched,
                    &sort_ir,
                    &make_provider(mismatched_orders, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("Sort must propagate TypeMismatch on heterogeneous key values");
            assert!(matches!(
                err_ty,
                ForwardJoinError::Exec(ExecError::TypeMismatch { .. })
            ));
        }

        #[test]
        fn j05_empty_ungrouped_aggregate_enforces_max_output_rows_zero() {
            // Oracle: G-13 (empty_group_output emits 1 row for ungrouped aggregate; maxOutputRows=0 must fail).
            let harness = V04Harness::new();
            let (_, customers_seg) = canonical_customers();
            let (customers, _) = canonical_customers();

            let ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    keys: Vec::new(),
                    measures: vec![MeasureV2 {
                        alias: "row_count".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            let checked = harness.admit_forward(
                &ir,
                Vec::new(),
                customers_seg,
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let provider = make_provider(Vec::new(), customers);

            let err = harness
                .execute_forward(
                    &checked,
                    &ir,
                    &provider,
                    ForwardJoinBudget {
                        max_output_rows: 0,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("ungrouped aggregate over empty input must respect maxOutputRows=0");
            assert!(
                matches!(
                    err,
                    ForwardJoinError::BudgetExceeded {
                        limit: "maxOutputRows",
                        phase: ForwardJoinPhase::PostJoinEval,
                        observed: 1,
                        max: 0,
                    }
                ),
                "expected PostJoinEval maxOutputRows(1 > 0), got {err:?}"
            );
        }

        #[test]
        fn j05_group_bucket_partitioning_enforces_working_memory_budget() {
            // Oracle: G-13 (partition_group_buckets must charge buffered rows against maxWorkingMemoryBytes).
            let harness = V04Harness::with_order_tag_and_score();
            let (customers, customers_seg) = canonical_customers();

            // 30 orders with tiny grains ("o00".."o29") and large 1 KiB non-grain `tag` payloads
            // all collapsing into ONE tiny COUNT(*) bucket.
            // Finalized grouped row drops `tag` (~1 KiB total for grains + COUNT), while
            // partition_group_buckets buffers all 30 large rows (> 30 KiB).
            let mut orders = Vec::new();
            let mut orders_seg = Vec::new();
            let big_tag = "x".repeat(1024);
            for idx in 0..30usize {
                let id = format!("o{idx:02}");
                let mut fields = BTreeMap::new();
                fields.insert("id".to_owned(), Value::String(id.clone()));
                fields.insert("buyer".to_owned(), Value::String("A".to_owned()));
                fields.insert("cents".to_owned(), exact_int(10));
                fields.insert("tag".to_owned(), Value::String(big_tag.clone()));
                fields.insert("score".to_owned(), Value::Binary64Finite(0.0));
                orders.push(Row::with_evidence(fields, vec![format!("ev:o:{idx}")]));

                let mut seg_vals = BTreeMap::new();
                seg_vals.insert("id".to_owned(), CanonicalValue::String(id));
                seg_vals.insert("buyer".to_owned(), CanonicalValue::String("A".to_owned()));
                seg_vals.insert("cents".to_owned(), seg_int(10));
                seg_vals.insert("tag".to_owned(), CanonicalValue::String(big_tag.clone()));
                seg_vals.insert("score".to_owned(), CanonicalValue::Binary64Finite(0.0));
                orders_seg.push(SegmentRow { values: seg_vals });
            }
            let provider = make_provider(orders, customers);

            let raw_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner)),
            );
            let group_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    keys: Vec::new(),
                    measures: vec![MeasureV2 {
                        alias: "row_count".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            let checked_raw = harness.admit_forward(
                &raw_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let checked_group = harness.admit_forward(
                &group_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );

            let raw_res = harness
                .execute_forward(&checked_raw, &raw_ir, &provider, ForwardJoinBudget::DEFAULT)
                .expect("raw join succeeds");
            let group_res = harness
                .execute_forward(
                    &checked_group,
                    &group_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("grouped join succeeds");

            // Buffering 30 rows with 1 KiB non-grain payloads must charge > 20 KiB beyond raw join,
            // whereas the finalized grouped row alone is only ~1.5 KiB.
            let delta = group_res
                .usage
                .working_memory_bytes
                .saturating_sub(raw_res.usage.working_memory_bytes);
            assert!(
                delta >= 20_000,
                "expected partition_group_buckets to charge buffered rows (delta={delta})"
            );

            // Cap memory at raw peak + 4096 bytes: plenty for probe + single finalized grouped row,
            // but must fail closed inside partition_group_buckets.
            let tight_cap = raw_res.usage.working_memory_bytes.saturating_add(4096);
            let err = harness
                .execute_forward(
                    &checked_group,
                    &group_ir,
                    &provider,
                    ForwardJoinBudget {
                        max_working_memory_bytes: tight_cap,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("tight memory cap must fail closed in partition_group_buckets");
            assert!(
                matches!(
                    err,
                    ForwardJoinError::BudgetExceeded {
                        limit: "maxWorkingMemoryBytes",
                        phase: ForwardJoinPhase::PostJoinEval,
                        ..
                    }
                ),
                "expected PostJoinEval maxWorkingMemoryBytes error, got {err:?}"
            );
        }

        fn group_median_ir(
            companion_digest: &str,
            numeric_profile: &str,
            field_id: &str,
            field_ty: SemanticType,
            measure_ty: SemanticType,
        ) -> QueryIrV2 {
            let mut ir = wrap_ir(
                companion_digest,
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    keys: Vec::new(),
                    measures: vec![MeasureV2 {
                        alias: "median_val".to_owned(),
                        op: AggregateOp::Median,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: field_id.to_owned(),
                            semantic_type: field_ty,
                        }),
                        semantic_type: measure_ty,
                    }],
                },
            );
            numeric_profile.clone_into(&mut ir.numeric_profile);
            ir
        }

        fn five_median_orders() -> (Vec<Row>, Vec<SegmentRow>) {
            let cents = [500_i64, 100, 400, 200, 300];
            let rows = cents
                .iter()
                .enumerate()
                .map(|(i, &c)| {
                    order_row(
                        &format!("o{}", i + 1),
                        Some("A"),
                        i128::from(c),
                        &format!("ev:o:{}", i + 1),
                    )
                })
                .collect();
            let segs = cents
                .iter()
                .enumerate()
                .map(|(i, &c)| order_seg(&format!("o{}", i + 1), Some("A"), c))
                .collect();
            (rows, segs)
        }

        #[test]
        fn j05_post_join_median_enforces_comparison_and_op_budgets() {
            // Oracle: GB-4 (post-join MEDIAN must charge maxComparisons and exact_budget.max_ops).
            let harness = V04Harness::new();
            let (customers, customers_seg) = canonical_customers();
            let (orders, orders_seg) = five_median_orders();
            let provider = make_provider(orders, customers);

            let count_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    keys: Vec::new(),
                    measures: vec![MeasureV2 {
                        alias: "row_count".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            );
            let median_ir = group_median_ir(
                harness.pair.companion_digest(),
                EXACT_PROFILE_ID,
                "cents",
                SemanticType::ExactInt,
                SemanticType::ExactRational,
            );
            let checked_count = harness.admit_forward(
                &count_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let checked_median = harness.admit_forward(
                &median_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );

            let count_res = harness
                .execute_forward(
                    &checked_count,
                    &count_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("baseline COUNT(*) succeeds");
            let median_res = harness
                .execute_forward(
                    &checked_median,
                    &median_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("MEDIAN succeeds under default budget");
            assert_eq!(median_res.rows.len(), 1);
            assert_eq!(median_res.rows[0].fields["median_val"], exact_int(300));
            assert!(
                median_res.usage.comparisons > count_res.usage.comparisons,
                "post-join MEDIAN must charge comparisons: median={} vs count={}",
                median_res.usage.comparisons,
                count_res.usage.comparisons
            );

            let err_cmp = harness
                .execute_forward(
                    &checked_median,
                    &median_ir,
                    &provider,
                    ForwardJoinBudget {
                        max_comparisons: count_res.usage.comparisons,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("post-join MEDIAN must fail when maxComparisons is exceeded");
            assert!(
                matches!(
                    err_cmp,
                    ForwardJoinError::BudgetExceeded {
                        limit: "maxComparisons",
                        phase: ForwardJoinPhase::PostJoinEval,
                        ..
                    }
                ),
                "expected PostJoinEval maxComparisons error, got {err_cmp:?}"
            );

            let err_ops = harness
                .execute_forward(
                    &checked_median,
                    &median_ir,
                    &provider,
                    ForwardJoinBudget {
                        exact_budget: ExactBudget {
                            max_ops: 1,
                            ..ExactBudget::default()
                        },
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("post-join MEDIAN must fail when exact_budget.max_ops is exceeded");
            assert!(
                matches!(err_ops, ForwardJoinError::Exec(ExecError::Exact(_))),
                "expected ExecError::Exact on op budget exhaustion, got {err_ops:?}"
            );
        }

        #[test]
        fn j05_post_join_median_rejects_non_numeric_values_on_odd_exact_groups() {
            // Oracle: GB-4 (post-join Exact MEDIAN must validate element numeric compatibility
            // for both odd and even group sizes).
            let harness = V04Harness::with_order_tag_and_score();
            let (customers, customers_seg) = canonical_customers();
            let exact_median_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    keys: Vec::new(),
                    measures: vec![MeasureV2 {
                        alias: "median_cents".to_owned(),
                        op: AggregateOp::Median,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactRational,
                    }],
                },
            );

            let exact_bad_cases: Vec<(&str, Vec<Value>)> = vec![
                ("odd-1 String", vec![Value::String("alpha".to_owned())]),
                (
                    "odd-3 String",
                    vec![
                        Value::String("c".to_owned()),
                        Value::String("a".to_owned()),
                        Value::String("b".to_owned()),
                    ],
                ),
                (
                    "even-2 String",
                    vec![Value::String("a".to_owned()), Value::String("b".to_owned())],
                ),
                ("odd-1 Bool", vec![Value::Bool(true)]),
                (
                    "odd-3 Bool",
                    vec![Value::Bool(false), Value::Bool(true), Value::Bool(false)],
                ),
                (
                    "odd-1 Binary64Finite under Exact",
                    vec![Value::Binary64Finite(1.5)],
                ),
                (
                    "odd-3 Binary64Finite under Exact",
                    vec![
                        Value::Binary64Finite(3.0),
                        Value::Binary64Finite(1.0),
                        Value::Binary64Finite(2.0),
                    ],
                ),
            ];

            for (label, bad_values) in exact_bad_cases {
                let mut rows = Vec::with_capacity(bad_values.len());
                let mut segs = Vec::with_capacity(bad_values.len());
                for (idx, bad_val) in bad_values.into_iter().enumerate() {
                    let id = format!("o{idx}");
                    let mut seg = tagged_order_seg(&id, "A", 100, "t", 1.0);
                    seg.values
                        .insert("cents".to_owned(), value_to_canonical_for_test(&bad_val));
                    let mut row = tagged_order_row(&id, "A", 100, "t", 1.0, &format!("ev:o:{idx}"));
                    row.fields.insert("cents".to_owned(), bad_val);
                    rows.push(row);
                    segs.push(seg);
                }
                let checked = harness.admit_forward(
                    &exact_median_ir,
                    segs,
                    customers_seg.clone(),
                    JoinMatchCoverageMode::FullRightRelation,
                );
                let err = harness
                    .execute_forward(
                        &checked,
                        &exact_median_ir,
                        &make_provider(rows, customers.clone()),
                        ForwardJoinBudget::DEFAULT,
                    )
                    .expect_err(&format!(
                        "MEDIAN must fail closed for {label}, never return raw non-numeric value"
                    ));
                assert!(
                    matches!(err, ForwardJoinError::Exec(ExecError::TypeMismatch { .. })),
                    "expected ExecError::TypeMismatch for {label}, got {err:?}"
                );
            }
        }

        #[test]
        fn j05_post_join_median_rejects_non_numeric_and_non_finite_values_on_odd_binary64_groups() {
            // Oracle: GB-4 (post-join Binary64Finite MEDIAN must reject non-Binary64Finite and
            // non-finite values on odd group sizes, and normalize -0.0 to +0.0).
            let harness = V04Harness::with_order_tag_and_score();
            let (customers, customers_seg) = canonical_customers();
            let b64_median_ir = group_median_ir(
                harness.pair.companion_digest(),
                KEN_BINARY64_PROFILE_ID,
                "score",
                SemanticType::Binary64Finite,
                SemanticType::Binary64Finite,
            );

            let make_b64_case = |score_values: Vec<Value>| {
                let mut rows = Vec::with_capacity(score_values.len());
                let mut segs = Vec::with_capacity(score_values.len());
                for (idx, score_val) in score_values.into_iter().enumerate() {
                    let id = format!("b{idx}");
                    let mut seg = tagged_order_seg(&id, "A", 100, "t", 1.0);
                    let seg_score = match &score_val {
                        Value::Binary64Finite(f) if !f.is_finite() => {
                            CanonicalValue::Binary64Finite(0.0)
                        }
                        other => value_to_canonical_for_test(other),
                    };
                    seg.values.insert("score".to_owned(), seg_score);
                    let mut row = tagged_order_row(&id, "A", 100, "t", 1.0, &format!("ev:b:{idx}"));
                    row.fields.insert("score".to_owned(), score_val);
                    rows.push(row);
                    segs.push(seg);
                }
                (rows, segs)
            };

            let b64_bad_cases: Vec<(&str, Vec<Value>)> = vec![
                ("odd-1 String", vec![Value::String("s".to_owned())]),
                ("odd-1 Bool", vec![Value::Bool(false)]),
                ("odd-1 ExactInt", vec![exact_int(42)]),
                (
                    "odd-3 ExactInt",
                    vec![exact_int(3), exact_int(1), exact_int(2)],
                ),
            ];
            for (label, bad_values) in b64_bad_cases {
                let (orders, orders_seg) = make_b64_case(bad_values);
                let checked = harness.admit_forward(
                    &b64_median_ir,
                    orders_seg,
                    customers_seg.clone(),
                    JoinMatchCoverageMode::FullRightRelation,
                );
                let err = harness
                    .execute_forward(
                        &checked,
                        &b64_median_ir,
                        &make_provider(orders, customers.clone()),
                        ForwardJoinBudget::DEFAULT,
                    )
                    .expect_err(&format!("Binary64 MEDIAN must fail closed for {label}"));
                assert!(matches!(
                    err,
                    ForwardJoinError::Exec(ExecError::TypeMismatch { .. })
                ));
            }

            let (nan_orders, nan_seg) = make_b64_case(vec![Value::Binary64Finite(f64::NAN)]);
            let checked_nan = harness.admit_forward(
                &b64_median_ir,
                nan_seg,
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let err_nan = harness
                .execute_forward(
                    &checked_nan,
                    &b64_median_ir,
                    &make_provider(nan_orders, customers.clone()),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("Binary64 MEDIAN must reject NaN on odd group");
            assert!(matches!(
                err_nan,
                ForwardJoinError::Exec(ExecError::NonFinite)
            ));

            let (neg_zero_orders, neg_zero_seg) = make_b64_case(vec![Value::Binary64Finite(-0.0)]);
            let checked_zero = harness.admit_forward(
                &b64_median_ir,
                neg_zero_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_zero = harness
                .execute_forward(
                    &checked_zero,
                    &b64_median_ir,
                    &make_provider(neg_zero_orders, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("Binary64 MEDIAN over finite -0.0 succeeds");
            match res_zero.rows[0].fields["median_val"] {
                Value::Binary64Finite(f) => {
                    assert_eq!(f, 0.0);
                    assert!(!f.is_sign_negative());
                }
                ref other => panic!("expected Binary64Finite(0.0), got {other:?}"),
            }
        }

        #[test]
        fn j05_post_join_median_respects_cooperative_cancellation() {
            // Oracle: GB-4 (post-join MEDIAN must respect cooperative cancellation and emit no complete result).
            let harness = V04Harness::new();
            let (customers, customers_seg) = canonical_customers();
            let orders = vec![
                order_row("o1", Some("A"), 500, "ev:o:1"),
                order_row("o2", Some("A"), 100, "ev:o:2"),
                order_row("o3", Some("A"), 300, "ev:o:3"),
            ];
            let orders_seg = vec![
                order_seg("o1", Some("A"), 500),
                order_seg("o2", Some("A"), 100),
                order_seg("o3", Some("A"), 300),
            ];
            let provider = make_provider(orders, customers);

            let median_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Group {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    keys: Vec::new(),
                    measures: vec![MeasureV2 {
                        alias: "median_cents".to_owned(),
                        op: AggregateOp::Median,
                        expr: Some(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactRational,
                    }],
                },
            );
            let checked = harness.admit_forward(
                &median_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );

            let left_subject = subject_binding("Order", CUT_A);
            let right_subject = subject_binding("Customer", CUT_A);
            let pinned = harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_subject,
                right_subject: &right_subject,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &harness.auth,
                trust_snapshot_digest: &harness.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &exec_ctx.cancelled,
            };
            let req = ForwardJoinDispatchRequest {
                checked: &checked.checked,
                match_witness: &checked.match_witness,
                catalog_pair: &harness.pair,
                ir: &median_ir,
                contracts: &contracts,
                exec_ctx: &exec_ctx,
                budget: ForwardJoinBudget::DEFAULT,
            };

            let tracer = ForwardJoinTracer::with_fault(ForwardJoinTraceFault::CancelBeforePostJoin);
            let err = execute_forward_join_traced(&req, &provider, &tracer)
                .expect_err("cancelled post-join MEDIAN must emit no complete result");
            assert_eq!(
                err,
                ForwardJoinError::Cancelled {
                    phase: ForwardJoinPhase::PostJoinEval,
                }
            );
            assert!(exec_ctx.is_cancelled());
            let trace = tracer.events();
            assert!(
                trace
                    .iter()
                    .any(|e| e.phase == ForwardJoinPhase::PostJoinEval && e.cancelled)
            );
            assert!(!trace.iter().any(|e| e.phase == ForwardJoinPhase::Completed));
        }

        #[test]
        fn cr12_runtime_left_and_right_payload_substitution_fails_closed() {
            // Oracle: RFC-11 §J04 (runtime input rows must match admitted content commitments).
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let agg_ir = wrap_ir(
                harness.pair.companion_digest(),
                group_sum_cents(QueryNodeV2::Join(base_forward_join_node(JoinKind::Left))),
            );
            let checked = harness.admit_forward(
                &agg_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );

            // 1. Left payload substitution: order 2 cents changed from 200 to 900.
            let tampered_orders = vec![
                order_row("1", Some("A"), 100, "ev:order:1"),
                order_row("2", Some("A"), 900, "ev:order:2"),
                order_row("3", None, 300, "ev:order:3"),
            ];
            let err_left = harness
                .execute_forward(
                    &checked,
                    &agg_ir,
                    &make_provider(tampered_orders, customers.clone()),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("left payload substitution must fail closed");
            assert_eq!(err_left.error_code(), "RUNTIME_DIVERGENCE");

            // 2. Right payload substitution under FullRightRelation: Customer A region changed.
            let tampered_customers = vec![
                customer_row("A", Some("eu-west"), "ev:customer:A"),
                customer_row("B", Some("us-west"), "ev:customer:B"),
                customer_row("C", Some("eu-west"), "ev:customer:C"),
            ];
            let err_right_full = harness
                .execute_forward(
                    &checked,
                    &agg_ir,
                    &make_provider(orders.clone(), tampered_customers.clone()),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("right payload substitution under FullRightRelation must fail closed");
            assert_eq!(err_right_full.error_code(), "RUNTIME_DIVERGENCE");

            // 3. Right payload substitution under KeyScopedMultiplicities.
            let checked_scoped = harness.admit_forward(
                &agg_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let err_right_scoped = harness
                .execute_forward(
                    &checked_scoped,
                    &agg_ir,
                    &make_provider(orders, tampered_customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err(
                    "right payload substitution under KeyScopedMultiplicities must fail closed",
                );
            assert_eq!(err_right_scoped.error_code(), "RUNTIME_DIVERGENCE");
        }

        #[test]
        fn cr13_raw_left_join_against_empty_right_null_extends_checked_right_schema() {
            // Oracle: RFC-11 §J05 (unmatched LEFT rows must null-extend all right schema columns
            // consistently even when the complete right relation is empty).
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let raw_left_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(base_forward_join_node(JoinKind::Left)),
            );

            let checked_empty = harness.admit_forward(
                &raw_left_ir,
                orders_seg.clone(),
                Vec::new(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_empty = harness
                .execute_forward(
                    &checked_empty,
                    &raw_left_ir,
                    &make_provider(orders.clone(), Vec::new()),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("raw LEFT join against empty right relation must succeed");

            let unrelated_customers = vec![customer_row("Z", Some("eu-west"), "ev:customer:Z")];
            let unrelated_customers_seg = vec![customer_seg("Z", Some("eu-west"))];
            let checked_unrelated = harness.admit_forward(
                &raw_left_ir,
                orders_seg,
                unrelated_customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_unrelated = harness
                .execute_forward(
                    &checked_unrelated,
                    &raw_left_ir,
                    &make_provider(orders, unrelated_customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("raw LEFT join against unrelated right row must succeed");

            assert_eq!(res_empty.rows.len(), 3);
            assert_eq!(res_unrelated.rows.len(), 3);
            for (empty_row, unrelated_row) in res_empty.rows.iter().zip(res_unrelated.rows.iter()) {
                assert_eq!(empty_row.fields.get("right.id"), Some(&Value::Null));
                assert_eq!(empty_row.fields.get("right.region"), Some(&Value::Null));
                assert_eq!(empty_row.fields, unrelated_row.fields);
                assert_eq!(
                    empty_row.to_v1_row().fields,
                    unrelated_row.to_v1_row().fields
                );
            }
        }

        #[test]
        fn cr14_sql_like_wildcard_percent_matches_leading_percent_in_local_and_post_filters() {
            // Oracle: SQL LIKE exact wildcard semantics & parity with ken-compiler demand matcher.
            let harness = V04Harness::with_order_tag_and_score();
            let (customers, customers_seg) = canonical_customers();

            let make_row = |id: &str, tag: &str| {
                tagged_order_row(id, "A", 100, tag, 0.0, &format!("ev:order:{id}"))
            };
            let make_seg = |id: &str, tag: &str| {
                let mut values = BTreeMap::new();
                values.insert("id".to_owned(), CanonicalValue::String(id.to_owned()));
                values.insert("buyer".to_owned(), CanonicalValue::String("A".to_owned()));
                values.insert("cents".to_owned(), seg_int(100));
                values.insert("tag".to_owned(), CanonicalValue::String(tag.to_owned()));
                values.insert("score".to_owned(), CanonicalValue::Binary64Finite(0.0));
                SegmentRow { values }
            };

            let orders = vec![
                make_row("o1", "%abc"),
                make_row("o2", "%xa"),
                make_row("o3", "abc"),
            ];
            let orders_seg = vec![
                make_seg("o1", "%abc"),
                make_seg("o2", "%xa"),
                make_seg("o3", "abc"),
            ];
            let provider = make_provider(orders, customers);

            // 1. Local left filter: tag LIKE '%' must match "%abc", "%xa", and "abc"
            //    (matching admission's demand matcher).
            let mut local_like_join = base_forward_join_node(JoinKind::Inner);
            local_like_join.left = JoinOperand::Filter {
                input: Box::new(local_like_join.left),
                predicate: Expr::Like {
                    input: Box::new(Expr::Field {
                        field_id: "tag".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    pattern: "%".to_owned(),
                    case_insensitive: false,
                    negated: false,
                },
            };
            let local_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(local_like_join),
            );
            let checked_local = harness.admit_forward(
                &local_ir,
                orders_seg.clone(),
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_local = harness
                .execute_forward(
                    &checked_local,
                    &local_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("local LIKE '%' must match strings beginning with '%'");
            assert_eq!(res_local.rows.len(), 3);

            // 2. Post-join filter: left.tag LIKE '%a' must match "%xa".
            let post_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    predicate: ExprV2::Like {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "tag".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        pattern: "%a".to_owned(),
                        case_insensitive: false,
                        negated: false,
                    },
                },
            );
            let checked_post = harness.admit_forward(
                &post_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_post = harness
                .execute_forward(
                    &checked_post,
                    &post_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("post-join LIKE '%a' must succeed");
            assert_eq!(res_post.rows.len(), 1);
            assert_eq!(
                res_post.rows[0].fields.get("left.id"),
                Some(&Value::String("o2".to_owned()))
            );
        }

        #[test]
        fn cr15_raw_left_scan_buffer_accounted_against_memory_budget_when_filtered_out() {
            // Oracle: RFC-11 §J08 (raw left scan buffers must be accounted while live,
            // including rows discarded by local filters).
            let harness = V04Harness::with_order_tag_and_score();
            let big_payload = "x".repeat(1024);
            let big_order = tagged_order_row("o1", "A", 100, &big_payload, 0.0, "ev:o:1");
            let big_order_seg = tagged_order_seg("o1", "A", 100, &big_payload, 0.0);
            let (customers, customers_seg) = canonical_customers();

            let mut false_left_join = base_forward_join_node(JoinKind::Left);
            false_left_join.left = JoinOperand::Filter {
                input: Box::new(false_left_join.left),
                predicate: Expr::Compare {
                    cmp: CompareOp::Lt,
                    left: Box::new(Expr::Field {
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::ExactInt("0".to_owned()),
                    }),
                },
            };
            let false_left_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(false_left_join),
            );
            let checked_false_left = harness.admit_forward(
                &false_left_ir,
                vec![big_order_seg],
                customers_seg,
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let left_provider = make_provider(vec![big_order], customers);

            let err_left_mem = harness
                .execute_forward(
                    &checked_false_left,
                    &false_left_ir,
                    &left_provider,
                    ForwardJoinBudget {
                        max_working_memory_bytes: 32,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("1 KiB discarded left scan row must exceed 32-byte budget");
            assert!(matches!(
                err_left_mem,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxWorkingMemoryBytes",
                    phase: ForwardJoinPhase::LeftScan,
                    ..
                }
            ));

            let ok_left_res = harness
                .execute_forward(
                    &checked_false_left,
                    &false_left_ir,
                    &left_provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("default budget succeeds on filtered-out 1 KiB left row");
            assert_eq!(ok_left_res.rows.len(), 0);
            assert!(
                ok_left_res.usage.working_memory_bytes >= 1024,
                "working_memory_bytes must include live raw left scan buffer, got {}",
                ok_left_res.usage.working_memory_bytes
            );
        }

        #[test]
        fn cr15_raw_right_scan_buffer_accounted_against_memory_budget_when_filtered_out() {
            // Oracle: RFC-11 §J08 (raw right scan buffers must be accounted while live,
            // including rows discarded by local filters).
            let harness = V04Harness::with_order_tag_and_score();
            let big_payload = "x".repeat(1024);
            let small_order = tagged_order_row("o1", "A", 100, "t", 0.0, "ev:o:1");
            let small_order_seg = tagged_order_seg("o1", "A", 100, "t", 0.0);
            let big_customer = customer_row("A", Some(&big_payload), "ev:c:A");
            let big_customer_seg = customer_seg("A", Some(&big_payload));

            let mut false_right_join = base_forward_join_node(JoinKind::Left);
            false_right_join.right = JoinOperand::Filter {
                input: Box::new(false_right_join.right),
                predicate: Expr::Compare {
                    cmp: CompareOp::Eq,
                    left: Box::new(Expr::Field {
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::String("never-matches".to_owned()),
                    }),
                },
            };
            let false_right_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(false_right_join),
            );
            let checked_false_right = harness.admit_forward(
                &false_right_ir,
                vec![small_order_seg],
                vec![big_customer_seg],
                JoinMatchCoverageMode::FullRightRelation,
            );
            let right_provider = make_provider(vec![small_order], vec![big_customer]);

            let err_right_mem = harness
                .execute_forward(
                    &checked_false_right,
                    &false_right_ir,
                    &right_provider,
                    ForwardJoinBudget {
                        max_working_memory_bytes: 512,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("1 KiB discarded right scan row must exceed 512-byte budget");
            assert!(matches!(
                err_right_mem,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxWorkingMemoryBytes",
                    phase: ForwardJoinPhase::RightScan,
                    ..
                }
            ));
        }

        #[test]
        fn cr12_tampered_match_witness_and_filtered_left_substitution_fail_closed() {
            // Oracle: RFC-11 §J04 (tampered witness fails pre-scan with zero scans;
            // substituting even a filtered-out left row fails closed).
            let harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(base_forward_join_node(JoinKind::Left)),
            );
            let admitted = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );

            // 1. Tampered match_witness presented at dispatch performs zero scans.
            let mut tampered_witness = admitted.match_witness.clone();
            tampered_witness.left_input_content_digest = "0".repeat(64);
            let spy = ScanSpyProvider::new(make_provider(orders, customers.clone()));
            let left_sub = subject_binding("Order", CUT_A);
            let right_sub = subject_binding("Customer", CUT_A);
            let pinned = harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_sub,
                right_subject: &right_sub,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &harness.auth,
                trust_snapshot_digest: &harness.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &exec_ctx.cancelled,
            };
            let err_tampered = execute_forward_join(
                &ForwardJoinDispatchRequest {
                    checked: &admitted.checked,
                    match_witness: &tampered_witness,
                    catalog_pair: &harness.pair,
                    ir: &ir,
                    contracts: &contracts,
                    exec_ctx: &exec_ctx,
                    budget: ForwardJoinBudget::DEFAULT,
                },
                &spy,
            )
            .expect_err("tampered match witness must fail closed before scanning");
            assert_eq!(err_tampered.error_code(), "RUNTIME_DIVERGENCE");
            assert_eq!(spy.scan_count(), 0);

            // 2. Substituting a filtered-out left row under an always-false left local filter
            //    must still fail closed against left_input_content_digest.
            let mut false_left_join = base_forward_join_node(JoinKind::Left);
            false_left_join.left = JoinOperand::Filter {
                input: Box::new(false_left_join.left),
                predicate: Expr::Compare {
                    cmp: CompareOp::Lt,
                    left: Box::new(Expr::Field {
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::ExactInt("0".to_owned()),
                    }),
                },
            };
            let false_left_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(false_left_join),
            );
            let admitted_empty = harness.admit_forward(
                &false_left_ir,
                vec![order_seg("1", Some("A"), 100)],
                customers_seg,
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let tampered_filtered_out = vec![order_row("1", Some("A"), 999, "ev:order:1")];
            let err_filtered = harness
                .execute_forward(
                    &admitted_empty,
                    &false_left_ir,
                    &make_provider(tampered_filtered_out, customers),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect_err("tampering a filtered-out left row must still fail closed");
            assert_eq!(err_filtered.error_code(), "RUNTIME_DIVERGENCE");
        }

        #[test]
        fn cr13_mismatched_catalog_pair_refused_before_any_scan() {
            // Oracle: RFC-11 §J04/§J05 (catalog pair supplying right schema must match admitted digests).
            let harness = V04Harness::new();
            let other_harness = V04Harness::with_nullable_customer_region();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(base_forward_join_node(JoinKind::Left)),
            );
            let admitted = harness.admit_forward(
                &ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );

            let spy = ScanSpyProvider::new(make_provider(orders, customers));
            let left_sub = subject_binding("Order", CUT_A);
            let right_sub = subject_binding("Customer", CUT_A);
            let pinned = harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_sub,
                right_subject: &right_sub,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &harness.auth,
                trust_snapshot_digest: &harness.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &exec_ctx.cancelled,
            };
            let err = execute_forward_join(
                &ForwardJoinDispatchRequest {
                    checked: &admitted.checked,
                    match_witness: &admitted.match_witness,
                    catalog_pair: &other_harness.pair,
                    ir: &ir,
                    contracts: &contracts,
                    exec_ctx: &exec_ctx,
                    budget: ForwardJoinBudget::DEFAULT,
                },
                &spy,
            )
            .expect_err("mismatched catalog pair must fail closed before scanning");
            assert_eq!(err.error_code(), "DISPATCH_REFUSED");
            assert_eq!(spy.scan_count(), 0);
        }

        struct StreamingOversizedProvider {
            total_rows: usize,
            payload_size: usize,
            yielded: std::sync::atomic::AtomicUsize,
        }

        impl BoundedCutProvider for StreamingOversizedProvider {
            fn scan_bounded(
                &self,
                _relation: &RelationRef,
                _cut_digest: &str,
                ctx: &ExecContext,
                _max_rows: usize,
                _max_bytes: usize,
                on_row: &mut dyn FnMut(Row) -> Result<(), ForwardJoinError>,
            ) -> Result<(), ForwardJoinError> {
                let payload = "x".repeat(self.payload_size);
                for idx in 0..self.total_rows {
                    if ctx.is_cancelled() {
                        return Err(ForwardJoinError::Cancelled {
                            phase: ForwardJoinPhase::LeftScan,
                        });
                    }
                    self.yielded
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let row = tagged_order_row(
                        &format!("o{idx}"),
                        "A",
                        100,
                        &payload,
                        0.0,
                        &format!("ev:o:{idx}"),
                    );
                    on_row(row)?;
                }
                Ok(())
            }
        }

        struct VecBoundedProvider {
            orders: Vec<Row>,
            customers: Vec<Row>,
        }

        impl BoundedCutProvider for VecBoundedProvider {
            fn scan_bounded(
                &self,
                relation: &RelationRef,
                _cut_digest: &str,
                ctx: &ExecContext,
                _max_rows: usize,
                _max_bytes: usize,
                on_row: &mut dyn FnMut(Row) -> Result<(), ForwardJoinError>,
            ) -> Result<(), ForwardJoinError> {
                let rows = match relation.name.as_str() {
                    "Order" => &self.orders,
                    "Customer" => &self.customers,
                    other => {
                        return Err(ForwardJoinError::Exec(ExecError::ScopeDenied {
                            relation: other.to_owned(),
                        }));
                    }
                };
                for row in rows {
                    ctx.check_cancelled()?;
                    on_row(row.clone())?;
                }
                Ok(())
            }
        }

        #[test]
        fn cr15_bounded_streaming_scan_halts_before_excessive_allocation() {
            // Oracle: RFC-11 §J08 (byte-bounded streaming scan halts mid-stream before
            // materializing oversized batches).
            use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

            let harness = V04Harness::with_order_tag_and_score();
            let (_, customers_seg) = canonical_customers();

            let mut false_left_join = base_forward_join_node(JoinKind::Left);
            false_left_join.left = JoinOperand::Filter {
                input: Box::new(false_left_join.left),
                predicate: Expr::Compare {
                    cmp: CompareOp::Lt,
                    left: Box::new(Expr::Field {
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::ExactInt("0".to_owned()),
                    }),
                },
            };
            let false_left_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(false_left_join),
            );
            let admitted = harness.admit_forward(
                &false_left_ir,
                vec![tagged_order_seg("o0", "A", 100, "t", 0.0)],
                customers_seg,
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );

            let left_sub = subject_binding("Order", CUT_A);
            let right_sub = subject_binding("Customer", CUT_A);
            let pinned = harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_sub,
                right_subject: &right_sub,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &harness.auth,
                trust_snapshot_digest: &harness.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &exec_ctx.cancelled,
            };

            let provider = StreamingOversizedProvider {
                total_rows: 10_000,
                payload_size: 1024,
                yielded: AtomicUsize::new(0),
            };
            let err = execute_forward_join_bounded(
                &ForwardJoinDispatchRequest {
                    checked: &admitted.checked,
                    match_witness: &admitted.match_witness,
                    catalog_pair: &harness.pair,
                    ir: &false_left_ir,
                    contracts: &contracts,
                    exec_ctx: &exec_ctx,
                    budget: ForwardJoinBudget {
                        max_working_memory_bytes: 1500,
                        ..ForwardJoinBudget::DEFAULT
                    },
                },
                &provider,
            )
            .expect_err("streaming scan must halt once cumulative raw bytes exceed budget");
            assert!(matches!(
                err,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxWorkingMemoryBytes",
                    phase: ForwardJoinPhase::LeftScan,
                    ..
                }
            ));
            let yielded = provider.yielded.load(AtomicOrdering::SeqCst);
            assert!(
                yielded <= 2,
                "bounded streaming scan must halt immediately (yielded {yielded} of 10000 rows)"
            );
        }

        #[test]
        fn cr15_bounded_streaming_scan_matches_materialized_forward_join() {
            // Oracle: RFC-11 §J05/§J08 (streaming bounded provider produces identical rows & usage).
            let canonical_harness = V04Harness::new();
            let (orders, orders_seg) = canonical_orders();
            let (customers, customers_seg) = canonical_customers();
            let canonical_ir = wrap_ir(
                canonical_harness.pair.companion_digest(),
                QueryNodeV2::Join(base_forward_join_node(JoinKind::Left)),
            );
            let canonical_admitted = canonical_harness.admit_forward(
                &canonical_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let mat_res = canonical_harness
                .execute_forward(
                    &canonical_admitted,
                    &canonical_ir,
                    &make_provider(orders.clone(), customers.clone()),
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("materialized forward join must succeed");

            let left_sub = subject_binding("Order", CUT_A);
            let right_sub = subject_binding("Customer", CUT_A);
            let canonical_pinned = canonical_harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let canonical_exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let canonical_contracts = CheckedJoinDispatchContracts {
                left_subject: &left_sub,
                right_subject: &right_sub,
                catalog_pair: &canonical_pinned,
                join_authorization: &join_auth,
                checked_authorization: &canonical_harness.auth,
                trust_snapshot_digest: &canonical_harness.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &canonical_exec_ctx.cancelled,
            };
            let bounded_res = execute_forward_join_bounded(
                &ForwardJoinDispatchRequest {
                    checked: &canonical_admitted.checked,
                    match_witness: &canonical_admitted.match_witness,
                    catalog_pair: &canonical_harness.pair,
                    ir: &canonical_ir,
                    contracts: &canonical_contracts,
                    exec_ctx: &canonical_exec_ctx,
                    budget: ForwardJoinBudget::DEFAULT,
                },
                &VecBoundedProvider { orders, customers },
            )
            .expect("bounded streaming forward join must succeed");
            assert_eq!(bounded_res.rows, mat_res.rows);
            assert_eq!(bounded_res.usage, mat_res.usage);
        }

        fn left_tag_like_ir(companion_digest: &str, pattern: String) -> QueryIrV2 {
            let mut join = base_forward_join_node(JoinKind::Inner);
            join.left = JoinOperand::Filter {
                input: Box::new(join.left),
                predicate: Expr::Like {
                    input: Box::new(Expr::Field {
                        field_id: "tag".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    pattern,
                    case_insensitive: false,
                    negated: false,
                },
            };
            wrap_ir(companion_digest, QueryNodeV2::Join(join))
        }

        fn post_left_tag_like_ir(companion_digest: &str, pattern: String) -> QueryIrV2 {
            wrap_ir(
                companion_digest,
                QueryNodeV2::Filter {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    predicate: ExprV2::Like {
                        input: Box::new(ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "tag".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        pattern,
                        case_insensitive: false,
                        negated: false,
                    },
                },
            )
        }

        #[test]
        fn cr16_local_left_filter_like_bounds_long_pattern_against_max_comparisons() {
            // Oracle: RFC-11 §J08 (bounded LIKE matching charges internal KMP/matching steps
            // against max_comparisons and fails closed under tight budgets in left local filters).
            let harness = V04Harness::with_order_tag_and_score();
            let long_text = "a".repeat(2_000);
            let order = tagged_order_row("o1", "A", 100, &long_text, 0.0, "ev:o:1");
            let order_seg = tagged_order_seg("o1", "A", 100, &long_text, 0.0);
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(vec![order], customers);

            // 1. KMP middle-segment pattern "%aaa...ab%" charges linear internal steps.
            let left_mid_ir = left_tag_like_ir(
                harness.pair.companion_digest(),
                format!("%{}b%", "a".repeat(1_000)),
            );
            let admitted_mid = harness.admit_forward(
                &left_mid_ir,
                vec![order_seg.clone()],
                customers_seg.clone(),
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let tight_err = harness
                .execute_forward(
                    &admitted_mid,
                    &left_mid_ir,
                    &provider,
                    ForwardJoinBudget {
                        max_comparisons: 50,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("long LIKE local filter must exceed tight max_comparisons budget");
            assert!(matches!(
                tight_err,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    phase: ForwardJoinPhase::LeftLocalFilter,
                    max: 50,
                    ..
                }
            ));

            let ok_mid = harness
                .execute_forward(
                    &admitted_mid,
                    &left_mid_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("long LIKE local filter must succeed linearly under default budget");
            assert_eq!(ok_mid.rows.len(), 0);
            assert!(ok_mid.usage.comparisons > 1_000 && ok_mid.usage.comparisons < 20_000);

            // 2. Exact suffix reproducer "%aaa...ab" rejects linearly without quadratic blowup.
            let suffix_repro_ir = left_tag_like_ir(
                harness.pair.companion_digest(),
                format!("%{}b", "a".repeat(1_000)),
            );
            let admitted_repro = harness.admit_forward(
                &suffix_repro_ir,
                vec![order_seg.clone()],
                customers_seg.clone(),
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let ok_repro = harness
                .execute_forward(
                    &admitted_repro,
                    &suffix_repro_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("adversarial suffix LIKE must succeed linearly");
            assert_eq!(ok_repro.rows.len(), 0);
            assert!(ok_repro.usage.comparisons <= 10);

            // 3. Suffix "%baaa...a" charges 1000+ suffix steps and fails closed under tight budget.
            let suffix_scan_ir = left_tag_like_ir(
                harness.pair.companion_digest(),
                format!("%b{}", "a".repeat(1_000)),
            );
            let admitted_scan = harness.admit_forward(
                &suffix_scan_ir,
                vec![order_seg],
                customers_seg,
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let tight_suffix_err = harness
                .execute_forward(
                    &admitted_scan,
                    &suffix_scan_ir,
                    &provider,
                    ForwardJoinBudget {
                        max_comparisons: 50,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("long suffix LIKE local filter must fail closed under tight budget");
            assert!(matches!(
                tight_suffix_err,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    phase: ForwardJoinPhase::LeftLocalFilter,
                    max: 50,
                    ..
                }
            ));
        }

        #[test]
        fn cr16_local_right_filter_like_bounds_long_pattern_against_max_comparisons() {
            // Oracle: RFC-11 §J08 (right local filter LIKE charges RightLocalFilter comparison budget).
            let harness = V04Harness::with_order_tag_and_score();
            let long_text = "a".repeat(2_000);
            let small_order = tagged_order_row("o2", "A", 100, "ok", 0.0, "ev:o:2");
            let small_order_seg = tagged_order_seg("o2", "A", 100, "ok", 0.0);
            let long_customer = customer_row("A", Some(&long_text), "ev:c:A");
            let long_customer_seg = customer_seg("A", Some(&long_text));
            let right_provider = make_provider(vec![small_order], vec![long_customer]);
            let mut right_like_join = base_forward_join_node(JoinKind::Left);
            right_like_join.right = JoinOperand::Filter {
                input: Box::new(right_like_join.right),
                predicate: Expr::Like {
                    input: Box::new(Expr::Field {
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    pattern: format!("%{}b%", "a".repeat(1_000)),
                    case_insensitive: false,
                    negated: false,
                },
            };
            let right_like_ir = wrap_ir(
                harness.pair.companion_digest(),
                QueryNodeV2::Join(right_like_join),
            );
            let admitted_right = harness.admit_forward(
                &right_like_ir,
                vec![small_order_seg],
                vec![long_customer_seg],
                JoinMatchCoverageMode::FullRightRelation,
            );
            let tight_right_err = harness
                .execute_forward(
                    &admitted_right,
                    &right_like_ir,
                    &right_provider,
                    ForwardJoinBudget {
                        max_comparisons: 50,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("long LIKE right local filter must fail closed under tight budget");
            assert!(matches!(
                tight_right_err,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    phase: ForwardJoinPhase::RightLocalFilter,
                    max: 50,
                    ..
                }
            ));
        }

        #[test]
        fn cr16_post_join_like_bounds_long_pattern_against_max_comparisons() {
            // Oracle: RFC-11 §J08 (bounded post-join LIKE charges internal KMP/matching steps
            // against max_comparisons and fails closed under tight budgets).
            let harness = V04Harness::with_order_tag_and_score();
            let long_text = "a".repeat(2_000);
            let order = tagged_order_row("o1", "A", 100, &long_text, 0.0, "ev:o:1");
            let order_seg = tagged_order_seg("o1", "A", 100, &long_text, 0.0);
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(vec![order], customers);

            // 1. KMP middle-segment pattern "%aaa...ab%" fails closed under tight budget.
            let post_mid_ir = post_left_tag_like_ir(
                harness.pair.companion_digest(),
                format!("%{}b%", "a".repeat(1_000)),
            );
            let admitted_mid = harness.admit_forward(
                &post_mid_ir,
                vec![order_seg.clone()],
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let tight_err = harness
                .execute_forward(
                    &admitted_mid,
                    &post_mid_ir,
                    &provider,
                    ForwardJoinBudget {
                        max_comparisons: 50,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("long post-join LIKE must fail closed under tight comparison budget");
            assert!(matches!(
                tight_err,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    phase: ForwardJoinPhase::PostJoinEval,
                    max: 50,
                    ..
                }
            ));

            let ok_mid = harness
                .execute_forward(
                    &admitted_mid,
                    &post_mid_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("long post-join LIKE must succeed linearly under default budget");
            assert_eq!(ok_mid.rows.len(), 0);
            assert!(ok_mid.usage.comparisons > 1_000 && ok_mid.usage.comparisons < 20_000);

            // 2. Exact suffix reproducer "%aaa...ab" rejects linearly without quadratic blowup.
            let post_repro_ir = post_left_tag_like_ir(
                harness.pair.companion_digest(),
                format!("%{}b", "a".repeat(1_000)),
            );
            let admitted_repro = harness.admit_forward(
                &post_repro_ir,
                vec![order_seg.clone()],
                customers_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let ok_repro = harness
                .execute_forward(
                    &admitted_repro,
                    &post_repro_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("post-join adversarial suffix LIKE must finish linearly");
            assert_eq!(ok_repro.rows.len(), 0);
            assert!(ok_repro.usage.comparisons <= 20);

            // 3. Suffix "%baaa...a" charges 1000+ suffix steps and fails closed under tight budget.
            let post_scan_ir = post_left_tag_like_ir(
                harness.pair.companion_digest(),
                format!("%b{}", "a".repeat(1_000)),
            );
            let admitted_scan = harness.admit_forward(
                &post_scan_ir,
                vec![order_seg],
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let tight_suffix_err = harness
                .execute_forward(
                    &admitted_scan,
                    &post_scan_ir,
                    &provider,
                    ForwardJoinBudget {
                        max_comparisons: 50,
                        ..ForwardJoinBudget::DEFAULT
                    },
                )
                .expect_err("long suffix post-join LIKE must fail closed under tight budget");
            assert!(matches!(
                tight_suffix_err,
                ForwardJoinError::BudgetExceeded {
                    limit: "maxComparisons",
                    phase: ForwardJoinPhase::PostJoinEval,
                    max: 50,
                    ..
                }
            ));
        }

        #[test]
        fn cr16_like_cooperative_cancellation_interrupts_cleanly() {
            // Oracle: RFC-11 §J08 (cooperative cancellation halts LIKE execution without emitting
            // partial or complete results).
            let harness = V04Harness::with_order_tag_and_score();
            let long_text = "a".repeat(2_000);
            let order = tagged_order_row("o1", "A", 100, &long_text, 0.0, "ev:o:1");
            let order_seg = tagged_order_seg("o1", "A", 100, &long_text, 0.0);
            let (customers, customers_seg) = canonical_customers();
            let provider = make_provider(vec![order], customers);

            let post_ir = post_left_tag_like_ir(
                harness.pair.companion_digest(),
                format!("%{}b%", "a".repeat(1_000)),
            );
            let admitted = harness.admit_forward(
                &post_ir,
                vec![order_seg],
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );

            let left_sub = subject_binding("Order", CUT_A);
            let right_sub = subject_binding("Customer", CUT_A);
            let pinned = harness.pinned_pair();
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Inner, JoinDirection::Forward);
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let contracts = CheckedJoinDispatchContracts {
                left_subject: &left_sub,
                right_subject: &right_sub,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &harness.auth,
                trust_snapshot_digest: &harness.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &exec_ctx.cancelled,
            };
            let tracer = ForwardJoinTracer::with_fault(ForwardJoinTraceFault::CancelBeforePostJoin);
            let err = execute_forward_join_traced(
                &ForwardJoinDispatchRequest {
                    checked: &admitted.checked,
                    match_witness: &admitted.match_witness,
                    catalog_pair: &harness.pair,
                    ir: &post_ir,
                    contracts: &contracts,
                    exec_ctx: &exec_ctx,
                    budget: ForwardJoinBudget::DEFAULT,
                },
                &provider,
                &tracer,
            )
            .expect_err("cancelled post-join LIKE must fail closed");
            assert!(matches!(
                err,
                ForwardJoinError::Cancelled {
                    phase: ForwardJoinPhase::PostJoinEval,
                }
            ));
        }

        #[test]
        fn cr16_like_edge_cases_percent_and_underscore_wildcards() {
            // Oracle: SQL LIKE exact semantics (% = 0+ chars, _ = 1 char, ASCII + UTF-8).
            let harness = V04Harness::with_order_tag_and_score();
            let (customers, customers_seg) = canonical_customers();
            let pairs = [
                ("o1", "%"),
                ("o2", ""),
                ("o3", "%abc"),
                ("o4", "abc"),
                ("o5", "a_c"),
                ("o6", "ac"),
                ("o7", "éabcü"),
            ];
            let orders: Vec<Row> = pairs
                .iter()
                .map(|(id, tag)| {
                    tagged_order_row(id, "A", 100, tag, 0.0, &format!("ev:order:{id}"))
                })
                .collect();
            let orders_seg: Vec<SegmentRow> = pairs
                .iter()
                .map(|(id, tag)| tagged_order_seg(id, "A", 100, tag, 0.0))
                .collect();
            let provider = make_provider(orders, customers);

            let run_post_ids = |pattern: &str| -> Vec<String> {
                let ir = post_left_tag_like_ir(harness.pair.companion_digest(), pattern.to_owned());
                let admitted = harness.admit_forward(
                    &ir,
                    orders_seg.clone(),
                    customers_seg.clone(),
                    JoinMatchCoverageMode::FullRightRelation,
                );
                let res = harness
                    .execute_forward(&admitted, &ir, &provider, ForwardJoinBudget::DEFAULT)
                    .expect("post-join LIKE edge case must succeed");
                res.rows
                    .iter()
                    .filter_map(|r| match r.fields.get("left.id") {
                        Some(Value::String(s)) => Some(s.clone()),
                        _ => None,
                    })
                    .collect()
            };

            // "%" LIKE "%_" matches non-empty strings (including "%") and excludes "".
            assert_eq!(run_post_ids("%_"), vec!["o1", "o3", "o4", "o5", "o6", "o7"]);
            // "%abc" LIKE "%c" matches "%abc", "abc", "a_c", "ac".
            assert_eq!(run_post_ids("%c"), vec!["o3", "o4", "o5", "o6"]);
            // UTF-8 LIKE "é_%ü" matches "éabcü" only.
            assert_eq!(run_post_ids("é_%ü"), vec!["o7"]);

            // Single-char wildcard `_` in local filter: "a_c" matches "abc" and "a_c", not "ac".
            let local_ir = left_tag_like_ir(harness.pair.companion_digest(), "a_c".to_owned());
            let admitted_local = harness.admit_forward(
                &local_ir,
                orders_seg,
                customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_local = harness
                .execute_forward(
                    &admitted_local,
                    &local_ir,
                    &provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("local LIKE 'a_c' must succeed");
            let kept_local: Vec<&str> = res_local
                .rows
                .iter()
                .filter_map(|r| match r.fields.get("left.id") {
                    Some(Value::String(s)) => Some(s.as_str()),
                    _ => None,
                })
                .collect();
            assert_eq!(kept_local, vec!["o4", "o5"]);
        }

        #[test]
        fn cr16_like_null_operand_in_local_filter_evaluates_to_sql_null() {
            // Oracle: SQL three-valued logic (NULL LIKE pat => NULL -> filtered out).
            let null_harness = V04Harness::with_nullable_customer_region();
            let null_orders_seg = vec![
                order_seg("1", Some("A"), 100),
                order_seg("2", Some("B"), 200),
            ];
            let null_customers_seg =
                vec![customer_seg("A", Some("us-east")), customer_seg("B", None)];
            let null_provider = make_provider(
                vec![
                    order_row("1", Some("A"), 100, "ev:order:1"),
                    order_row("2", Some("B"), 200, "ev:order:2"),
                ],
                vec![
                    customer_row("A", Some("us-east"), "ev:customer:A"),
                    customer_row("B", None, "ev:customer:B"),
                ],
            );

            let mut local_null_join = base_forward_join_node(JoinKind::Inner);
            local_null_join.right = JoinOperand::Filter {
                input: Box::new(local_null_join.right),
                predicate: Expr::Like {
                    input: Box::new(Expr::Field {
                        field_id: "region".to_owned(),
                        semantic_type: SemanticType::String,
                    }),
                    pattern: "%".to_owned(),
                    case_insensitive: false,
                    negated: false,
                },
            };
            let local_null_ir = wrap_ir(
                null_harness.pair.companion_digest(),
                QueryNodeV2::Join(local_null_join),
            );
            let admitted_local_null = null_harness.admit_forward(
                &local_null_ir,
                null_orders_seg,
                null_customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_local_null = null_harness
                .execute_forward(
                    &admitted_local_null,
                    &local_null_ir,
                    &null_provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("local LIKE with NULL operand must succeed");
            assert_eq!(res_local_null.rows.len(), 1);
            assert_eq!(
                res_local_null.rows[0].fields.get("left.id"),
                Some(&Value::String("1".to_owned()))
            );
        }

        #[test]
        fn cr16_like_null_operand_in_post_join_evaluates_to_sql_null() {
            // Oracle: SQL three-valued logic (NULL NOT LIKE pat => NULL).
            let null_harness = V04Harness::with_nullable_customer_region();
            let null_orders_seg = vec![
                order_seg("1", Some("A"), 100),
                order_seg("2", Some("B"), 200),
            ];
            let null_customers_seg =
                vec![customer_seg("A", Some("us-east")), customer_seg("B", None)];
            let null_provider = make_provider(
                vec![
                    order_row("1", Some("A"), 100, "ev:order:1"),
                    order_row("2", Some("B"), 200, "ev:order:2"),
                ],
                vec![
                    customer_row("A", Some("us-east"), "ev:customer:A"),
                    customer_row("B", None, "ev:customer:B"),
                ],
            );

            let post_null_ir = wrap_ir(
                null_harness.pair.companion_digest(),
                QueryNodeV2::Project {
                    input: Box::new(QueryNodeV2::Join(base_forward_join_node(JoinKind::Inner))),
                    fields: vec![
                        ProjectedFieldV2 {
                            alias: "oid".to_owned(),
                            expr: ExprV2::JoinField {
                                side: JoinSide::Left,
                                field_id: "id".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedFieldV2 {
                            alias: "not_like_pct".to_owned(),
                            expr: ExprV2::Like {
                                input: Box::new(ExprV2::JoinField {
                                    side: JoinSide::Right,
                                    field_id: "region".to_owned(),
                                    semantic_type: SemanticType::String,
                                }),
                                pattern: "%".to_owned(),
                                case_insensitive: false,
                                negated: true,
                            },
                            semantic_type: SemanticType::Bool,
                        },
                    ],
                },
            );
            let admitted_post_null = null_harness.admit_forward(
                &post_null_ir,
                null_orders_seg,
                null_customers_seg,
                JoinMatchCoverageMode::FullRightRelation,
            );
            let res_post_null = null_harness
                .execute_forward(
                    &admitted_post_null,
                    &post_null_ir,
                    &null_provider,
                    ForwardJoinBudget::DEFAULT,
                )
                .expect("post-join NOT LIKE with NULL operand must succeed");
            assert_eq!(res_post_null.rows.len(), 2);
            assert_eq!(
                res_post_null.rows[0].fields.get("not_like_pct"),
                Some(&Value::Bool(false))
            );
            assert_eq!(
                res_post_null.rows[1].fields.get("not_like_pct"),
                Some(&Value::Null)
            );
        }
    }
}
