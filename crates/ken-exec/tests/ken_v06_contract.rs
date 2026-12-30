//! Contract tests for `V06` (`RFC-11` §J05–§J07; `ADR-0002`; `ADR-0004`; `flyingrobots/ken#125`):
//! Bind matched and absent join evidence to a versioned `ken.join-receipt/v1` receipt
//! with G0 canonical vectors, observed vs hypothetical subject separation, non-semantic
//! metadata exclusion, large tagged integer round-tripping, and fail-closed structural
//! and evidence verification.
//!
//! Structured into `ken_v06_contract::golden` and `ken_v06_contract::boundary`
//! so `cargo test --test ken_v06_contract`, `cargo test ken_v06_contract::golden`,
//! and `cargo test ken_v06_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_v06_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::AtomicBool;

    use ken_canon::{ExactInt, domain_digest_hex};
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::containment::{SegmentRow, canonical_segment_rows_digest_hex};
    use ken_compiler::evidence::{
        AuthorityKind, CanonicalValue, CompletenessKind, ObservationKind, WitnessCheckResult,
    };
    use ken_compiler::join_coverage::{
        CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
        CheckedJoinExecutionContext, CountingJoinProvider, CutBoundJoinProvider,
        JoinCoverageBudget, JoinEvidenceProducerAuth, JoinKeyMultiplicity, JoinKeyScalar,
        JoinKeyTuple, JoinMatchCoverageMode, JoinProducerRequest, JoinProducerSigningMode,
        JoinSubjectBinding, LeftInputEvidence, OfflineJoinWitnessVerifier, ProducedJoinEvidence,
        RightMatchEvidence, admit_join_checked, compute_demanded_keys_digest,
        produce_join_evidence,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, PinnedCatalogPair,
        ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey,
        UtcTimestamp, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AdmittedPlan, AggregateOp, AudienceGrant, CheckedAuthorization, DATA_QUERY_IR_V2_VERSION,
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, ExprV2,
        JOIN_DECISION_DOMAIN, JOIN_EXECUTION_PROFILE_V2, JoinAuthorizationPolicy, JoinDirection,
        JoinEqualityPair, JoinKind, JoinNode, JoinObligationKind, JoinOperand, JoinSide, Layer,
        MeasureV2, ProjectedFieldV2, QueryIr, QueryIrV2, QueryNode, QueryNodeV2, RelationRef,
        SemanticType, join_match_witness_digest_hex,
    };
    use ken_exec::{
        AntiJoinBudget, AntiJoinDispatchRequest, AntiJoinOutcome, DERIVATION_RECEIPT_VERSION,
        ExecContext, ExecutionMetadata, ForwardJoinBudget, ForwardJoinDispatchRequest,
        ForwardJoinResult, GrainKey, GrainScalar, HypotheticalJoinReceiptBinding,
        InMemoryCutProvider, JOIN_BRANCH_ID_PREFIX, JOIN_RECEIPT_VERSION, JoinReceipt,
        JoinReceiptComparisonKind, JoinReceiptError, JoinReceiptEvidenceState,
        JoinReceiptObligation, JoinReceiptObligationStatus, JoinReceiptOutputRow,
        JoinReceiptRowLineage, JoinReceiptSubjectKind, Row, Value,
        canonical_join_lineage_digest_hex, canonical_join_receipt_payload_bytes,
        canonical_join_result_digest_hex, compare_join_receipts, compute_join_receipt_digest_hex,
        decode_join_receipt_json, emit_anti_join_receipt, emit_derivation_receipt,
        emit_forward_join_receipt, emit_hypothetical_anti_join_receipt,
        emit_hypothetical_forward_join_receipt, encode_join_receipt_json, execute_anti_join,
        execute_forward_join, execute_linear, verify_derivation_receipt, verify_join_receipt,
        verify_join_receipt_against_anti_outcome, verify_join_receipt_against_forward_result,
        verify_join_receipt_against_match_witness, verify_join_receipt_json,
    };
    use ken_numeric::{EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker};
    use serde_json::Value as JsonValue;

    const BASE_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const COMPANION_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const V06_VECTORS_JSON: &str = include_str!("../../../vectors/join_receipt_v1.json");
    const V06_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/joins/j05_v06_join_receipt_cases.json");

    const CUT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CUT_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const SCENARIO_DIGEST_A: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SCENARIO_DIGEST_B: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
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
    const KEY_ID: &str = "key-v06-active-2026";
    const SECRET_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const CUT_TIME: &str = "2026-06-15T12:00:00Z";
    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

    fn ts(raw: &str) -> UtcTimestamp {
        UtcTimestamp::parse(raw).expect("valid UTC timestamp")
    }

    fn exact_int(v: i128) -> Value {
        let tracker = ExactTracker::new(ExactBudget::default());
        Value::ExactInt(ExactBigInt::from_i128(v, &tracker).expect("exact int"))
    }

    fn exact_int_str(raw: &str) -> Value {
        let mut tracker = ExactTracker::new(ExactBudget::default());
        Value::ExactInt(ExactBigInt::parse_str(raw, &mut tracker).expect("exact int"))
    }

    fn seg_int(v: i64) -> CanonicalValue {
        CanonicalValue::ExactInt(ExactInt::parse(&v.to_string()).expect("exact int"))
    }

    fn seg_int_str(raw: &str) -> CanonicalValue {
        CanonicalValue::ExactInt(ExactInt::parse(raw).expect("exact int"))
    }

    fn metadata(id: &str, plan: &str, elapsed_ms: u64, cache_hit: bool) -> ExecutionMetadata {
        ExecutionMetadata {
            invocation_id: id.to_owned(),
            physical_plan_id: plan.to_owned(),
            elapsed_ms,
            cache_hit,
        }
    }

    fn default_metadata() -> ExecutionMetadata {
        metadata("inv-v06-001", "plan-v06-hash-1", 12, false)
    }

    fn load_catalog_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)
            .expect("valid RFC 11 Customer/Order catalog pair")
    }

    fn pinned_catalog_pair(pair: &CheckedCatalogPair) -> PinnedCatalogPair {
        PinnedCatalogPair::new(pair.base_digest(), pair.companion_digest())
            .expect("valid pinned catalog pair")
    }

    fn subject_binding_on_branch(relation: &str, cut: &str, branch_id: &str) -> JoinSubjectBinding {
        JoinSubjectBinding {
            relation: relation.to_owned(),
            layer: Layer::Silver,
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            native_cut_digest: cut.to_owned(),
            cut_timestamp: ts(CUT_TIME),
            resolver_version: RESOLVER_VERSION.to_owned(),
            branch_id: branch_id.to_owned(),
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
            snapshot_id: "trust-v06-2026".to_owned(),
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

    fn build_auth() -> CheckedAuthorization {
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
            authorized_relations: BTreeSet::from(["Customer".to_owned(), "Order".to_owned()]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        }
    }

    fn customer_rows(ev_suffix: &str) -> (Vec<Row>, Vec<SegmentRow>) {
        let specs = [
            ("A", "us-east", format!("ev:customer:A{ev_suffix}")),
            ("B", "us-west", format!("ev:customer:B{ev_suffix}")),
            ("C", "eu-west", format!("ev:customer:C{ev_suffix}")),
        ];
        let mut exec_rows = Vec::new();
        let mut seg_rows = Vec::new();
        for (id, region, ev) in specs {
            exec_rows.push(Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String(id.to_owned())),
                    ("region".to_owned(), Value::String(region.to_owned())),
                ]),
                vec![ev],
            ));
            seg_rows.push(SegmentRow {
                values: BTreeMap::from([
                    ("id".to_owned(), CanonicalValue::String(id.to_owned())),
                    (
                        "region".to_owned(),
                        CanonicalValue::String(region.to_owned()),
                    ),
                ]),
            });
        }
        (exec_rows, seg_rows)
    }

    fn order_rows_base(ev_suffix: &str) -> (Vec<Row>, Vec<SegmentRow>) {
        let specs: [(&str, Option<&str>, i64); 3] = [
            ("1", Some("A"), 100),
            ("2", Some("A"), 200),
            ("3", None, 300),
        ];
        build_order_rows(&specs, ev_suffix)
    }

    fn order_rows_absent_buyer_d(ev_suffix: &str) -> (Vec<Row>, Vec<SegmentRow>) {
        let specs: [(&str, Option<&str>, i64); 3] = [
            ("1", Some("A"), 100),
            ("2", Some("A"), 200),
            ("3", Some("D"), 300),
        ];
        build_order_rows(&specs, ev_suffix)
    }

    fn order_rows_mixed_null_and_absent(ev_suffix: &str) -> (Vec<Row>, Vec<SegmentRow>) {
        let specs: [(&str, Option<&str>, i64); 4] = [
            ("1", Some("A"), 100),
            ("2", Some("A"), 200),
            ("3", None, 300),
            ("4", Some("D"), 400),
        ];
        build_order_rows(&specs, ev_suffix)
    }

    fn build_order_rows(
        specs: &[(&str, Option<&str>, i64)],
        ev_suffix: &str,
    ) -> (Vec<Row>, Vec<SegmentRow>) {
        let mut exec_rows = Vec::new();
        let mut seg_rows = Vec::new();
        for (id, buyer, cents) in specs {
            let buyer_val = match buyer {
                Some(b) => Value::String((*b).to_owned()),
                None => Value::Null,
            };
            let buyer_seg = match buyer {
                Some(b) => CanonicalValue::String((*b).to_owned()),
                None => CanonicalValue::Null,
            };
            exec_rows.push(Row::with_evidence(
                BTreeMap::from([
                    ("id".to_owned(), Value::String((*id).to_owned())),
                    ("buyer".to_owned(), buyer_val),
                    ("cents".to_owned(), exact_int(i128::from(*cents))),
                ]),
                vec![format!("ev:order:{id}{ev_suffix}")],
            ));
            seg_rows.push(SegmentRow {
                values: BTreeMap::from([
                    ("id".to_owned(), CanonicalValue::String((*id).to_owned())),
                    ("buyer".to_owned(), buyer_seg),
                    ("cents".to_owned(), seg_int(*cents)),
                ]),
            });
        }
        (exec_rows, seg_rows)
    }

    fn forward_join_node(kind: JoinKind) -> QueryNodeV2 {
        QueryNodeV2::Join(JoinNode {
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
        })
    }

    fn reverse_anti_join_node() -> QueryNodeV2 {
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
        })
    }

    fn wrap_ir_v2(root: QueryNodeV2, pair: &CheckedCatalogPair) -> QueryIrV2 {
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: pair.companion_digest().to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            parameters: BTreeMap::new(),
            root,
        }
    }

    fn forward_sum_cents_ir(kind: JoinKind, pair: &CheckedCatalogPair) -> QueryIrV2 {
        wrap_ir_v2(
            QueryNodeV2::Group {
                input: Box::new(forward_join_node(kind)),
                keys: Vec::new(),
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
            pair,
        )
    }

    fn forward_detail_ir(kind: JoinKind, pair: &CheckedCatalogPair) -> QueryIrV2 {
        wrap_ir_v2(
            QueryNodeV2::Project {
                input: Box::new(forward_join_node(kind)),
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
                        alias: "cents".to_owned(),
                        expr: ExprV2::JoinField {
                            side: JoinSide::Left,
                            field_id: "cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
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
                ],
            },
            pair,
        )
    }

    struct ExecutedForwardBundle {
        checked: CheckedJoinExecutionContext,
        produced: ProducedJoinEvidence,
        ir: QueryIrV2,
        exec_ctx: ExecContext,
        result: ForwardJoinResult,
    }

    fn run_forward_join(
        ir: QueryIrV2,
        cut: &str,
        orders_exec: Vec<Row>,
        orders_seg: Vec<SegmentRow>,
        customers_exec: Vec<Row>,
        customers_seg: Vec<SegmentRow>,
    ) -> ExecutedForwardBundle {
        run_forward_join_with_mode(
            ir,
            cut,
            orders_exec,
            orders_seg,
            customers_exec,
            customers_seg,
            JoinMatchCoverageMode::FullRightRelation,
        )
    }

    struct AdmittedJoinFixture {
        checked: CheckedJoinExecutionContext,
        produced: ProducedJoinEvidence,
        pair: CheckedCatalogPair,
        pinned: PinnedCatalogPair,
        trust_digest: String,
        auth: CheckedAuthorization,
        join_auth: JoinAuthorizationPolicy,
        left_subj: JoinSubjectBinding,
        right_subj: JoinSubjectBinding,
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_join_fixture_on_branch(
        ir: &QueryIrV2,
        left_rel: &str,
        right_rel: &str,
        cut: &str,
        branch_id: &str,
        extra_authorized_relations: &[&str],
        orders_seg: Vec<SegmentRow>,
        customers_seg: Vec<SegmentRow>,
        desired_mode: JoinMatchCoverageMode,
    ) -> AdmittedJoinFixture {
        let pair = load_catalog_pair();
        let pinned = pinned_catalog_pair(&pair);
        let (snapshot, trust_digest, verifier) = build_trust_and_verifier();
        let mut auth = build_auth();
        for extra in extra_authorized_relations {
            auth.authorized_relations.insert((*extra).to_owned());
        }
        let left_subj = subject_binding_on_branch(left_rel, cut, branch_id);
        let right_subj = subject_binding_on_branch(right_rel, cut, branch_id);
        let join = ir.join_node();
        let join_auth =
            JoinAuthorizationPolicy::allow(&join.relationship, join.kind, join.direction);

        let mut store = CutBoundJoinProvider::new(
            PROVIDER_KIND,
            NAMESPACE,
            cut,
            ts(CUT_TIME),
            RESOLVER_VERSION,
            branch_id,
        )
        .expect("cut bound provider");
        store
            .insert_relation("Order", orders_seg)
            .expect("insert Order");
        store
            .insert_relation("Customer", customers_seg)
            .expect("insert Customer");
        let counting = CountingJoinProvider::new(&store);
        let producer_auth = JoinEvidenceProducerAuth {
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            trust_snapshot_digest: trust_digest.clone(),
            signing_mode: JoinProducerSigningMode::Attested {
                key_id: KEY_ID.to_owned(),
                algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                secret_hex: SECRET_HEX.to_owned(),
            },
            valid_from: ts(VALID_FROM),
            valid_until: ts(VALID_UNTIL),
        };
        let cancelled = AtomicBool::new(false);
        let produced = produce_join_evidence(
            &JoinProducerRequest {
                ir,
                catalog_pair: &pair,
                left_subject: &left_subj,
                right_subject: &right_subj,
                join_authorization: &join_auth,
                checked_authorization: &auth,
                desired_mode,
                budget: JoinCoverageBudget::DEFAULT,
                producer_auth: &producer_auth,
                cancelled: &cancelled,
            },
            &counting,
        )
        .expect("produce join evidence");
        let right_full = produced.right_full_witness.as_ref().map(|(w, p)| (w, p));
        let checked = match admit_join_checked(
            &CheckedJoinAdmissionRequest {
                ir,
                catalog_pair: &pair,
                left_subject: &left_subj,
                right_subject: &right_subj,
                join_authorization: &join_auth,
                checked_authorization: &auth,
                trust_snapshot: &snapshot,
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
            &verifier,
            &verifier,
        ) {
            CheckedJoinAdmissionOutcome::Admitted(ctx) => *ctx,
            other => panic!("expected admitted join, got {other:?}"),
        };
        AdmittedJoinFixture {
            checked,
            produced,
            pair,
            pinned,
            trust_digest,
            auth,
            join_auth,
            left_subj,
            right_subj,
        }
    }

    fn run_forward_join_with_mode(
        ir: QueryIrV2,
        cut: &str,
        orders_exec: Vec<Row>,
        orders_seg: Vec<SegmentRow>,
        customers_exec: Vec<Row>,
        customers_seg: Vec<SegmentRow>,
        desired_mode: JoinMatchCoverageMode,
    ) -> ExecutedForwardBundle {
        run_forward_join_on_branch(
            ir,
            cut,
            BRANCH_MAIN,
            &[],
            orders_exec,
            orders_seg,
            customers_exec,
            customers_seg,
            desired_mode,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_forward_join_on_branch(
        ir: QueryIrV2,
        cut: &str,
        branch_id: &str,
        extra_authorized_relations: &[&str],
        orders_exec: Vec<Row>,
        orders_seg: Vec<SegmentRow>,
        customers_exec: Vec<Row>,
        customers_seg: Vec<SegmentRow>,
        desired_mode: JoinMatchCoverageMode,
    ) -> ExecutedForwardBundle {
        let adm = admit_join_fixture_on_branch(
            &ir,
            "Order",
            "Customer",
            cut,
            branch_id,
            extra_authorized_relations,
            orders_seg,
            customers_seg,
            desired_mode,
        );
        let mut provider = InMemoryCutProvider::new();
        provider.insert(cut, "Order", orders_exec);
        provider.insert(cut, "Customer", customers_exec);
        let mut scopes: Vec<String> = vec!["Customer".to_owned(), "Order".to_owned()];
        scopes.extend(extra_authorized_relations.iter().map(|s| (*s).to_owned()));
        let exec_ctx = ExecContext::with_scopes(scopes);
        let contracts = CheckedJoinDispatchContracts {
            left_subject: &adm.left_subj,
            right_subject: &adm.right_subj,
            catalog_pair: &adm.pinned,
            join_authorization: &adm.join_auth,
            checked_authorization: &adm.auth,
            trust_snapshot_digest: &adm.trust_digest,
            admission_policy_digest: ADMISSION_POLICY_DIGEST,
            dispatch_time: ts(DISPATCH_TIME),
            cancelled: &exec_ctx.cancelled,
        };
        let result = execute_forward_join(
            &ForwardJoinDispatchRequest {
                checked: &adm.checked,
                match_witness: &adm.produced.match_witness,
                catalog_pair: &adm.pair,
                ir: &ir,
                contracts: &contracts,
                exec_ctx: &exec_ctx,
                budget: ForwardJoinBudget::DEFAULT,
            },
            &provider,
        )
        .expect("execute forward join");

        ExecutedForwardBundle {
            checked: adm.checked,
            produced: adm.produced,
            ir,
            exec_ctx,
            result,
        }
    }

    struct ExecutedAntiBundle {
        checked: CheckedJoinExecutionContext,
        produced: ProducedJoinEvidence,
        ir: QueryIrV2,
        exec_ctx: ExecContext,
        outcome: AntiJoinOutcome,
    }

    fn run_anti_join(
        ir: QueryIrV2,
        direction: JoinDirection,
        cut: &str,
        orders_exec: Vec<Row>,
        orders_seg: Vec<SegmentRow>,
        customers_exec: Vec<Row>,
        customers_seg: Vec<SegmentRow>,
    ) -> ExecutedAntiBundle {
        run_anti_join_on_branch(
            ir,
            direction,
            cut,
            BRANCH_MAIN,
            &[],
            orders_exec,
            orders_seg,
            customers_exec,
            customers_seg,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_anti_join_on_branch(
        ir: QueryIrV2,
        direction: JoinDirection,
        cut: &str,
        branch_id: &str,
        extra_authorized_relations: &[&str],
        orders_exec: Vec<Row>,
        orders_seg: Vec<SegmentRow>,
        customers_exec: Vec<Row>,
        customers_seg: Vec<SegmentRow>,
    ) -> ExecutedAntiBundle {
        let (left_rel, right_rel) = match direction {
            JoinDirection::Forward => ("Order", "Customer"),
            JoinDirection::Reverse => ("Customer", "Order"),
        };
        let adm = admit_join_fixture_on_branch(
            &ir,
            left_rel,
            right_rel,
            cut,
            branch_id,
            extra_authorized_relations,
            orders_seg,
            customers_seg,
            JoinMatchCoverageMode::FullRightRelation,
        );
        let mut provider = InMemoryCutProvider::new();
        provider.insert(cut, "Order", orders_exec);
        provider.insert(cut, "Customer", customers_exec);
        let mut scopes: Vec<String> = vec!["Customer".to_owned(), "Order".to_owned()];
        scopes.extend(extra_authorized_relations.iter().map(|s| (*s).to_owned()));
        let exec_ctx = ExecContext::with_scopes(scopes);
        let contracts = CheckedJoinDispatchContracts {
            left_subject: &adm.left_subj,
            right_subject: &adm.right_subj,
            catalog_pair: &adm.pinned,
            join_authorization: &adm.join_auth,
            checked_authorization: &adm.auth,
            trust_snapshot_digest: &adm.trust_digest,
            admission_policy_digest: ADMISSION_POLICY_DIGEST,
            dispatch_time: ts(DISPATCH_TIME),
            cancelled: &exec_ctx.cancelled,
        };
        let outcome = execute_anti_join(
            &AntiJoinDispatchRequest {
                checked: &adm.checked,
                match_witness: &adm.produced.match_witness,
                ir: &ir,
                contracts: &contracts,
                exec_ctx: &exec_ctx,
                budget: AntiJoinBudget::DEFAULT,
            },
            &provider,
        )
        .expect("execute anti join");

        ExecutedAntiBundle {
            checked: adm.checked,
            produced: adm.produced,
            ir,
            exec_ctx,
            outcome,
        }
    }

    fn recompute_decision_digest(receipt: &JoinReceipt) -> String {
        let cov = &receipt.coverage;
        let payload = serde_json::json!({
            "queryIrDigest": receipt.query_ir_digest,
            "status": "established",
            "leftWitnessDigest": cov.left_witness_digest,
            "matchWitnessDigest": cov.match_witness_digest,
            "demandedKeysDigest": cov.demanded_keys_digest,
            "coverageMode": cov.coverage_mode,
            "trustSnapshotDigest": cov.trust_snapshot_digest,
            "admissionPolicyDigest": cov.admission_policy_digest,
        });
        domain_digest_hex(JOIN_DECISION_DOMAIN, &payload).expect("recompute decisionDigest")
    }

    fn resign_receipt(mut receipt: JoinReceipt) -> JoinReceipt {
        receipt.result_digest =
            canonical_join_result_digest_hex(&receipt.rows).expect("recompute result digest");
        receipt.lineage_digest = canonical_join_lineage_digest_hex(
            &receipt.row_lineages,
            &receipt.lineage_refs,
            &receipt.match_evidence,
        )
        .expect("recompute lineage digest");
        receipt.receipt_digest =
            compute_join_receipt_digest_hex(&receipt).expect("recompute receipt digest");
        receipt
    }

    fn permute3<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        assert_eq!(items.len(), 3);
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        orders
            .iter()
            .map(|idx| idx.iter().map(|&i| items[i].clone()).collect())
            .collect()
    }

    mod golden {
        use super::*;

        #[test]
        fn reordering_provider_inputs_leaves_canonical_join_receipt_unchanged() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");

            let cust_exec_perms = permute3(&cust_exec);
            let cust_seg_perms = permute3(&cust_seg);
            let ord_exec_perms = permute3(&ord_exec);
            let ord_seg_perms = permute3(&ord_seg);

            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let mut baseline_left: Option<(JoinReceipt, Vec<u8>)> = None;
            for ci in 0..6 {
                for oi in 0..6 {
                    let b = run_forward_join(
                        left_ir.clone(),
                        CUT_A,
                        ord_exec_perms[oi].clone(),
                        ord_seg_perms[oi].clone(),
                        cust_exec_perms[ci].clone(),
                        cust_seg_perms[ci].clone(),
                    );
                    let receipt = emit_forward_join_receipt(
                        &b.checked,
                        &b.produced.match_witness,
                        &b.ir,
                        &b.exec_ctx,
                        &b.result,
                        default_metadata(),
                    )
                    .expect("emit forward left receipt");
                    verify_join_receipt(&receipt).expect("verify forward left receipt");
                    verify_join_receipt_against_forward_result(
                        &receipt,
                        &b.checked,
                        &b.produced.match_witness,
                        &b.result,
                    )
                    .expect("verify forward left against result");
                    let payload =
                        canonical_join_receipt_payload_bytes(&receipt).expect("canonical payload");
                    if let Some((ref base, ref base_payload)) = baseline_left {
                        assert_eq!(receipt.receipt_digest, base.receipt_digest);
                        assert_eq!(receipt.result_digest, base.result_digest);
                        assert_eq!(receipt.lineage_digest, base.lineage_digest);
                        assert_eq!(&payload, base_payload);
                    } else {
                        baseline_left = Some((receipt, payload));
                    }
                }
            }

            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let mut baseline_anti: Option<(JoinReceipt, Vec<u8>)> = None;
            for ci in 0..6 {
                for oi in 0..6 {
                    let b = run_anti_join(
                        anti_ir.clone(),
                        JoinDirection::Reverse,
                        CUT_A,
                        ord_exec_perms[oi].clone(),
                        ord_seg_perms[oi].clone(),
                        cust_exec_perms[ci].clone(),
                        cust_seg_perms[ci].clone(),
                    );
                    let receipt = emit_anti_join_receipt(
                        &b.checked,
                        &b.produced.match_witness,
                        &b.ir,
                        &b.exec_ctx,
                        &b.outcome,
                        default_metadata(),
                    )
                    .expect("emit reverse anti receipt");
                    verify_join_receipt(&receipt).expect("verify reverse anti receipt");
                    verify_join_receipt_against_anti_outcome(
                        &receipt,
                        &b.checked,
                        &b.produced.match_witness,
                        &b.outcome,
                    )
                    .expect("verify reverse anti against outcome");
                    let payload =
                        canonical_join_receipt_payload_bytes(&receipt).expect("canonical payload");
                    if let Some((ref base, ref base_payload)) = baseline_anti {
                        assert_eq!(receipt.receipt_digest, base.receipt_digest);
                        assert_eq!(receipt.result_digest, base.result_digest);
                        assert_eq!(receipt.lineage_digest, base.lineage_digest);
                        assert_eq!(&payload, base_payload);
                    } else {
                        baseline_anti = Some((receipt, payload));
                    }
                }
            }
        }

        #[test]
        fn changing_evidence_behind_unchanged_price_changes_lineage_commitment() {
            let pair = load_catalog_pair();
            let sum_left_ir = forward_sum_cents_ir(JoinKind::Left, &pair);

            let (cust_exec_a, cust_seg_a) = customer_rows("");
            let (ord_null_exec, ord_null_seg) = order_rows_base("");
            let (ord_absent_exec, ord_absent_seg) = order_rows_absent_buyer_d("");
            let (ord_alt_ev_exec, ord_alt_ev_seg) = order_rows_base(":revised-ev");

            let b_null = run_forward_join(
                sum_left_ir.clone(),
                CUT_A,
                ord_null_exec,
                ord_null_seg,
                cust_exec_a.clone(),
                cust_seg_a.clone(),
            );
            let r_null = emit_forward_join_receipt(
                &b_null.checked,
                &b_null.produced.match_witness,
                &b_null.ir,
                &b_null.exec_ctx,
                &b_null.result,
                default_metadata(),
            )
            .expect("emit null-key sum receipt");

            let b_absent = run_forward_join(
                sum_left_ir.clone(),
                CUT_A,
                ord_absent_exec,
                ord_absent_seg,
                cust_exec_a.clone(),
                cust_seg_a.clone(),
            );
            let r_absent = emit_forward_join_receipt(
                &b_absent.checked,
                &b_absent.produced.match_witness,
                &b_absent.ir,
                &b_absent.exec_ctx,
                &b_absent.result,
                default_metadata(),
            )
            .expect("emit verified-absence sum receipt");

            let b_alt_ev = run_forward_join(
                sum_left_ir,
                CUT_A,
                ord_alt_ev_exec,
                ord_alt_ev_seg,
                cust_exec_a,
                cust_seg_a,
            );
            let r_alt_ev = emit_forward_join_receipt(
                &b_alt_ev.checked,
                &b_alt_ev.produced.match_witness,
                &b_alt_ev.ir,
                &b_alt_ev.exec_ctx,
                &b_alt_ev.result,
                default_metadata(),
            )
            .expect("emit alt-evidence sum receipt");

            let cmp_absence =
                compare_join_receipts(&r_null, &r_absent).expect("compare null vs absent");
            assert_eq!(
                cmp_absence.kind,
                JoinReceiptComparisonKind::EqualValuesDistinctEvidence
            );
            assert!(cmp_absence.result_digests_equal);
            assert!(!cmp_absence.lineage_digests_equal);
            assert!(!cmp_absence.receipt_digests_equal);

            let cmp_ev =
                compare_join_receipts(&r_null, &r_alt_ev).expect("compare original vs alt ev");
            assert_eq!(
                cmp_ev.kind,
                JoinReceiptComparisonKind::EqualValuesDistinctEvidence
            );
            assert!(cmp_ev.result_digests_equal);
            assert!(!cmp_ev.lineage_digests_equal);
            assert!(!cmp_ev.receipt_digests_equal);
        }

        #[test]
        fn varying_invocation_metadata_preserves_canonical_receipt_digest() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");
            let ir = forward_detail_ir(JoinKind::Left, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);

            let r1 = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                metadata("inv-alpha", "plan-1", 5, false),
            )
            .expect("emit r1");
            let r2 = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                metadata("inv-beta", "plan-99", 9999, true),
            )
            .expect("emit r2");

            assert_eq!(r1.result_digest, r2.result_digest);
            assert_eq!(r1.lineage_digest, r2.lineage_digest);
            assert_eq!(r1.receipt_digest, r2.receipt_digest);
            assert_eq!(
                canonical_join_receipt_payload_bytes(&r1).expect("payload 1"),
                canonical_join_receipt_payload_bytes(&r2).expect("payload 2")
            );
            let cmp = compare_join_receipts(&r1, &r2).expect("compare identical");
            assert_eq!(cmp.kind, JoinReceiptComparisonKind::Identical);

            let bytes = encode_join_receipt_json(&r2).expect("encode r2");
            let decoded = verify_join_receipt_json(&bytes).expect("verify r2 json");
            assert_eq!(decoded, r2);
            assert_eq!(decoded.metadata.invocation_id, "inv-beta");
            assert!(decoded.metadata.cache_hit);
        }

        #[test]
        fn branch_free_observed_and_hypothetical_subjects_are_separated() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);

            let observed = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit observed");
            assert_eq!(observed.subject_kind, JoinReceiptSubjectKind::Observed);

            let mut hypothetical = observed.clone();
            let hyp_branch = format!("{JOIN_BRANCH_ID_PREFIX}{SCENARIO_DIGEST_A}");
            hypothetical.ordered_subjects[0].branch_id = hyp_branch.clone();
            hypothetical.ordered_subjects[1].branch_id = hyp_branch;
            hypothetical.subject_kind = JoinReceiptSubjectKind::Hypothetical {
                scenario_id: "scenario:retract-order-2-buyer".to_owned(),
                scenario_digest: SCENARIO_DIGEST_A.to_owned(),
                baseline_receipt_digest: observed.receipt_digest.clone(),
            };
            hypothetical.receipt_digest =
                compute_join_receipt_digest_hex(&hypothetical).expect("seal hypothetical");

            verify_join_receipt(&observed).expect("verify observed");
            verify_join_receipt(&hypothetical).expect("verify hypothetical");
            assert_eq!(observed.result_digest, hypothetical.result_digest);
            assert_eq!(observed.lineage_digest, hypothetical.lineage_digest);
            assert_ne!(observed.receipt_digest, hypothetical.receipt_digest);

            let bytes = encode_join_receipt_json(&hypothetical).expect("encode hypothetical");
            let decoded = verify_join_receipt_json(&bytes).expect("decode+verify hypothetical");
            assert_eq!(decoded, hypothetical);
        }

        #[test]
        fn large_tagged_integers_round_trip_losslessly_in_join_receipts() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");

            let big1 = "9007199254740993";
            let big2 = "123456789012345678901234567890";
            let big3 = "-9007199254740995";

            let ord_exec = vec![
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("1".to_owned())),
                        ("buyer".to_owned(), Value::String("A".to_owned())),
                        ("cents".to_owned(), exact_int_str(big1)),
                    ]),
                    vec!["ev:big:1".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("2".to_owned())),
                        ("buyer".to_owned(), Value::String("A".to_owned())),
                        ("cents".to_owned(), exact_int_str(big2)),
                    ]),
                    vec!["ev:big:2".to_owned()],
                ),
                Row::with_evidence(
                    BTreeMap::from([
                        ("id".to_owned(), Value::String("3".to_owned())),
                        ("buyer".to_owned(), Value::Null),
                        ("cents".to_owned(), exact_int_str(big3)),
                    ]),
                    vec!["ev:big:3".to_owned()],
                ),
            ];
            let ord_seg = vec![
                SegmentRow {
                    values: BTreeMap::from([
                        ("id".to_owned(), CanonicalValue::String("1".to_owned())),
                        ("buyer".to_owned(), CanonicalValue::String("A".to_owned())),
                        ("cents".to_owned(), seg_int_str(big1)),
                    ]),
                },
                SegmentRow {
                    values: BTreeMap::from([
                        ("id".to_owned(), CanonicalValue::String("2".to_owned())),
                        ("buyer".to_owned(), CanonicalValue::String("A".to_owned())),
                        ("cents".to_owned(), seg_int_str(big2)),
                    ]),
                },
                SegmentRow {
                    values: BTreeMap::from([
                        ("id".to_owned(), CanonicalValue::String("3".to_owned())),
                        ("buyer".to_owned(), CanonicalValue::Null),
                        ("cents".to_owned(), seg_int_str(big3)),
                    ]),
                },
            ];

            let ir = forward_detail_ir(JoinKind::Left, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let receipt = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit big-int receipt");

            let encoded = encode_join_receipt_json(&receipt).expect("encode big-int receipt");
            let wire_str = std::str::from_utf8(&encoded).expect("utf-8 json");
            assert!(wire_str.contains(r#"{"$type":"ken.int/v1","value":"9007199254740993"}"#));
            assert!(
                wire_str
                    .contains(r#"{"$type":"ken.int/v1","value":"123456789012345678901234567890"}"#)
            );
            assert!(wire_str.contains(r#"{"$type":"ken.int/v1","value":"-9007199254740995"}"#));

            let decoded = verify_join_receipt_json(&encoded).expect("round-trip verify");
            assert_eq!(decoded, receipt);
            assert_eq!(
                decoded.rows[0].fields.get("cents"),
                Some(&CanonicalValue::ExactInt(ExactInt::parse(big1).unwrap()))
            );
            assert_eq!(
                decoded.rows[1].fields.get("cents"),
                Some(&CanonicalValue::ExactInt(ExactInt::parse(big2).unwrap()))
            );
            assert_eq!(
                decoded.rows[2].fields.get("cents"),
                Some(&CanonicalValue::ExactInt(ExactInt::parse(big3).unwrap()))
            );
        }

        #[test]
        fn g0_canonical_vectors_match_independent_sha256_commitments() {
            // Oracle: independently computed RFC 8785 JCS + SHA-256 vectors in vectors/join_receipt_v1.json
            let doc: JsonValue =
                serde_json::from_str(V06_VECTORS_JSON).expect("valid vectors/join_receipt_v1.json");
            let vectors = doc["vectors"].as_array().expect("vectors array");
            assert!(
                vectors.len() >= 5,
                "expected at least 5 positive G0 vectors"
            );

            for entry in vectors {
                let id = entry["id"].as_str().expect("vector id");
                let input_str = entry["input"].as_str().expect("vector input");
                let expected_canonical = entry["canonical"].as_str().expect("vector canonical");
                let expected_result = entry["resultDigest"].as_str().expect("resultDigest");
                let expected_lineage = entry["lineageDigest"].as_str().expect("lineageDigest");
                let expected_receipt = entry["receiptDigest"].as_str().expect("receiptDigest");

                let receipt = verify_join_receipt_json(input_str.as_bytes())
                    .unwrap_or_else(|err| panic!("vector {id} failed verification: {err}"));
                let canonical_bytes = canonical_join_receipt_payload_bytes(&receipt)
                    .unwrap_or_else(|err| panic!("vector {id} canonical bytes failed: {err}"));
                assert_eq!(
                    std::str::from_utf8(&canonical_bytes).expect("utf-8 canonical"),
                    expected_canonical,
                    "vector {id} canonical JCS bytes drifted"
                );
                assert_eq!(
                    receipt.result_digest, expected_result,
                    "vector {id} resultDigest drifted"
                );
                assert_eq!(
                    receipt.lineage_digest, expected_lineage,
                    "vector {id} lineageDigest drifted"
                );
                assert_eq!(
                    receipt.receipt_digest, expected_receipt,
                    "vector {id} receiptDigest drifted"
                );

                // Re-encoding and re-verifying must be lossless and deterministic.
                let re_encoded = encode_join_receipt_json(&receipt).expect("re-encode");
                let round_tripped = verify_join_receipt_json(&re_encoded).expect("re-verify");
                assert_eq!(round_tripped, receipt, "vector {id} round-trip drifted");
            }

            let rejects = doc["reject_inputs"]
                .as_array()
                .expect("reject_inputs array");
            assert!(
                rejects.len() >= 10,
                "expected at least 10 negative reject_inputs vectors"
            );
            for entry in rejects {
                let id = entry["id"].as_str().expect("reject id");
                let expected_code = entry["expectedErrorCode"]
                    .as_str()
                    .expect("expectedErrorCode");
                let input_str = entry["input"].as_str().expect("reject input");
                let err = verify_join_receipt_json(input_str.as_bytes())
                    .expect_err(&format!("reject vector {id} must fail verification"));
                assert_eq!(
                    err.error_code(),
                    expected_code,
                    "reject vector {id} returned unexpected error {err:?}"
                );
            }
        }

        #[test]
        fn forward_anti_and_grouped_anti_receipts_bind_null_key_and_witnessed_absence() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");

            // Forward Anti over orders (1:A, 2:A, 3:null, 4:D) emits orders 3 (NullJoinKey) & 4 (VerifiedAbsence).
            let fwd_anti_ir = wrap_ir_v2(forward_join_node(JoinKind::Anti), &pair);
            let b_fwd = run_anti_join(
                fwd_anti_ir,
                JoinDirection::Forward,
                CUT_A,
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let r_fwd = emit_anti_join_receipt(
                &b_fwd.checked,
                &b_fwd.produced.match_witness,
                &b_fwd.ir,
                &b_fwd.exec_ctx,
                &b_fwd.outcome,
                default_metadata(),
            )
            .expect("emit forward anti receipt");
            verify_join_receipt_against_anti_outcome(
                &r_fwd,
                &b_fwd.checked,
                &b_fwd.produced.match_witness,
                &b_fwd.outcome,
            )
            .expect("verify forward anti receipt");
            assert_eq!(r_fwd.row_count, 2);
            assert!(matches!(
                r_fwd.row_lineages[0].contributors[0].evidence,
                JoinReceiptEvidenceState::NullJoinKey { .. }
            ));
            assert!(matches!(
                r_fwd.row_lineages[1].contributors[0].evidence,
                JoinReceiptEvidenceState::VerifiedAbsence { .. }
            ));
            for rl in &r_fwd.row_lineages {
                for c in &rl.contributors {
                    assert!(
                        c.right_evidence_refs.is_empty(),
                        "anti-join receipt must never expose right_evidence_refs"
                    );
                }
            }

            // Grouped Forward Anti summing unmatched order cents (300 + 400 = 700).
            let grouped_anti_ir = forward_sum_cents_ir(JoinKind::Anti, &pair);
            let b_grp = run_anti_join(
                grouped_anti_ir,
                JoinDirection::Forward,
                CUT_A,
                ord_exec,
                ord_seg,
                cust_exec,
                cust_seg,
            );
            let r_grp = emit_anti_join_receipt(
                &b_grp.checked,
                &b_grp.produced.match_witness,
                &b_grp.ir,
                &b_grp.exec_ctx,
                &b_grp.outcome,
                default_metadata(),
            )
            .expect("emit grouped anti receipt");
            verify_join_receipt_against_anti_outcome(
                &r_grp,
                &b_grp.checked,
                &b_grp.produced.match_witness,
                &b_grp.outcome,
            )
            .expect("verify grouped anti receipt");
            assert_eq!(r_grp.row_count, 1);
            assert!(r_grp.row_lineages[0].grouped);
            assert_eq!(r_grp.row_lineages[0].contributors.len(), 2);
            assert_eq!(r_grp.rows[0].fields.get("total_cents"), Some(&seg_int(700)));
        }

        #[test]
        fn key_scoped_and_empty_left_coverage_modes_emit_and_verify_cleanly() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);

            let b_scoped = run_forward_join_with_mode(
                left_ir.clone(),
                CUT_A,
                ord_exec,
                ord_seg,
                cust_exec.clone(),
                cust_seg.clone(),
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let r_scoped = emit_forward_join_receipt(
                &b_scoped.checked,
                &b_scoped.produced.match_witness,
                &b_scoped.ir,
                &b_scoped.exec_ctx,
                &b_scoped.result,
                default_metadata(),
            )
            .expect("emit key-scoped receipt");
            assert_eq!(
                r_scoped.coverage.coverage_mode,
                JoinMatchCoverageMode::KeyScopedMultiplicities
            );
            assert!(r_scoped.match_evidence.right_full_content_digest.is_none());
            verify_join_receipt_against_forward_result(
                &r_scoped,
                &b_scoped.checked,
                &b_scoped.produced.match_witness,
                &b_scoped.result,
            )
            .expect("verify key-scoped receipt");

            let b_empty = run_forward_join_with_mode(
                left_ir,
                CUT_A,
                Vec::new(),
                Vec::new(),
                cust_exec,
                cust_seg,
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let r_empty = emit_forward_join_receipt(
                &b_empty.checked,
                &b_empty.produced.match_witness,
                &b_empty.ir,
                &b_empty.exec_ctx,
                &b_empty.result,
                default_metadata(),
            )
            .expect("emit empty-left receipt");
            assert_eq!(
                r_empty.coverage.coverage_mode,
                JoinMatchCoverageMode::EmptyLeftNoScan
            );
            assert_eq!(r_empty.row_count, 0);
            assert_eq!(r_empty.match_evidence.key_multiplicities, Vec::new());
            verify_join_receipt_against_forward_result(
                &r_empty,
                &b_empty.checked,
                &b_empty.produced.match_witness,
                &b_empty.result,
            )
            .expect("verify empty-left receipt");
        }

        #[test]
        fn legacy_v1_derivation_receipt_remains_intact() {
            let mut provider = InMemoryCutProvider::new();
            provider.insert(
                CUT_A,
                "Order",
                vec![Row::with_evidence(
                    BTreeMap::from([("id".to_owned(), Value::String("1".to_owned()))]),
                    vec!["ev:order:1".to_owned()],
                )],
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
                query_ir_digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
                cut_digest: CUT_A.to_owned(),
                catalog_digest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_owned(),
                obligations: Vec::new(),
            };
            let ctx = ExecContext::with_scopes(["Order"]);
            let rows = execute_linear(&plan, &ir, &provider, &ctx).expect("v1 execute");
            let v1_receipt =
                emit_derivation_receipt(&plan, &ir, &ctx, &rows, default_metadata()).expect("v1");
            assert_eq!(v1_receipt.version, DERIVATION_RECEIPT_VERSION);
            verify_derivation_receipt(&v1_receipt, &rows).expect("v1 receipt still verifies");
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn presenting_v1_receipt_for_v2_fails_verification() {
            let mut provider = InMemoryCutProvider::new();
            provider.insert(
                CUT_A,
                "Order",
                vec![Row::with_evidence(
                    BTreeMap::from([("id".to_owned(), Value::String("1".to_owned()))]),
                    vec!["ev:order:1".to_owned()],
                )],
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
                query_ir_digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
                cut_digest: CUT_A.to_owned(),
                catalog_digest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_owned(),
                obligations: Vec::new(),
            };
            let ctx = ExecContext::with_scopes(["Order"]);
            let rows = execute_linear(&plan, &ir, &provider, &ctx).expect("v1 execute");
            let v1_receipt =
                emit_derivation_receipt(&plan, &ir, &ctx, &rows, default_metadata()).expect("v1");
            let v1_json = serde_json::to_vec(&v1_receipt).expect("serialize v1 receipt");

            let err = decode_join_receipt_json(&v1_json)
                .expect_err("v1 receipt must be rejected by v2 decoder");
            assert_eq!(
                err,
                JoinReceiptError::UnsupportedVersion {
                    found: DERIVATION_RECEIPT_VERSION.to_owned(),
                    expected: JOIN_RECEIPT_VERSION,
                }
            );
            let err2 = verify_join_receipt_json(&v1_json)
                .expect_err("v1 receipt must be rejected by v2 verifier");
            assert_eq!(err2.error_code(), "UNSUPPORTED_VERSION");
        }

        #[test]
        fn substituting_different_key_witness_fails_verification() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);

            let b_cut_a = run_forward_join(
                left_ir.clone(),
                CUT_A,
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let b_cut_b = run_forward_join(left_ir, CUT_B, ord_exec, ord_seg, cust_exec, cust_seg);

            let receipt_a = emit_forward_join_receipt(
                &b_cut_a.checked,
                &b_cut_a.produced.match_witness,
                &b_cut_a.ir,
                &b_cut_a.exec_ctx,
                &b_cut_a.result,
                default_metadata(),
            )
            .expect("emit receipt A");

            let err = verify_join_receipt_against_match_witness(
                &receipt_a,
                &b_cut_b.produced.match_witness,
            )
            .expect_err("different witness must fail verification");
            assert_eq!(err.error_code(), "EVIDENCE_MISMATCH");

            let mut swapped_digest = receipt_a.clone();
            if let JoinReceiptEvidenceState::VerifiedAbsence {
                match_witness_digest,
                ..
            } = &mut swapped_digest.row_lineages[3].contributors[0].evidence
            {
                *match_witness_digest = b_cut_b.checked.match_witness_digest().to_owned();
            } else {
                panic!("expected VerifiedAbsence on order 4");
            }
            let swapped_signed = resign_receipt(swapped_digest);
            let err = verify_join_receipt(&swapped_signed)
                .expect_err("row pointing to different witness digest must fail");
            assert_eq!(err.error_code(), "EVIDENCE_MISMATCH");

            let mut swapped_key = receipt_a.clone();
            if let JoinReceiptEvidenceState::VerifiedAbsence { demanded_key, .. } =
                &mut swapped_key.row_lineages[3].contributors[0].evidence
            {
                *demanded_key =
                    JoinKeyTuple::new(vec![JoinKeyScalar::string("A").unwrap()]).expect("key A");
            }
            let swapped_key_signed = resign_receipt(swapped_key);
            let err = verify_join_receipt(&swapped_key_signed)
                .expect_err("VerifiedAbsence citing a matched key must fail");
            assert_eq!(err.error_code(), "EVIDENCE_MISMATCH");

            let mut unknown_key = receipt_a;
            if let JoinReceiptEvidenceState::VerifiedAbsence { demanded_key, .. } =
                &mut unknown_key.row_lineages[3].contributors[0].evidence
            {
                *demanded_key =
                    JoinKeyTuple::new(vec![JoinKeyScalar::string("Z").unwrap()]).expect("key Z");
            }
            let unknown_key_signed = resign_receipt(unknown_key);
            let err = verify_join_receipt(&unknown_key_signed)
                .expect_err("VerifiedAbsence citing unwitnessed key Z must fail");
            assert_eq!(err.error_code(), "EVIDENCE_MISMATCH");
        }

        #[test]
        fn replacing_absence_with_null_key_reason_fails_verification() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let b = run_anti_join(
                anti_ir,
                JoinDirection::Reverse,
                CUT_A,
                ord_exec,
                ord_seg,
                cust_exec,
                cust_seg,
            );
            let receipt = emit_anti_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.outcome,
                default_metadata(),
            )
            .expect("emit reverse anti receipt");

            let mut in_place = receipt.clone();
            in_place.row_lineages[0].contributors[0].evidence =
                JoinReceiptEvidenceState::NullJoinKey {
                    null_key_fields: vec!["id".to_owned()],
                };
            let err = verify_join_receipt(&in_place)
                .expect_err("in-place absence->null_key replacement must fail");
            assert_eq!(err.error_code(), "DIGEST_MISMATCH");

            let forged_null = resign_receipt(in_place);
            let err = verify_join_receipt_against_anti_outcome(
                &forged_null,
                &b.checked,
                &b.produced.match_witness,
                &b.outcome,
            )
            .expect_err("forged absence->null_key replacement must fail against outcome");
            assert_eq!(err.error_code(), "EVIDENCE_MISMATCH");

            let mut non_key_null = receipt;
            non_key_null.row_lineages[0].contributors[0].evidence =
                JoinReceiptEvidenceState::NullJoinKey {
                    null_key_fields: vec!["region".to_owned()],
                };
            let non_key_forged = resign_receipt(non_key_null);
            let err = verify_join_receipt(&non_key_forged)
                .expect_err("NullJoinKey referencing non-key field must fail self-verification");
            assert_eq!(err.error_code(), "STRUCTURAL_VIOLATION");
        }

        fn assert_forged_header_and_profile_rejections(base: &JoinReceipt) {
            let mut r = base.clone();
            r.query_ir_digest = r.query_ir_digest.to_uppercase();
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            "deadbeef".clone_into(&mut r.base_catalog_digest);
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.authorized_scope = vec!["Order".to_owned(), "Customer".to_owned()];
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.authorized_scope = vec![
                "Customer".to_owned(),
                "Customer".to_owned(),
                "Order".to_owned(),
            ];
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            "   ".clone_into(&mut r.audience);
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());
            let mut r = base.clone();
            "pur\0chase".clone_into(&mut r.relationship);
            assert!(
                compute_join_receipt_digest_hex(&r).is_err(),
                "NUL character must be rejected by canonical codec"
            );
            assert!(
                verify_join_receipt(&r).is_err(),
                "NUL character must be rejected by verify_join_receipt"
            );

            let mut r = base.clone();
            "ieee754.loose/v1".clone_into(&mut r.numeric_profile_id);
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            "9999999999999999999999999999999999999999999999999999999999999999"
                .clone_into(&mut r.numeric_profile_digest);
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            DEFAULT_EXECUTION_PROFILE.clone_into(&mut r.execution_profile);
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.direction = JoinDirection::Reverse;
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            CUT_B.clone_into(&mut r.ordered_subjects[1].native_cut_digest);
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.subject_kind = JoinReceiptSubjectKind::Hypothetical {
                scenario_id: "s1".to_owned(),
                scenario_digest: "not-hex".to_owned(),
                baseline_receipt_digest: base.receipt_digest.clone(),
            };
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());
        }

        fn assert_forged_evidence_and_codec_rejections(base: &JoinReceipt) {
            let mut r = base.clone();
            r.coverage.obligations[0].status = JoinReceiptObligationStatus::RequiresEvidence;
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.match_evidence.key_multiplicities[0].right_match_count = 2;
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            let zero_entry = r
                .match_evidence
                .key_multiplicities
                .iter_mut()
                .find(|m| m.right_match_count == 0)
                .expect("zero-match key D");
            "7777777777777777777777777777777777777777777777777777777777777777"
                .clone_into(&mut zero_entry.right_bag_digest);
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.join_kind = JoinKind::Inner;
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.join_kind = JoinKind::Anti;
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.match_evidence.key_multiplicities.reverse();
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let dup_json = br#"{"version":"ken.join-receipt/v1","version":"ken.join-receipt/v1"}"#;
            assert!(decode_join_receipt_json(dup_json).is_err());

            let encoded = encode_join_receipt_json(base).expect("encode base");
            let mut raw_val: JsonValue = serde_json::from_slice(&encoded).expect("parse");
            raw_val["subjectKind"]["scenarioDigest"] =
                JsonValue::String(SCENARIO_DIGEST_A.to_owned());
            let bad_observed_bytes = serde_json::to_vec(&raw_val).expect("serialize bad observed");
            assert!(decode_join_receipt_json(&bad_observed_bytes).is_err());

            let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[]).unwrap();

            let mut r = base.clone();
            let matched_entry = r
                .match_evidence
                .key_multiplicities
                .iter_mut()
                .find(|m| m.right_match_count > 0)
                .expect("matched key A");
            empty_bag_digest.clone_into(&mut matched_entry.right_bag_digest);
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            let dup_grain = r.row_lineages[0].contributors[0].left_grain.clone();
            r.row_lineages[1].contributors[0].left_grain = dup_grain;
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());

            let mut r = base.clone();
            r.match_evidence
                .key_multiplicities
                .push(JoinKeyMultiplicity {
                    key: JoinKeyTuple::new(vec![JoinKeyScalar::string("Z").unwrap()]).unwrap(),
                    right_match_count: 0,
                    right_bag_digest: empty_bag_digest,
                });
            r.match_evidence
                .key_multiplicities
                .sort_by(|a, b| a.key.cmp(&b.key));
            assert!(verify_join_receipt(&resign_receipt(r)).is_err());
        }

        #[test]
        fn forged_self_signed_receipts_fail_closed_on_all_structural_invariants() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let b = run_forward_join(left_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base left receipt");

            assert_forged_header_and_profile_rejections(&base);
            assert_forged_evidence_and_codec_rejections(&base);
        }

        type ReceiptMutation = (&'static str, Box<dyn Fn(&mut JoinReceipt)>);

        fn build_header_mutations() -> Vec<ReceiptMutation> {
            vec![
                (
                    "queryIrDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.query_ir_digest)),
                ),
                (
                    "orderedSubjects.left.nativeCutDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.ordered_subjects[0].native_cut_digest)),
                ),
                (
                    "orderedSubjects.right.branchId",
                    Box::new(|r| "branch:other".clone_into(&mut r.ordered_subjects[1].branch_id)),
                ),
                (
                    "baseCatalogDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.base_catalog_digest)),
                ),
                (
                    "evidenceCatalogDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.evidence_catalog_digest)),
                ),
                (
                    "numericProfileId",
                    Box::new(|r| "ken.binary64.finite/v1".clone_into(&mut r.numeric_profile_id)),
                ),
                (
                    "executionProfile",
                    Box::new(|r| "ken.exec/v3".clone_into(&mut r.execution_profile)),
                ),
                (
                    "relationship",
                    Box::new(|r| "other_link".clone_into(&mut r.relationship)),
                ),
                ("joinKind", Box::new(|r| r.join_kind = JoinKind::Inner)),
                (
                    "direction",
                    Box::new(|r| r.direction = JoinDirection::Reverse),
                ),
                (
                    "audience",
                    Box::new(|r| "audience:other".clone_into(&mut r.audience)),
                ),
                (
                    "populationScope",
                    Box::new(|r| "storeB".clone_into(&mut r.population_scope)),
                ),
                (
                    "scopeDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.scope_digest)),
                ),
                (
                    "authorizedScope",
                    Box::new(|r| r.authorized_scope.push("ZExtra".to_owned())),
                ),
            ]
        }

        fn build_coverage_and_lineage_mutations() -> Vec<ReceiptMutation> {
            vec![
                (
                    "coverage.contextBindingDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.context_binding_digest)),
                ),
                (
                    "coverage.decisionDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.decision_digest)),
                ),
                (
                    "coverage.leftWitnessDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.left_witness_digest)),
                ),
                (
                    "coverage.matchWitnessDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.match_witness_digest)),
                ),
                (
                    "coverage.trustSnapshotDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.trust_snapshot_digest)),
                ),
                (
                    "coverage.admissionPolicyDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.admission_policy_digest)),
                ),
                (
                    "coverage.leftPredicatesDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.left_predicates_digest)),
                ),
                (
                    "coverage.rightPredicatesDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.right_predicates_digest)),
                ),
                (
                    "coverage.demandedKeysDigest",
                    Box::new(|r| CUT_B.clone_into(&mut r.coverage.demanded_keys_digest)),
                ),
                (
                    "coverage.coverageMode",
                    Box::new(|r| {
                        r.coverage.coverage_mode = JoinMatchCoverageMode::KeyScopedMultiplicities;
                    }),
                ),
                (
                    "coverage.leftFilteredRowCount",
                    Box::new(|r| r.coverage.left_filtered_row_count += 1),
                ),
                (
                    "matchEvidence.witnessId",
                    Box::new(|r| r.match_evidence.witness_id.push_str("-alt")),
                ),
                (
                    "matchEvidence.leftInputContentDigest",
                    Box::new(|r| {
                        CUT_B.clone_into(&mut r.match_evidence.left_input_content_digest);
                    }),
                ),
                (
                    "rows[0].fields.cents",
                    Box::new(|r| {
                        r.rows[0].fields.insert("cents".to_owned(), seg_int(999));
                    }),
                ),
                (
                    "rowLineages[0].contributors[0].leftGrain",
                    Box::new(|r| {
                        r.row_lineages[0].contributors[0].left_grain = GrainKey {
                            fields: vec!["id".to_owned()],
                            values: vec![GrainScalar::String("999".to_owned())],
                        };
                    }),
                ),
                (
                    "rowLineages[0].contributors[0].rightEvidenceRefs",
                    Box::new(|r| {
                        r.row_lineages[0].contributors[0].right_evidence_refs =
                            vec!["ev:customer:A:alt".to_owned()];
                    }),
                ),
                (
                    "rowLineages[3].contributors[0].evidence",
                    Box::new(|r| {
                        r.row_lineages[3].contributors[0].evidence =
                            JoinReceiptEvidenceState::NullJoinKey {
                                null_key_fields: vec!["buyer".to_owned()],
                            };
                    }),
                ),
                (
                    "subjectKind",
                    Box::new(|r| {
                        r.subject_kind = JoinReceiptSubjectKind::Hypothetical {
                            scenario_id: "scenario:1".to_owned(),
                            scenario_digest: SCENARIO_DIGEST_A.to_owned(),
                            baseline_receipt_digest: CUT_B.to_owned(),
                        };
                    }),
                ),
            ]
        }

        #[test]
        fn semantic_binding_mutations_change_digest_and_fail_verification() {
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let b = run_forward_join(left_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base");

            let mut mutations = build_header_mutations();
            mutations.extend(build_coverage_and_lineage_mutations());

            let fixture_doc: JsonValue =
                serde_json::from_str(V06_FIXTURE_JSON).expect("valid j05_v06 fixture JSON");
            let expected_bindings: Vec<&str> = fixture_doc["bindingMutationTable"]
                .as_array()
                .expect("bindingMutationTable array")
                .iter()
                .map(|row| row["binding"].as_str().expect("binding name"))
                .collect();
            let actual_bindings: Vec<&str> = mutations.iter().map(|(name, _)| *name).collect();
            assert_eq!(
                actual_bindings, expected_bindings,
                "fixture bindingMutationTable must stay 1:1 with tested mutations"
            );

            for (name, mutate) in mutations {
                let mut mutated = base.clone();
                mutate(&mut mutated);
                assert!(
                    verify_join_receipt(&mutated).is_err(),
                    "mutating {name} must fail verify_join_receipt"
                );
                let mutated_digest = compute_join_receipt_digest_hex(&mutated)
                    .expect("compute digest for mutated receipt");
                assert_ne!(
                    mutated_digest, base.receipt_digest,
                    "mutating {name} must alter receipt_digest"
                );
            }
        }

        #[test]
        fn bare_result_digest_omits_absence_basis_while_join_receipt_binds_it() {
            // Known failure mode from #125: a bare row digest can omit the basis of an absence claim.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_null_exec, ord_null_seg) = order_rows_base("");
            let (ord_absent_exec, ord_absent_seg) = order_rows_absent_buyer_d("");
            let sum_ir = forward_sum_cents_ir(JoinKind::Left, &pair);

            let b_null = run_forward_join(
                sum_ir.clone(),
                CUT_A,
                ord_null_exec,
                ord_null_seg,
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let b_absent = run_forward_join(
                sum_ir,
                CUT_A,
                ord_absent_exec,
                ord_absent_seg,
                cust_exec,
                cust_seg,
            );
            let r_null = emit_forward_join_receipt(
                &b_null.checked,
                &b_null.produced.match_witness,
                &b_null.ir,
                &b_null.exec_ctx,
                &b_null.result,
                default_metadata(),
            )
            .expect("emit null receipt");
            let r_absent = emit_forward_join_receipt(
                &b_absent.checked,
                &b_absent.produced.match_witness,
                &b_absent.ir,
                &b_absent.exec_ctx,
                &b_absent.result,
                default_metadata(),
            )
            .expect("emit absent receipt");

            // Bare result digests are identical (both sum to 600), hiding the difference between
            // NullJoinKey and VerifiedAbsence!
            assert_eq!(
                canonical_join_result_digest_hex(&r_null.rows).expect("bare null result"),
                canonical_join_result_digest_hex(&r_absent.rows).expect("bare absent result"),
            );
            assert_eq!(r_null.result_digest, r_absent.result_digest);

            // Full join receipt distinguishes them via lineageDigest and receiptDigest.
            assert_ne!(r_null.lineage_digest, r_absent.lineage_digest);
            assert_ne!(r_null.receipt_digest, r_absent.receipt_digest);
            let cmp = compare_join_receipts(&r_null, &r_absent).expect("compare");
            assert_eq!(
                cmp.kind,
                JoinReceiptComparisonKind::EqualValuesDistinctEvidence
            );
        }

        #[test]
        fn match_witness_non_verified_check_result_fails_verification() {
            // H-5: verify_join_receipt_against_match_witness must reject Failed and Indeterminate witnesses.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let b = run_forward_join(left_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base left receipt");

            for bad_status in [
                WitnessCheckResult::Failed,
                WitnessCheckResult::Indeterminate,
            ] {
                let mut bad_witness = b.produced.match_witness.clone();
                bad_witness.check_result = bad_status;
                bad_witness.witness_digest = None;
                let bad_digest =
                    join_match_witness_digest_hex(&bad_witness, &JoinCoverageBudget::DEFAULT)
                        .expect("digest bad witness");
                bad_witness.witness_digest = Some(bad_digest.clone());

                let mut forged = base.clone();
                forged.coverage.match_witness_digest = bad_digest.clone();
                forged.coverage.decision_digest = recompute_decision_digest(&forged);
                for obl in &mut forged.coverage.obligations {
                    if obl.kind == JoinObligationKind::AlignedMatchCoverage {
                        obl.accepted_witness_digests = vec![bad_digest.clone()];
                    }
                }
                for rl in &mut forged.row_lineages {
                    for contrib in &mut rl.contributors {
                        if let JoinReceiptEvidenceState::VerifiedAbsence {
                            match_witness_digest,
                            ..
                        } = &mut contrib.evidence
                        {
                            *match_witness_digest = bad_digest.clone();
                        }
                    }
                }
                let forged = resign_receipt(forged);

                let err = verify_join_receipt_against_match_witness(&forged, &bad_witness)
                    .expect_err("non-Verified match witness must be rejected");
                assert!(
                    matches!(
                        &err,
                        JoinReceiptError::EvidenceMismatch { field, .. }
                            if field == "matchWitness.checkResult"
                    ),
                    "expected EvidenceMismatch on matchWitness.checkResult for {bad_status:?}, got {err:?}"
                );
            }
        }

        #[test]
        fn forged_receipt_rejects_demanded_keys_exceeding_left_filtered_row_count() {
            // H-6.1a: |K| <= |L| (keyMultiplicities.len() <= leftFilteredRowCount).
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let b = run_forward_join(left_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base left receipt");

            let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[]).unwrap();
            let mut forged = base;
            // Base has left_filtered_row_count == 4 and 2 demanded keys ("A", "D").
            // Add 3 extra zero-match keys so |K| == 5 > 4 == |L|, and rebuild demandedKeysDigest.
            for extra in ["X1", "X2", "X3"] {
                forged
                    .match_evidence
                    .key_multiplicities
                    .push(JoinKeyMultiplicity {
                        key: JoinKeyTuple::new(vec![JoinKeyScalar::string(extra).unwrap()])
                            .unwrap(),
                        right_match_count: 0,
                        right_bag_digest: empty_bag_digest.clone(),
                    });
            }
            forged
                .match_evidence
                .key_multiplicities
                .sort_by(|a, b| a.key.cmp(&b.key));
            let keys: Vec<JoinKeyTuple> = forged
                .match_evidence
                .key_multiplicities
                .iter()
                .map(|m| m.key.clone())
                .collect();
            forged.coverage.demanded_keys_digest = compute_demanded_keys_digest(
                &forged.ordered_subjects[0].relation,
                &forged.ordered_subjects[1].relation,
                &forged.coverage.key_domains,
                &forged.coverage.left_predicates_digest,
                &keys,
            )
            .expect("rebuild demanded keys digest");
            forged.coverage.decision_digest = recompute_decision_digest(&forged);
            let forged = resign_receipt(forged);

            let err = verify_join_receipt(&forged)
                .expect_err("forged receipt with |K| > |L| must fail verification");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. }
                        if field == "matchEvidence.keyMultiplicities"
                ),
                "expected EvidenceMismatch on matchEvidence.keyMultiplicities, got {err:?}"
            );
        }

        #[test]
        fn forged_receipt_rejects_right_match_sum_exceeding_right_total_row_count() {
            // H-6.1b: in FullRightRelation mode, sum(rightMatchCount) <= rightTotalRowCount.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let b = run_anti_join(
                anti_ir,
                JoinDirection::Reverse,
                CUT_A,
                ord_exec,
                ord_seg,
                cust_exec,
                cust_seg,
            );
            let base = emit_anti_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.outcome,
                default_metadata(),
            )
            .expect("emit reverse anti receipt");

            // Reverse anti join has key "A" with right_match_count == 2 and right_total_row_count == 3.
            // Forge right_total_row_count = 1 (< 2) while keeping non-empty right_full_content_digest.
            let mut forged = base;
            forged.match_evidence.right_total_row_count = Some(1);
            let forged = resign_receipt(forged);

            let err = verify_join_receipt(&forged)
                .expect_err("sum(rightMatchCount) > rightTotalRowCount must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. }
                        if field == "matchEvidence.rightTotalRowCount"
                ),
                "expected EvidenceMismatch on matchEvidence.rightTotalRowCount, got {err:?}"
            );
        }

        #[test]
        fn forged_receipt_rejects_full_right_empty_bag_digest_contradiction() {
            // H-6.1c: in FullRightRelation mode, (rightTotalRowCount == 0) == (rightFullContentDigest == empty_bag_digest).
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let b = run_anti_join(
                anti_ir,
                JoinDirection::Reverse,
                CUT_A,
                ord_exec,
                ord_seg,
                cust_exec,
                cust_seg,
            );
            let base = emit_anti_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.outcome,
                default_metadata(),
            )
            .expect("emit reverse anti receipt");
            let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[]).unwrap();

            // Case 1: rightTotalRowCount > 0 with empty_bag_digest.
            let mut non_zero_with_empty = base.clone();
            non_zero_with_empty.match_evidence.right_full_content_digest =
                Some(empty_bag_digest.clone());
            let non_zero_with_empty = resign_receipt(non_zero_with_empty);
            let err = verify_join_receipt(&non_zero_with_empty)
                .expect_err("non-zero rightTotalRowCount with empty-bag digest must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. }
                        if field == "matchEvidence.rightFullContentDigest"
                ),
                "expected EvidenceMismatch on matchEvidence.rightFullContentDigest, got {err:?}"
            );

            // Case 2: rightTotalRowCount == 0 with non-empty digest (and all rightMatchCount == 0).
            let mut zero_with_non_empty = base;
            for entry in &mut zero_with_non_empty.match_evidence.key_multiplicities {
                entry.right_match_count = 0;
                entry.right_bag_digest = empty_bag_digest.clone();
            }
            zero_with_non_empty.match_evidence.right_total_row_count = Some(0);
            let zero_with_non_empty = resign_receipt(zero_with_non_empty);
            let err = verify_join_receipt(&zero_with_non_empty)
                .expect_err("zero rightTotalRowCount with non-empty digest must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. }
                        if field == "matchEvidence.rightFullContentDigest"
                ),
                "expected EvidenceMismatch on matchEvidence.rightFullContentDigest, got {err:?}"
            );
        }

        #[test]
        fn forged_receipt_rejects_matched_contributor_when_match_evidence_has_no_positive_matches()
        {
            // H-6.2: Matched contributor must be rejected if no key_multiplicities entry has right_match_count > 0.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit inner receipt");
            let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[]).unwrap();

            let mut forged = base;
            for entry in &mut forged.match_evidence.key_multiplicities {
                entry.right_match_count = 0;
                entry.right_bag_digest = empty_bag_digest.clone();
            }
            let forged = resign_receipt(forged);

            let err = verify_join_receipt(&forged)
                .expect_err("Matched contributor with zero positive match counts must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. }
                        if field == "rowLineages[0].contributors[0].evidence"
                ),
                "expected EvidenceMismatch on rowLineages[0].contributors[0].evidence, got {err:?}"
            );
        }

        #[test]
        fn forged_receipt_rejects_mixed_grouped_flags_across_row_lineages() {
            // H-6.3a: all rowLineages must share a uniform grouped flag.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit inner receipt");
            assert!(base.row_lineages.len() >= 2);

            let mut forged = base;
            forged.row_lineages[1].grouped = true;
            let forged = resign_receipt(forged);

            let err = verify_join_receipt(&forged)
                .expect_err("mixed grouped: false and grouped: true rowLineages must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "rowLineages"
                ),
                "expected StructuralViolation on rowLineages, got {err:?}"
            );
        }

        #[test]
        fn forged_receipt_rejects_multiple_row_lineages_when_left_is_empty() {
            // H-6.3b: when leftFilteredRowCount == 0 (or EmptyLeftNoScan), rowLineages.len() <= 1.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let b_empty = run_forward_join_with_mode(
                left_ir,
                CUT_A,
                Vec::new(),
                Vec::new(),
                cust_exec,
                cust_seg,
                JoinMatchCoverageMode::EmptyLeftNoScan,
            );
            let base = emit_forward_join_receipt(
                &b_empty.checked,
                &b_empty.produced.match_witness,
                &b_empty.ir,
                &b_empty.exec_ctx,
                &b_empty.result,
                default_metadata(),
            )
            .expect("emit empty-left receipt");

            // One grouped empty row is permitted (e.g., global COUNT/SUM over empty left).
            let mut one_grouped = base.clone();
            one_grouped.rows = vec![JoinReceiptOutputRow {
                fields: BTreeMap::from([("total_cents".to_owned(), seg_int(0))]),
            }];
            one_grouped.row_lineages = vec![JoinReceiptRowLineage {
                grouped: true,
                contributors: Vec::new(),
                evidence_refs: Vec::new(),
            }];
            one_grouped.row_count = 1;
            let one_grouped = resign_receipt(one_grouped);
            verify_join_receipt(&one_grouped)
                .expect("single empty grouped aggregate row must remain valid");

            // Two grouped empty rows must fail closed.
            let mut two_grouped = base;
            two_grouped.rows = vec![
                JoinReceiptOutputRow {
                    fields: BTreeMap::from([("total_cents".to_owned(), seg_int(0))]),
                },
                JoinReceiptOutputRow {
                    fields: BTreeMap::from([("total_cents".to_owned(), seg_int(0))]),
                },
            ];
            two_grouped.row_lineages = vec![
                JoinReceiptRowLineage {
                    grouped: true,
                    contributors: Vec::new(),
                    evidence_refs: Vec::new(),
                },
                JoinReceiptRowLineage {
                    grouped: true,
                    contributors: Vec::new(),
                    evidence_refs: Vec::new(),
                },
            ];
            two_grouped.row_count = 2;
            let two_grouped = resign_receipt(two_grouped);

            let err = verify_join_receipt(&two_grouped)
                .expect_err("empty-left receipt with >1 rowLineages must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. }
                        if field == "rowLineages"
                ),
                "expected EvidenceMismatch on rowLineages, got {err:?}"
            );
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn hypothetical_receipt_rejected_by_observed_forward_and_anti_verifiers() {
            // H-7: verify_join_receipt_against_forward_result and _anti_outcome must require Observed.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let hyp_branch = format!("{JOIN_BRANCH_ID_PREFIX}{SCENARIO_DIGEST_A}");

            let fwd_ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b_fwd = run_forward_join(
                fwd_ir.clone(),
                CUT_A,
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let fwd_obs = emit_forward_join_receipt(
                &b_fwd.checked,
                &b_fwd.produced.match_witness,
                &b_fwd.ir,
                &b_fwd.exec_ctx,
                &b_fwd.result,
                default_metadata(),
            )
            .expect("emit observed forward receipt");
            let b_fwd_hyp = run_forward_join_on_branch(
                fwd_ir,
                CUT_A,
                &hyp_branch,
                &[],
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let fwd_hyp = emit_hypothetical_forward_join_receipt(
                &b_fwd_hyp.checked,
                &b_fwd_hyp.produced.match_witness,
                &b_fwd_hyp.ir,
                &b_fwd_hyp.exec_ctx,
                &b_fwd_hyp.result,
                HypotheticalJoinReceiptBinding {
                    scenario_id: "scenario:h7-forward",
                    scenario_digest: SCENARIO_DIGEST_A,
                    baseline_receipt: &fwd_obs,
                },
                default_metadata(),
            )
            .expect("emit hypothetical forward receipt");
            verify_join_receipt(&fwd_hyp).expect("self-consistent hypothetical receipt is valid");

            let err = verify_join_receipt_against_forward_result(
                &fwd_hyp,
                &b_fwd_hyp.checked,
                &b_fwd_hyp.produced.match_witness,
                &b_fwd_hyp.result,
            )
            .expect_err("Hypothetical receipt must fail observed forward verifier");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. }
                        if field == "subjectKind"
                ),
                "expected EvidenceMismatch on subjectKind, got {err:?}"
            );

            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let b_anti = run_anti_join(
                anti_ir.clone(),
                JoinDirection::Reverse,
                CUT_A,
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let anti_obs = emit_anti_join_receipt(
                &b_anti.checked,
                &b_anti.produced.match_witness,
                &b_anti.ir,
                &b_anti.exec_ctx,
                &b_anti.outcome,
                default_metadata(),
            )
            .expect("emit observed anti receipt");
            let b_anti_hyp = run_anti_join_on_branch(
                anti_ir,
                JoinDirection::Reverse,
                CUT_A,
                &hyp_branch,
                &[],
                ord_exec,
                ord_seg,
                cust_exec,
                cust_seg,
            );
            let anti_hyp = emit_hypothetical_anti_join_receipt(
                &b_anti_hyp.checked,
                &b_anti_hyp.produced.match_witness,
                &b_anti_hyp.ir,
                &b_anti_hyp.exec_ctx,
                &b_anti_hyp.outcome,
                HypotheticalJoinReceiptBinding {
                    scenario_id: "scenario:h7-anti",
                    scenario_digest: SCENARIO_DIGEST_A,
                    baseline_receipt: &anti_obs,
                },
                default_metadata(),
            )
            .expect("emit hypothetical anti receipt");
            verify_join_receipt(&anti_hyp)
                .expect("self-consistent hypothetical anti receipt is valid");

            let err = verify_join_receipt_against_anti_outcome(
                &anti_hyp,
                &b_anti_hyp.checked,
                &b_anti_hyp.produced.match_witness,
                &b_anti_hyp.outcome,
            )
            .expect_err("Hypothetical receipt must fail observed anti verifier");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. }
                        if field == "subjectKind"
                ),
                "expected EvidenceMismatch on subjectKind, got {err:?}"
            );
        }

        #[test]
        fn unknown_fields_inside_join_key_scalar_and_grain_scalar_rejected_by_decoder() {
            // H-8.1: strict 2-key {kind, value} validation on JoinKeyScalar and GrainScalar.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let b = run_forward_join(left_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base left receipt");
            let encoded = encode_join_receipt_json(&base).expect("encode base");
            let base_json: JsonValue = serde_json::from_slice(&encoded).expect("parse base");

            // 1. Extra key on matchEvidence.keyMultiplicities[0].key.components[0] (JoinKeyScalar)
            let mut v1 = base_json.clone();
            v1["matchEvidence"]["keyMultiplicities"][0]["key"]["components"][0]["smuggled"] =
                JsonValue::Bool(true);
            let err = decode_join_receipt_json(&serde_json::to_vec(&v1).unwrap())
                .expect_err("extra field in keyMultiplicities JoinKeyScalar must fail decode");
            assert_eq!(err.error_code(), "CODEC_ERROR");

            // 2. Extra key on rowLineages[3].contributors[0].evidence.demandedKey.components[0] (JoinKeyScalar)
            let mut v2 = base_json.clone();
            v2["rowLineages"][3]["contributors"][0]["evidence"]["demandedKey"]["components"][0]["smuggled"] =
                JsonValue::Bool(true);
            let err = decode_join_receipt_json(&serde_json::to_vec(&v2).unwrap())
                .expect_err("extra field in demandedKey JoinKeyScalar must fail decode");
            assert_eq!(err.error_code(), "CODEC_ERROR");

            // 3. Extra key on rowLineages[0].contributors[0].leftGrain.values[0] (GrainScalar)
            let mut v3 = base_json.clone();
            v3["rowLineages"][0]["contributors"][0]["leftGrain"]["values"][0]["smuggled"] =
                JsonValue::Bool(true);
            let err = decode_join_receipt_json(&serde_json::to_vec(&v3).unwrap())
                .expect_err("extra field in leftGrain GrainScalar must fail decode");
            assert_eq!(err.error_code(), "CODEC_ERROR");

            // 4. Extra key on rowLineages[0].contributors[0].evidence.rightGrain.values[0] (GrainScalar)
            let mut v4 = base_json.clone();
            v4["rowLineages"][0]["contributors"][0]["evidence"]["rightGrain"]["values"][0]["smuggled"] =
                JsonValue::Bool(true);
            let err = decode_join_receipt_json(&serde_json::to_vec(&v4).unwrap())
                .expect_err("extra field in rightGrain GrainScalar must fail decode");
            assert_eq!(err.error_code(), "CODEC_ERROR");

            // 5. Extra key inside GrainScalar::ExactRational inner {num, den} value object
            let mut v5 = base_json;
            v5["rowLineages"][0]["contributors"][0]["leftGrain"]["values"][0] = serde_json::json!({
                "kind": "exact_rational",
                "value": {
                    "num": "1",
                    "den": "2",
                    "smuggled": true
                }
            });
            let err = decode_join_receipt_json(&serde_json::to_vec(&v5).unwrap())
                .expect_err("extra field in ExactRational GrainScalar value must fail decode");
            assert_eq!(err.error_code(), "CODEC_ERROR");
        }

        #[test]
        fn invalid_execution_metadata_safe_int_and_nul_rejected_by_verifier() {
            // H-8.2: verify_join_receipt enforces safe u64 on elapsedMs and NUL-free invocationId / physicalPlanId.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base receipt");

            let mut unsafe_elapsed = base.clone();
            unsafe_elapsed.metadata.elapsed_ms = 1_u64 << 53;
            let err = verify_join_receipt(&unsafe_elapsed)
                .expect_err("elapsedMs exceeding MAX_SAFE_INT must fail verification");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "metadata.elapsedMs"
                ),
                "expected StructuralViolation on metadata.elapsedMs, got {err:?}"
            );

            let mut nul_inv = base.clone();
            nul_inv.metadata.invocation_id = "inv\0bad".to_owned();
            let err = verify_join_receipt(&nul_inv)
                .expect_err("NUL in invocationId must fail verification");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "metadata.invocationId"
                ),
                "expected StructuralViolation on metadata.invocationId, got {err:?}"
            );

            let mut nul_plan = base;
            nul_plan.metadata.physical_plan_id = "plan\0bad".to_owned();
            let err = verify_join_receipt(&nul_plan)
                .expect_err("NUL in physicalPlanId must fail verification");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "metadata.physicalPlanId"
                ),
                "expected StructuralViolation on metadata.physicalPlanId, got {err:?}"
            );
        }

        #[test]
        fn forged_receipt_rejects_extra_obligations_for_unrelated_or_unauthorized_relations() {
            // H-9: LeftPopulationCoverage must target left_rel, AlignedMatchCoverage must target right_rel,
            // and every obligation relation must be in authorizedScope.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base receipt");
            // Base has left_rel = "Order", right_rel = "Customer", authorizedScope = ["Customer", "Order"].

            let cases = [
                (
                    "LeftPopulationCoverage targeting right subject",
                    JoinObligationKind::LeftPopulationCoverage,
                    "Customer",
                ),
                (
                    "AlignedMatchCoverage targeting left subject",
                    JoinObligationKind::AlignedMatchCoverage,
                    "Order",
                ),
                (
                    "LeftPopulationCoverage targeting unauthorized relation",
                    JoinObligationKind::LeftPopulationCoverage,
                    "UnauthorizedTable",
                ),
                (
                    "AlignedMatchCoverage targeting unauthorized relation",
                    JoinObligationKind::AlignedMatchCoverage,
                    "UnauthorizedTable",
                ),
            ];

            for (label, kind, relation) in cases {
                let mut forged = base.clone();
                forged.coverage.obligations.push(JoinReceiptObligation {
                    obligation_id: "join-obl-999-extra".to_owned(),
                    kind,
                    relation: relation.to_owned(),
                    status: JoinReceiptObligationStatus::Established,
                    reason_code: "OK_EXTRA".to_owned(),
                    accepted_witness_digests: vec![base.coverage.left_witness_digest.clone()],
                });
                forged
                    .coverage
                    .obligations
                    .sort_by(|a, b| a.obligation_id.cmp(&b.obligation_id));
                let forged = resign_receipt(forged);

                let err = verify_join_receipt(&forged).expect_err(&format!(
                    "extra obligation ({label}) must fail verification"
                ));
                assert_eq!(
                    err.error_code(),
                    "STRUCTURAL_VIOLATION",
                    "expected STRUCTURAL_VIOLATION for {label}, got {err:?}"
                );
            }
        }
        #[test]
        fn observed_receipt_rejects_hypothetical_branch_id_prefix_on_emit_and_verify() {
            // I-6: Observed JoinReceipts must NEVER carry branch:scenario:* subjects on emit or verify.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let hyp_branch = format!("{JOIN_BRANCH_ID_PREFIX}{SCENARIO_DIGEST_A}");

            let fwd_ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b_fwd_hyp = run_forward_join_on_branch(
                fwd_ir.clone(),
                CUT_A,
                &hyp_branch,
                &[],
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let err = emit_forward_join_receipt(
                &b_fwd_hyp.checked,
                &b_fwd_hyp.produced.match_witness,
                &b_fwd_hyp.ir,
                &b_fwd_hyp.exec_ctx,
                &b_fwd_hyp.result,
                default_metadata(),
            )
            .expect_err("emit_forward_join_receipt must reject branch:scenario:* subjects");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "orderedSubjects[0].branchId"
                ),
                "expected StructuralViolation on orderedSubjects[0].branchId, got {err:?}"
            );

            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let b_anti_hyp = run_anti_join_on_branch(
                anti_ir,
                JoinDirection::Reverse,
                CUT_A,
                &hyp_branch,
                &[],
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let err = emit_anti_join_receipt(
                &b_anti_hyp.checked,
                &b_anti_hyp.produced.match_witness,
                &b_anti_hyp.ir,
                &b_anti_hyp.exec_ctx,
                &b_anti_hyp.outcome,
                default_metadata(),
            )
            .expect_err("emit_anti_join_receipt must reject branch:scenario:* subjects");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "orderedSubjects[0].branchId"
                ),
                "expected StructuralViolation on orderedSubjects[0].branchId, got {err:?}"
            );

            // Forged self-signed Observed receipt with branch:scenario:* must fail verify & JSON verify.
            let b_obs = run_forward_join(fwd_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let mut forged_obs = emit_forward_join_receipt(
                &b_obs.checked,
                &b_obs.produced.match_witness,
                &b_obs.ir,
                &b_obs.exec_ctx,
                &b_obs.result,
                default_metadata(),
            )
            .expect("emit observed baseline");
            forged_obs.ordered_subjects[0].branch_id = hyp_branch.clone();
            forged_obs.ordered_subjects[1].branch_id = hyp_branch;
            let forged_obs = resign_receipt(forged_obs);

            let err = verify_join_receipt(&forged_obs).expect_err(
                "verify_join_receipt must reject Observed receipt with branch:scenario:*",
            );
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "orderedSubjects[0].branchId"
                ),
                "expected StructuralViolation on orderedSubjects[0].branchId, got {err:?}"
            );

            let forged_json = encode_join_receipt_json(&forged_obs).expect("encode forged JSON");
            let err = verify_join_receipt_json(&forged_json).expect_err(
                "verify_join_receipt_json must reject Observed receipt with branch:scenario:*",
            );
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "orderedSubjects[0].branchId"
                ),
                "expected StructuralViolation on orderedSubjects[0].branchId, got {err:?}"
            );
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn hypothetical_receipt_enforces_branch_id_scenario_binding_and_authorized_scope() {
            // I-7: Enforce exact branch:scenario:<scenarioDigest> match, scenarioDigest != nativeCutDigest,
            // and baseline.authorizedScope == checked.authorized_relations() across emit & verify.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let branch_a = format!("{JOIN_BRANCH_ID_PREFIX}{SCENARIO_DIGEST_A}");
            let branch_b = format!("{JOIN_BRANCH_ID_PREFIX}{SCENARIO_DIGEST_B}");
            let branch_cut_a = format!("{JOIN_BRANCH_ID_PREFIX}{CUT_A}");

            let fwd_ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b_obs = run_forward_join(
                fwd_ir.clone(),
                CUT_A,
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let obs_receipt = emit_forward_join_receipt(
                &b_obs.checked,
                &b_obs.produced.match_witness,
                &b_obs.ir,
                &b_obs.exec_ctx,
                &b_obs.result,
                default_metadata(),
            )
            .expect("emit observed baseline");

            // 1. Cross-scenario substitution on emit_hypothetical_forward_join_receipt (branch_a vs SCENARIO_DIGEST_B).
            let b_hyp_a = run_forward_join_on_branch(
                fwd_ir.clone(),
                CUT_A,
                &branch_a,
                &[],
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let err = emit_hypothetical_forward_join_receipt(
                &b_hyp_a.checked,
                &b_hyp_a.produced.match_witness,
                &b_hyp_a.ir,
                &b_hyp_a.exec_ctx,
                &b_hyp_a.result,
                HypotheticalJoinReceiptBinding {
                    scenario_id: "scenario:cross-sub",
                    scenario_digest: SCENARIO_DIGEST_B,
                    baseline_receipt: &obs_receipt,
                },
                default_metadata(),
            )
            .expect_err("cross-scenario digest substitution must fail emit_hypothetical_forward_join_receipt");
            assert!(
                matches!(err, JoinReceiptError::EmissionMismatch { .. }),
                "expected EmissionMismatch, got {err:?}"
            );

            // 2. scenarioDigest == nativeCutDigest on emit_hypothetical_forward_join_receipt.
            let b_hyp_cut = run_forward_join_on_branch(
                fwd_ir.clone(),
                CUT_A,
                &branch_cut_a,
                &[],
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let err = emit_hypothetical_forward_join_receipt(
                &b_hyp_cut.checked,
                &b_hyp_cut.produced.match_witness,
                &b_hyp_cut.ir,
                &b_hyp_cut.exec_ctx,
                &b_hyp_cut.result,
                HypotheticalJoinReceiptBinding {
                    scenario_id: "scenario:collides-with-cut",
                    scenario_digest: CUT_A,
                    baseline_receipt: &obs_receipt,
                },
                default_metadata(),
            )
            .expect_err("scenarioDigest == nativeCutDigest must fail emit_hypothetical_forward_join_receipt");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "subjectKind.scenarioDigest"
                ),
                "expected StructuralViolation on subjectKind.scenarioDigest, got {err:?}"
            );

            // 3. authorizedScope mismatch between baseline and branch CheckedJoinExecutionContext.
            let b_hyp_extra_scope = run_forward_join_on_branch(
                fwd_ir,
                CUT_A,
                &branch_a,
                &["Invoice"],
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
                JoinMatchCoverageMode::FullRightRelation,
            );
            let err = emit_hypothetical_forward_join_receipt(
                &b_hyp_extra_scope.checked,
                &b_hyp_extra_scope.produced.match_witness,
                &b_hyp_extra_scope.ir,
                &b_hyp_extra_scope.exec_ctx,
                &b_hyp_extra_scope.result,
                HypotheticalJoinReceiptBinding {
                    scenario_id: "scenario:scope-drift",
                    scenario_digest: SCENARIO_DIGEST_A,
                    baseline_receipt: &obs_receipt,
                },
                default_metadata(),
            )
            .expect_err("authorizedScope drift must fail emit_hypothetical_forward_join_receipt");
            assert!(
                matches!(err, JoinReceiptError::EmissionMismatch { .. }),
                "expected EmissionMismatch on authorizedScope drift, got {err:?}"
            );

            // 4. Cross-scenario substitution and authorizedScope drift on emit_hypothetical_anti_join_receipt.
            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let b_anti_obs = run_anti_join(
                anti_ir.clone(),
                JoinDirection::Reverse,
                CUT_A,
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let anti_obs = emit_anti_join_receipt(
                &b_anti_obs.checked,
                &b_anti_obs.produced.match_witness,
                &b_anti_obs.ir,
                &b_anti_obs.exec_ctx,
                &b_anti_obs.outcome,
                default_metadata(),
            )
            .expect("emit observed anti baseline");
            let b_anti_hyp_a = run_anti_join_on_branch(
                anti_ir.clone(),
                JoinDirection::Reverse,
                CUT_A,
                &branch_a,
                &[],
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let err = emit_hypothetical_anti_join_receipt(
                &b_anti_hyp_a.checked,
                &b_anti_hyp_a.produced.match_witness,
                &b_anti_hyp_a.ir,
                &b_anti_hyp_a.exec_ctx,
                &b_anti_hyp_a.outcome,
                HypotheticalJoinReceiptBinding {
                    scenario_id: "scenario:anti-cross-sub",
                    scenario_digest: SCENARIO_DIGEST_B,
                    baseline_receipt: &anti_obs,
                },
                default_metadata(),
            )
            .expect_err(
                "cross-scenario substitution must fail emit_hypothetical_anti_join_receipt",
            );
            assert!(matches!(err, JoinReceiptError::EmissionMismatch { .. }));

            let b_anti_extra = run_anti_join_on_branch(
                anti_ir,
                JoinDirection::Reverse,
                CUT_A,
                &branch_a,
                &["Invoice"],
                ord_exec,
                ord_seg,
                cust_exec,
                cust_seg,
            );
            let err = emit_hypothetical_anti_join_receipt(
                &b_anti_extra.checked,
                &b_anti_extra.produced.match_witness,
                &b_anti_extra.ir,
                &b_anti_extra.exec_ctx,
                &b_anti_extra.outcome,
                HypotheticalJoinReceiptBinding {
                    scenario_id: "scenario:anti-scope-drift",
                    scenario_digest: SCENARIO_DIGEST_A,
                    baseline_receipt: &anti_obs,
                },
                default_metadata(),
            )
            .expect_err("authorizedScope drift must fail emit_hypothetical_anti_join_receipt");
            assert!(matches!(err, JoinReceiptError::EmissionMismatch { .. }));

            // 5. verify_join_receipt & verify_join_receipt_json reject forged Hypothetical receipts with
            //    branch:main, mismatched branch:scenario:<B>, or scenarioDigest == nativeCutDigest.
            let valid_hyp = emit_hypothetical_forward_join_receipt(
                &b_hyp_a.checked,
                &b_hyp_a.produced.match_witness,
                &b_hyp_a.ir,
                &b_hyp_a.exec_ctx,
                &b_hyp_a.result,
                HypotheticalJoinReceiptBinding {
                    scenario_id: "scenario:valid-a",
                    scenario_digest: SCENARIO_DIGEST_A,
                    baseline_receipt: &obs_receipt,
                },
                default_metadata(),
            )
            .expect("emit valid hypothetical receipt");

            for (label, branch, scen_digest, expected_field) in [
                (
                    "branch:main on hypothetical",
                    BRANCH_MAIN,
                    SCENARIO_DIGEST_A,
                    "orderedSubjects[0].branchId",
                ),
                (
                    "cross-scenario branch_b vs digest_a",
                    branch_b.as_str(),
                    SCENARIO_DIGEST_A,
                    "orderedSubjects[0].branchId",
                ),
                (
                    "scenarioDigest == nativeCutDigest",
                    branch_cut_a.as_str(),
                    CUT_A,
                    "subjectKind.scenarioDigest",
                ),
            ] {
                let mut forged = valid_hyp.clone();
                forged.ordered_subjects[0].branch_id = branch.to_owned();
                forged.ordered_subjects[1].branch_id = branch.to_owned();
                forged.subject_kind = JoinReceiptSubjectKind::Hypothetical {
                    scenario_id: "scenario:forged".to_owned(),
                    scenario_digest: scen_digest.to_owned(),
                    baseline_receipt_digest: obs_receipt.receipt_digest.clone(),
                };
                let forged = resign_receipt(forged);
                let err = verify_join_receipt(&forged)
                    .expect_err(&format!("verify_join_receipt must reject {label}"));
                assert!(
                    matches!(
                        &err,
                        JoinReceiptError::StructuralViolation { field, .. }
                            if field == expected_field
                    ),
                    "expected StructuralViolation on {expected_field} for {label}, got {err:?}"
                );
                let bytes = encode_join_receipt_json(&forged).expect("encode forged");
                let err = verify_join_receipt_json(&bytes)
                    .expect_err(&format!("verify_join_receipt_json must reject {label}"));
                assert!(
                    matches!(
                        &err,
                        JoinReceiptError::StructuralViolation { field, .. }
                            if field == expected_field
                    ),
                    "expected StructuralViolation on {expected_field} for {label} JSON, got {err:?}"
                );
            }
        }

        #[test]
        fn population_scope_relabeling_fails_self_and_match_witness_verification() {
            // HB-5: verify_join_receipt must recompute scopeDigest from (audience, populationScope)
            // so relabeling populationScope or audience fails both self- and match-witness verification.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base receipt");

            // Case 1: Relabel populationScope while keeping genuine scopeDigest, then resign.
            let mut relabeled_scope = base.clone();
            "orders:all-including-pending".clone_into(&mut relabeled_scope.population_scope);
            let relabeled_scope = resign_receipt(relabeled_scope);

            let err = verify_join_receipt(&relabeled_scope)
                .expect_err("relabeled populationScope must fail verify_join_receipt");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. } if field == "scopeDigest"
                ),
                "expected EvidenceMismatch on scopeDigest, got {err:?}"
            );
            let err_mw = verify_join_receipt_against_match_witness(
                &relabeled_scope,
                &b.produced.match_witness,
            )
            .expect_err(
                "relabeled populationScope must fail verify_join_receipt_against_match_witness",
            );
            assert!(
                matches!(
                    &err_mw,
                    JoinReceiptError::EvidenceMismatch { field, .. } if field == "scopeDigest"
                ),
                "expected EvidenceMismatch on scopeDigest, got {err_mw:?}"
            );

            // Case 2: Relabel audience while keeping genuine scopeDigest, then resign.
            let mut relabeled_aud = base.clone();
            "audience:external-unentitled".clone_into(&mut relabeled_aud.audience);
            let relabeled_aud = resign_receipt(relabeled_aud);
            let err_aud = verify_join_receipt(&relabeled_aud)
                .expect_err("relabeled audience must fail verify_join_receipt");
            assert!(
                matches!(
                    &err_aud,
                    JoinReceiptError::EvidenceMismatch { field, .. } if field == "scopeDigest"
                ),
                "expected EvidenceMismatch on scopeDigest, got {err_aud:?}"
            );

            // Case 3: Relabel populationScope AND recompute scopeDigest — match witness still catches it.
            let mut rebound = base;
            "orders:all-including-pending".clone_into(&mut rebound.population_scope);
            rebound.scope_digest = ScopeBinding::new(&rebound.audience, &rebound.population_scope)
                .expect("recompute scope binding")
                .scope_digest()
                .to_owned();
            let rebound = resign_receipt(rebound);
            let err_rebound =
                verify_join_receipt_against_match_witness(&rebound, &b.produced.match_witness)
                    .expect_err("rebound scopeDigest must disagree with genuine match witness");
            assert!(
                matches!(
                    &err_rebound,
                    JoinReceiptError::EvidenceMismatch { field, .. } if field == "scopeDigest"
                ),
                "expected EvidenceMismatch on scopeDigest, got {err_rebound:?}"
            );
        }

        #[test]
        fn forged_coverage_decision_and_policy_bindings_fail_self_and_match_witness_verification() {
            // HB-6: validate_coverage_binding must recompute coverage.decisionDigest under
            // ken.join-coverage-decision/v1 so forged admissionPolicyDigest, trustSnapshotDigest,
            // or decisionDigest fails both verify_join_receipt and verify_join_receipt_against_match_witness.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b = run_forward_join(ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit base receipt");

            let forged_digest = "f".repeat(64);
            let cases: [ReceiptMutation; 3] = [
                (
                    "forged admissionPolicyDigest",
                    Box::new({
                        let d = forged_digest.clone();
                        move |r| r.coverage.admission_policy_digest = d.clone()
                    }),
                ),
                (
                    "forged trustSnapshotDigest",
                    Box::new({
                        let d = forged_digest.clone();
                        move |r| r.coverage.trust_snapshot_digest = d.clone()
                    }),
                ),
                (
                    "forged decisionDigest",
                    Box::new({
                        let d = forged_digest;
                        move |r| r.coverage.decision_digest = d.clone()
                    }),
                ),
            ];

            for (label, mutate) in cases {
                let mut forged = base.clone();
                mutate(&mut forged);
                let forged = resign_receipt(forged);

                let err = verify_join_receipt(&forged)
                    .expect_err(&format!("{label} must fail verify_join_receipt"));
                assert!(
                    matches!(
                        &err,
                        JoinReceiptError::EvidenceMismatch { field, .. }
                            if field == "coverage.decisionDigest"
                    ),
                    "expected EvidenceMismatch on coverage.decisionDigest for {label}, got {err:?}"
                );
                let err_mw =
                    verify_join_receipt_against_match_witness(&forged, &b.produced.match_witness)
                        .expect_err(&format!(
                            "{label} must fail verify_join_receipt_against_match_witness"
                        ));
                assert!(
                    matches!(
                        &err_mw,
                        JoinReceiptError::EvidenceMismatch { field, .. }
                            if field == "coverage.decisionDigest"
                    ),
                    "expected EvidenceMismatch on coverage.decisionDigest for {label}, got {err_mw:?}"
                );
            }
        }

        #[test]
        fn phantom_empty_contributor_grouped_row_rejected_when_multiple_rows_present() {
            // HB-7: empty-contributor grouped row is valid only as a single scalar GROUP BY () row
            // (row_lineages.len() == 1); any empty-contributor grouped row when row_lineages.len() > 1
            // must be rejected.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");
            let sum_ir = forward_sum_cents_ir(JoinKind::Left, &pair);
            let b = run_forward_join(sum_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let base = emit_forward_join_receipt(
                &b.checked,
                &b.produced.match_witness,
                &b.ir,
                &b.exec_ctx,
                &b.result,
                default_metadata(),
            )
            .expect("emit grouped base receipt");
            assert_eq!(base.row_lineages.len(), 1);
            assert!(base.row_lineages[0].grouped);

            // Append a phantom second grouped row with zero contributors.
            let mut phantom = base.clone();
            phantom.rows.push(JoinReceiptOutputRow {
                fields: BTreeMap::from([("total_cents".to_owned(), seg_int(0))]),
            });
            phantom.row_lineages.push(JoinReceiptRowLineage {
                grouped: true,
                contributors: Vec::new(),
                evidence_refs: Vec::new(),
            });
            phantom.row_count = 2;
            let phantom = resign_receipt(phantom);

            let err = verify_join_receipt(&phantom)
                .expect_err("phantom empty-contributor grouped row with >1 rows must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "rowLineages[1].contributors"
                ),
                "expected StructuralViolation on rowLineages[1].contributors, got {err:?}"
            );

            // Single scalar grouped row with zero contributors over non-empty left remains valid.
            let mut single_empty_scalar = base;
            single_empty_scalar.rows = vec![JoinReceiptOutputRow {
                fields: BTreeMap::from([("total_cents".to_owned(), seg_int(0))]),
            }];
            single_empty_scalar.row_lineages = vec![JoinReceiptRowLineage {
                grouped: true,
                contributors: Vec::new(),
                evidence_refs: Vec::new(),
            }];
            single_empty_scalar.lineage_refs = Vec::new();
            single_empty_scalar.row_count = 1;
            let single_empty_scalar = resign_receipt(single_empty_scalar);
            verify_join_receipt(&single_empty_scalar)
                .expect("single empty scalar grouped row must remain valid");
        }

        #[test]
        fn forged_receipt_rejects_demanded_keys_plus_null_key_contributors_exceeding_left_rows() {
            // HB-8: |K| + count(NullJoinKey) <= leftFilteredRowCount (disjoint pigeonhole bound).
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");

            // Case 1: Reverse Anti join with 3 unique customers (|L| = 3, |K| = 3).
            // Swapping customer B from VerifiedAbsence to NullJoinKey makes |K| + 1 = 4 > 3.
            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let b_anti = run_anti_join(
                anti_ir,
                JoinDirection::Reverse,
                CUT_A,
                ord_exec,
                ord_seg,
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let anti_base = emit_anti_join_receipt(
                &b_anti.checked,
                &b_anti.produced.match_witness,
                &b_anti.ir,
                &b_anti.exec_ctx,
                &b_anti.outcome,
                default_metadata(),
            )
            .expect("emit reverse anti receipt");
            let mut forged_anti = anti_base;
            forged_anti.row_lineages[0].contributors[0].evidence =
                JoinReceiptEvidenceState::NullJoinKey {
                    null_key_fields: vec!["id".to_owned()],
                };
            let forged_anti = resign_receipt(forged_anti);

            let err = verify_join_receipt(&forged_anti)
                .expect_err("forged reverse anti with |K| + count(NullJoinKey) > |L| must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::EvidenceMismatch { field, .. } if field == "rowLineages"
                ),
                "expected EvidenceMismatch on rowLineages, got {err:?}"
            );

            // Case 2: Forward Left join over mixed orders (|L| = 4, |K| = 2, 1 NullJoinKey).
            // Forging 2 more contributors into NullJoinKey gives 3 NullJoinKey contributors:
            // |K| + count(NullJoinKey) = 2 + 3 = 5 > 4 == |L| even though total_contributors == 4.
            let (ord_mix_exec, ord_mix_seg) = order_rows_mixed_null_and_absent("");
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let b_left = run_forward_join(
                left_ir,
                CUT_A,
                ord_mix_exec,
                ord_mix_seg,
                cust_exec,
                cust_seg,
            );
            let left_base = emit_forward_join_receipt(
                &b_left.checked,
                &b_left.produced.match_witness,
                &b_left.ir,
                &b_left.exec_ctx,
                &b_left.result,
                default_metadata(),
            )
            .expect("emit forward left receipt");
            let mut forged_left = left_base;
            for idx in [0usize, 3usize] {
                let rl = &mut forged_left.row_lineages[idx];
                rl.contributors[0].evidence = JoinReceiptEvidenceState::NullJoinKey {
                    null_key_fields: vec!["buyer".to_owned()],
                };
                rl.contributors[0].right_evidence_refs.clear();
                rl.evidence_refs = rl.contributors[0].left_evidence_refs.clone();
            }
            let union_refs: BTreeSet<String> = forged_left
                .row_lineages
                .iter()
                .flat_map(|rl| rl.evidence_refs.iter().cloned())
                .collect();
            forged_left.lineage_refs = union_refs.into_iter().collect();
            let forged_left = resign_receipt(forged_left);

            let err_left = verify_join_receipt(&forged_left)
                .expect_err("forged forward left with |K| + count(NullJoinKey) > |L| must fail");
            assert!(
                matches!(
                    &err_left,
                    JoinReceiptError::EvidenceMismatch { field, .. } if field == "rowLineages"
                ),
                "expected EvidenceMismatch on rowLineages, got {err_left:?}"
            );
        }

        #[test]
        fn forged_receipt_rejects_non_uniform_left_or_right_grain_field_schemas() {
            // HB-9: leftGrain.fields must be uniform across all contributors, and rightGrain.fields
            // must be uniform across all Matched contributors.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_base("");

            let inner_ir = forward_detail_ir(JoinKind::Inner, &pair);
            let b_inner = run_forward_join(
                inner_ir,
                CUT_A,
                ord_exec.clone(),
                ord_seg.clone(),
                cust_exec.clone(),
                cust_seg.clone(),
            );
            let base = emit_forward_join_receipt(
                &b_inner.checked,
                &b_inner.produced.match_witness,
                &b_inner.ir,
                &b_inner.exec_ctx,
                &b_inner.result,
                default_metadata(),
            )
            .expect("emit inner receipt");
            assert_eq!(base.row_lineages.len(), 2);

            // Case 1: Mismatched leftGrain.fields across output rows.
            let mut bad_left = base.clone();
            bad_left.row_lineages[1].contributors[0].left_grain.fields =
                vec!["order_pk".to_owned()];
            let bad_left = resign_receipt(bad_left);
            let err_left = verify_join_receipt(&bad_left)
                .expect_err("non-uniform leftGrain.fields across rows must fail");
            assert!(
                matches!(
                    &err_left,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "rowLineages[1].contributors[0].leftGrain.fields"
                ),
                "expected StructuralViolation on leftGrain.fields, got {err_left:?}"
            );

            // Case 2: Mismatched rightGrain.fields across Matched contributors.
            let mut bad_right = base;
            if let JoinReceiptEvidenceState::Matched { right_grain } =
                &mut bad_right.row_lineages[1].contributors[0].evidence
            {
                right_grain.fields = vec!["customer_pk".to_owned()];
            } else {
                panic!("expected Matched contributor on row 1");
            }
            let bad_right = resign_receipt(bad_right);
            let err_right = verify_join_receipt(&bad_right)
                .expect_err("non-uniform rightGrain.fields across Matched contributors must fail");
            assert!(
                matches!(
                    &err_right,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "rowLineages[1].contributors[0].evidence.rightGrain.fields"
                ),
                "expected StructuralViolation on rightGrain.fields, got {err_right:?}"
            );

            // Case 3: Mismatched leftGrain.fields across contributors inside a single grouped row.
            let sum_ir = forward_sum_cents_ir(JoinKind::Inner, &pair);
            let b_grp = run_forward_join(sum_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            let grp_base = emit_forward_join_receipt(
                &b_grp.checked,
                &b_grp.produced.match_witness,
                &b_grp.ir,
                &b_grp.exec_ctx,
                &b_grp.result,
                default_metadata(),
            )
            .expect("emit grouped inner receipt");
            assert!(grp_base.row_lineages[0].contributors.len() >= 2);
            let mut bad_grp = grp_base;
            bad_grp.row_lineages[0].contributors[1].left_grain = GrainKey {
                fields: vec!["id".to_owned(), "extra".to_owned()],
                values: vec![
                    GrainScalar::String("2".to_owned()),
                    GrainScalar::String("x".to_owned()),
                ],
            };
            let bad_grp = resign_receipt(bad_grp);
            let err_grp = verify_join_receipt(&bad_grp)
                .expect_err("non-uniform leftGrain.fields inside grouped row must fail");
            assert!(
                matches!(
                    &err_grp,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "rowLineages[0].contributors[1].leftGrain.fields"
                ),
                "expected StructuralViolation on grouped leftGrain.fields, got {err_grp:?}"
            );
        }

        #[test]
        fn reversed_forward_match_witness_normalizes_while_unsorted_receipt_rejected() {
            // CR-6: validate_join_match_witness canonicalizes key_multiplicities order without
            // altering canonical witness identity. Emission and external witness verification must
            // use the normalized witness, while a JoinReceipt whose own
            // matchEvidence.keyMultiplicities is unsorted must still be rejected.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");

            // Forward Left join with 2 distinct demanded keys ("A", "D").
            let left_ir = forward_detail_ir(JoinKind::Left, &pair);
            let b_fwd = run_forward_join(left_ir, CUT_A, ord_exec, ord_seg, cust_exec, cust_seg);
            assert!(
                b_fwd.produced.match_witness.key_multiplicities.len() >= 2,
                "fixture must exercise at least 2 distinct demanded keys"
            );

            let canonical_fwd = emit_forward_join_receipt(
                &b_fwd.checked,
                &b_fwd.produced.match_witness,
                &b_fwd.ir,
                &b_fwd.exec_ctx,
                &b_fwd.result,
                default_metadata(),
            )
            .expect("emit canonical forward join receipt");

            let mut reversed_fwd_witness = b_fwd.produced.match_witness.clone();
            reversed_fwd_witness.key_multiplicities.reverse();
            assert_ne!(
                reversed_fwd_witness.key_multiplicities,
                b_fwd.produced.match_witness.key_multiplicities
            );

            // 1. Emission succeeds with reversed valid witness and outputs canonically sorted keys.
            let receipt_from_reversed_fwd = emit_forward_join_receipt(
                &b_fwd.checked,
                &reversed_fwd_witness,
                &b_fwd.ir,
                &b_fwd.exec_ctx,
                &b_fwd.result,
                default_metadata(),
            )
            .expect("emit_forward_join_receipt must normalize reversed valid match witness");
            assert_eq!(
                receipt_from_reversed_fwd.match_evidence.key_multiplicities,
                canonical_fwd.match_evidence.key_multiplicities
            );
            assert_eq!(
                receipt_from_reversed_fwd.receipt_digest,
                canonical_fwd.receipt_digest
            );

            // 2. Self-verification succeeds.
            verify_join_receipt(&receipt_from_reversed_fwd)
                .expect("verify_join_receipt must accept normalized receipt");

            // 3. External verification succeeds against the reversed valid witness.
            verify_join_receipt_against_match_witness(
                &receipt_from_reversed_fwd,
                &reversed_fwd_witness,
            )
            .expect("verify_join_receipt_against_match_witness must accept reversed valid witness");
            verify_join_receipt_against_forward_result(
                &receipt_from_reversed_fwd,
                &b_fwd.checked,
                &reversed_fwd_witness,
                &b_fwd.result,
            )
            .expect(
                "verify_join_receipt_against_forward_result must accept reversed valid witness",
            );

            // 4. A JoinReceipt whose own matchEvidence.keyMultiplicities is unsorted is STILL rejected
            //    even after re-signing its digests, both in-memory and via JSON verification.
            let mut unsorted_receipt = canonical_fwd;
            unsorted_receipt.match_evidence.key_multiplicities.reverse();
            let unsorted_receipt = resign_receipt(unsorted_receipt);

            let err = verify_join_receipt(&unsorted_receipt)
                .expect_err("JoinReceipt with unsorted matchEvidence.keyMultiplicities must fail");
            assert!(
                matches!(
                    &err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "matchEvidence.keyMultiplicities"
                ),
                "expected StructuralViolation on matchEvidence.keyMultiplicities, got {err:?}"
            );

            let unsorted_json =
                encode_join_receipt_json(&unsorted_receipt).expect("encode unsorted receipt json");
            let json_err = verify_join_receipt_json(&unsorted_json)
                .expect_err("verify_join_receipt_json must reject unsorted keyMultiplicities");
            assert!(
                matches!(
                    &json_err,
                    JoinReceiptError::StructuralViolation { field, .. }
                        if field == "matchEvidence.keyMultiplicities"
                ),
                "expected StructuralViolation via JSON on matchEvidence.keyMultiplicities, got {json_err:?}"
            );
        }

        #[test]
        fn reversed_anti_match_witness_normalizes_for_emission_and_verification() {
            // CR-6: anti-join emission and external verification also normalize valid witnesses
            // whose key_multiplicities arrive out of canonical order.
            let pair = load_catalog_pair();
            let (cust_exec, cust_seg) = customer_rows("");
            let (ord_exec, ord_seg) = order_rows_mixed_null_and_absent("");

            let anti_ir = wrap_ir_v2(reverse_anti_join_node(), &pair);
            let b_anti = run_anti_join(
                anti_ir,
                JoinDirection::Reverse,
                CUT_A,
                ord_exec,
                ord_seg,
                cust_exec,
                cust_seg,
            );
            assert!(
                b_anti.produced.match_witness.key_multiplicities.len() >= 3,
                "anti-join fixture must exercise at least 3 distinct demanded keys"
            );
            let canonical_anti = emit_anti_join_receipt(
                &b_anti.checked,
                &b_anti.produced.match_witness,
                &b_anti.ir,
                &b_anti.exec_ctx,
                &b_anti.outcome,
                default_metadata(),
            )
            .expect("emit canonical anti-join receipt");

            let mut reversed_anti_witness = b_anti.produced.match_witness.clone();
            reversed_anti_witness.key_multiplicities.reverse();
            assert_ne!(
                reversed_anti_witness.key_multiplicities,
                b_anti.produced.match_witness.key_multiplicities
            );

            let receipt_from_reversed_anti = emit_anti_join_receipt(
                &b_anti.checked,
                &reversed_anti_witness,
                &b_anti.ir,
                &b_anti.exec_ctx,
                &b_anti.outcome,
                default_metadata(),
            )
            .expect("emit_anti_join_receipt must normalize reversed valid match witness");
            assert_eq!(
                receipt_from_reversed_anti.match_evidence.key_multiplicities,
                canonical_anti.match_evidence.key_multiplicities
            );
            assert_eq!(
                receipt_from_reversed_anti.receipt_digest,
                canonical_anti.receipt_digest
            );
            verify_join_receipt(&receipt_from_reversed_anti)
                .expect("verify_join_receipt must accept normalized anti-join receipt");
            verify_join_receipt_against_match_witness(
                &receipt_from_reversed_anti,
                &reversed_anti_witness,
            )
            .expect(
                "anti-join verify_join_receipt_against_match_witness must accept reversed witness",
            );
            verify_join_receipt_against_anti_outcome(
                &receipt_from_reversed_anti,
                &b_anti.checked,
                &reversed_anti_witness,
                &b_anti.outcome,
            )
            .expect("verify_join_receipt_against_anti_outcome must accept reversed valid witness");
        }
    }
}
