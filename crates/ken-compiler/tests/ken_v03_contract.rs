//! Contract tests for `V03` (`RFC-11` §J04; `ADR-0002`; `flyingrobots/ken#122`):
//! Verify aligned match coverage for every demanded key.
//!
//! Structured into `ken_v03_contract::golden` and `ken_v03_contract::boundary`
//! so `cargo test --test ken_v03_contract`, `cargo test ken_v03_contract::golden`,
//! and `cargo test ken_v03_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_v03_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::AtomicBool;

    use ken_canon::ExactInt;
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::containment::{SegmentRow, canonical_segment_rows_digest_hex};
    use ken_compiler::evidence::{
        AuthorityKind, CanonicalValue, CompletenessKind, CoverageDecisionStatus, ObservationKind,
        PopulationDomain,
    };
    use ken_compiler::join_coverage::{
        CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinDispatchContracts,
        CountingJoinProvider, CutBoundJoinProvider, JOIN_MATCH_WITNESS_DOMAIN, JoinCoverageBudget,
        JoinCoverageError, JoinCoverageGapReason, JoinCoverageRejectionReason, JoinDispatchError,
        JoinEvidenceProducerAuth, JoinKeyMultiplicity, JoinKeyScalar, JoinKeyTuple,
        JoinMatchCoverageMode, JoinMatchInventoryRecord, JoinMatchWitness, JoinMatchWitnessProof,
        JoinProducerRequest, JoinProducerSigningMode, JoinSubjectBinding, LeftInputEvidence,
        OfflineJoinWitnessVerifier, ProducedJoinEvidence, RightMatchEvidence, admit_join_checked,
        canonical_join_match_witness_bytes, compute_demanded_keys_digest,
        decode_join_match_witness_json, dispatch_checked_join, join_match_witness_digest_hex,
        produce_join_evidence, revalidate_join_dispatch, run_if_join_checked_admitted,
    };
    use ken_compiler::trust::{
        AuthoritativeInventoryRecord, AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG,
        KeyStatus, OfflineTrustVerifier, PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN,
        TrustSnapshot, TrustedAuthority, TrustedKey, UtcTimestamp, WitnessProof,
        WitnessRejectionReason, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AccessDenialKind, AudienceGrant, CheckedAuthorization, CompareOp, DATA_QUERY_IR_V2_VERSION,
        DiagnosticDisclosurePolicy, Expr, JOIN_EXECUTION_PROFILE_V2, JoinAuthorizationPolicy,
        JoinDirection, JoinEqualityPair, JoinKind, JoinNode, JoinOperand, Layer, LiteralValue,
        ObligationStatus, QueryIrV2, QueryNodeV2, RelationRef, SemanticType,
    };
    use ken_numeric::EXACT_PROFILE_ID;
    use serde_json::Value as JsonValue;

    const BASE_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const COMPANION_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const J04_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/joins/j04_aligned_match_coverage_cases.json");

    const CUT_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CUT_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const ADMISSION_POLICY_DIGEST: &str =
        "6666666666666666666666666666666666666666666666666666666666666666";
    const ALT_ADMISSION_POLICY_DIGEST: &str =
        "7777777777777777777777777777777777777777777777777777777777777777";
    const ALT_BASE_DIGEST: &str =
        "8888888888888888888888888888888888888888888888888888888888888888";

    const PROVIDER_KIND: &str = "parley-vous";
    const NAMESPACE: &str = "storeA";
    const ALT_NAMESPACE: &str = "storeB";
    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const ALT_RESOLVER_VERSION: &str = "ken.resolver/v2";
    const BRANCH_MAIN: &str = "branch:main";
    const BRANCH_REHEARSAL: &str = "branch:rehearsal-order2-restored";

    const ISSUER_ID: &str = "ken.join-evidence-attester/v1";
    const REVOKED_ISSUER_ID: &str = "ken.revoked-join-attester/v1";
    const UNKNOWN_ISSUER_ID: &str = "ken.unknown-join-attester/v1";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const AUDIENCE: &str = "audience:internal-analytics";
    const ALT_AUDIENCE: &str = "audience:external-partner";
    const POPULATION_SCOPE: &str = "storeA;relations=Customer,Order;layer=silver";
    const ALT_POPULATION_SCOPE: &str = "storeA;relations=Customer,Order;subset=shipped";
    const KEY_ID: &str = "key-v03-active-2026";
    const SECRET_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const REVOKED_KEY_ID: &str = "key-v03-revoked-2026";
    const REVOKED_SECRET_HEX: &str =
        "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201";

    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const CUT_TIME: &str = "2026-06-15T12:00:00Z";
    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";
    const EXPIRED_TIME: &str = "2027-01-01T00:00:00Z";

    struct Harness {
        pair: CheckedCatalogPair,
        snapshot: TrustSnapshot,
        snapshot_digest: String,
        verifier: OfflineJoinWitnessVerifier,
        auth: CheckedAuthorization,
    }

    impl Harness {
        fn new() -> Self {
            let pair = load_checked_catalog_pair_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)
                .expect("customer/order catalog pair must validate");
            let (snapshot, snapshot_digest, verifier) = build_trust_and_verifier();
            Self {
                pair,
                snapshot,
                snapshot_digest,
                verifier,
                auth: checked_auth(),
            }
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

        fn produce_reverse_anti(
            &self,
            ir: &QueryIrV2,
            provider: &CountingJoinProvider<'_>,
            desired_mode: JoinMatchCoverageMode,
        ) -> ProducedJoinEvidence {
            let left_subject = subject_binding("Customer", CUT_A);
            let right_subject = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let prod_auth = self.producer_auth();
            let cancelled = AtomicBool::new(false);
            produce_join_evidence(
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
                provider,
            )
            .expect("authorized producer must succeed")
        }

        fn admit_reverse_anti(
            &self,
            ir: &QueryIrV2,
            produced: &ProducedJoinEvidence,
            budget: JoinCoverageBudget,
        ) -> CheckedJoinAdmissionOutcome {
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            self.admit_with(ir, &left, &right, &join_auth, &self.auth, produced, budget)
        }

        #[expect(
            clippy::too_many_arguments,
            reason = "test harness helper threads explicit subjects, policies, and budgets"
        )]
        fn admit_with(
            &self,
            ir: &QueryIrV2,
            left_subject: &JoinSubjectBinding,
            right_subject: &JoinSubjectBinding,
            join_auth: &JoinAuthorizationPolicy,
            auth: &CheckedAuthorization,
            produced: &ProducedJoinEvidence,
            budget: JoinCoverageBudget,
        ) -> CheckedJoinAdmissionOutcome {
            let right_full = produced.right_full_witness.as_ref().map(|(w, p)| (w, p));
            admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir,
                    catalog_pair: &self.pair,
                    left_subject,
                    right_subject,
                    join_authorization: join_auth,
                    checked_authorization: auth,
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
                    budget,
                },
                &self.verifier,
                &self.verifier,
            )
        }

        fn admit_custom_match(
            &self,
            ir: &QueryIrV2,
            produced: &ProducedJoinEvidence,
            right_evidence: RightMatchEvidence<'_>,
            eval_time: UtcTimestamp,
        ) -> CheckedJoinAdmissionOutcome {
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir,
                    catalog_pair: &self.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &self.auth,
                    trust_snapshot: &self.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: eval_time,
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &produced.left_witness,
                        proof: &produced.left_proof,
                        rows: &produced.left_rows,
                    }),
                    right_evidence,
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &self.verifier,
                &self.verifier,
            )
        }

        fn resign_match(&self, witness: &JoinMatchWitness) -> JoinMatchWitnessProof {
            let proof = OfflineJoinWitnessVerifier::sign_match_attestation(
                witness,
                &self.snapshot_digest,
                &witness.audience,
                KEY_ID,
                KEN_HMAC_SHA256_ALG,
                SECRET_HEX,
                &JoinCoverageBudget::DEFAULT,
            )
            .expect("re-sign match witness");
            JoinMatchWitnessProof::Attestation(proof)
        }
    }

    fn load_fixture() -> JsonValue {
        serde_json::from_str(J04_FIXTURE_JSON).expect("parse j04 fixture json")
    }

    fn ts(raw: &str) -> UtcTimestamp {
        UtcTimestamp::parse(raw).expect("valid utc timestamp")
    }

    fn str_key(val: &str) -> JoinKeyTuple {
        JoinKeyTuple::new(vec![JoinKeyScalar::String(val.to_owned())]).expect("valid string key")
    }

    fn customer_row(id: &str, region: &str) -> SegmentRow {
        SegmentRow {
            values: BTreeMap::from([
                ("id".to_owned(), CanonicalValue::String(id.to_owned())),
                (
                    "region".to_owned(),
                    CanonicalValue::String(region.to_owned()),
                ),
            ]),
        }
    }

    fn order_row(id: &str, buyer: Option<&str>, cents: i64) -> SegmentRow {
        let buyer_val = match buyer {
            Some(b) => CanonicalValue::String(b.to_owned()),
            None => CanonicalValue::Null,
        };
        SegmentRow {
            values: BTreeMap::from([
                ("id".to_owned(), CanonicalValue::String(id.to_owned())),
                ("buyer".to_owned(), buyer_val),
                (
                    "cents".to_owned(),
                    CanonicalValue::ExactInt(
                        ExactInt::parse(&cents.to_string()).expect("valid exact int"),
                    ),
                ),
            ]),
        }
    }

    fn rfc11_customers() -> Vec<SegmentRow> {
        vec![
            customer_row("A", "us-east"),
            customer_row("B", "us-west"),
            customer_row("C", "eu-west"),
        ]
    }

    fn rfc11_orders() -> Vec<SegmentRow> {
        vec![
            order_row("1", Some("A"), 100),
            order_row("2", Some("A"), 200),
            order_row("3", None, 300),
        ]
    }

    fn duplicate_target_customers() -> Vec<SegmentRow> {
        vec![
            customer_row("A", "us-east"),
            customer_row("A", "us-west"),
            customer_row("B", "us-west"),
            customer_row("C", "eu-west"),
        ]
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

    fn reverse_anti_ir(pair: &CheckedCatalogPair) -> QueryIrV2 {
        wrap_v2(
            pair,
            QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Anti,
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

    fn reverse_anti_filtered_left_ir(pair: &CheckedCatalogPair, region: &str) -> QueryIrV2 {
        let filtered_left = JoinOperand::Filter {
            input: Box::new(scan("Customer")),
            predicate: Expr::Compare {
                cmp: CompareOp::Eq,
                left: Box::new(Expr::Field {
                    field_id: "region".to_owned(),
                    semantic_type: SemanticType::String,
                }),
                right: Box::new(Expr::Literal {
                    value: LiteralValue::String(region.to_owned()),
                }),
            },
        };
        wrap_v2(
            pair,
            QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Anti,
                relationship: "purchase".to_owned(),
                direction: JoinDirection::Reverse,
                left: filtered_left,
                right: scan("Order"),
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "id".to_owned(),
                    right_field: "buyer".to_owned(),
                }],
            }),
        )
    }

    fn reverse_anti_filtered_right_ir(pair: &CheckedCatalogPair, min_cents: i64) -> QueryIrV2 {
        let filtered_right = JoinOperand::Filter {
            input: Box::new(scan("Order")),
            predicate: Expr::Compare {
                cmp: CompareOp::Gt,
                left: Box::new(Expr::Field {
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                right: Box::new(Expr::Literal {
                    value: LiteralValue::ExactInt(min_cents.to_string()),
                }),
            },
        };
        wrap_v2(
            pair,
            QueryNodeV2::Join(JoinNode {
                kind: JoinKind::Anti,
                relationship: "purchase".to_owned(),
                direction: JoinDirection::Reverse,
                left: scan("Customer"),
                right: filtered_right,
                equality_pairs: vec![JoinEqualityPair {
                    left_field: "id".to_owned(),
                    right_field: "buyer".to_owned(),
                }],
            }),
        )
    }

    fn forward_join_ir(pair: &CheckedCatalogPair, kind: JoinKind) -> QueryIrV2 {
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
            authorized_relations: BTreeSet::from(["Customer".to_owned(), "Order".to_owned()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        }
    }

    fn build_trust_and_verifier() -> (TrustSnapshot, String, OfflineJoinWitnessVerifier) {
        let mut verifier = OfflineJoinWitnessVerifier::new();
        let active_key_digest = verifier
            .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
            .expect("register active key");
        let revoked_key_digest = verifier
            .register_key(REVOKED_KEY_ID, KEN_HMAC_SHA256_ALG, REVOKED_SECRET_HEX)
            .expect("register revoked key");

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
            snapshot_id: "trust-v03-2026".to_owned(),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![
                TrustedAuthority {
                    issuer_id: ISSUER_ID.to_owned(),
                    scope: scope.clone(),
                    pinned_keys: vec![TrustedKey {
                        key_id: KEY_ID.to_owned(),
                        algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                        key_digest: active_key_digest,
                        status: KeyStatus::Active,
                    }],
                    valid_from: Some(VALID_FROM.to_owned()),
                    valid_until: Some(VALID_UNTIL.to_owned()),
                    revoked: false,
                },
                TrustedAuthority {
                    issuer_id: REVOKED_ISSUER_ID.to_owned(),
                    scope,
                    pinned_keys: vec![TrustedKey {
                        key_id: REVOKED_KEY_ID.to_owned(),
                        algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                        key_digest: revoked_key_digest,
                        status: KeyStatus::Revoked,
                    }],
                    valid_from: Some(VALID_FROM.to_owned()),
                    valid_until: Some(VALID_UNTIL.to_owned()),
                    revoked: true,
                },
            ],
            revoked_issuers: vec![REVOKED_ISSUER_ID.to_owned()],
            revoked_key_ids: vec![REVOKED_KEY_ID.to_owned()],
            snapshot_digest: None,
        };
        let digest = trust_snapshot_digest_hex(&snapshot).expect("snapshot digest");
        (snapshot, digest, verifier)
    }

    fn build_provider(
        cut: &str,
        customers: Vec<SegmentRow>,
        orders: Vec<SegmentRow>,
    ) -> CutBoundJoinProvider {
        let mut provider = CutBoundJoinProvider::new(
            PROVIDER_KIND,
            NAMESPACE,
            cut,
            ts(CUT_TIME),
            RESOLVER_VERSION,
            BRANCH_MAIN,
        )
        .expect("build cut-bound join provider");
        provider
            .insert_relation("Customer", customers)
            .expect("insert Customer");
        provider
            .insert_relation("Order", orders)
            .expect("insert Order");
        provider
    }

    fn build_subset_witness(
        base: &JoinMatchWitness,
        keep: &[JoinKeyTuple],
        harness: &Harness,
    ) -> (JoinMatchWitness, JoinMatchWitnessProof) {
        let mut subset = base.clone();
        subset.witness_digest = None;
        subset.key_multiplicities.retain(|m| keep.contains(&m.key));
        let keys: Vec<JoinKeyTuple> = subset
            .key_multiplicities
            .iter()
            .map(|m| m.key.clone())
            .collect();
        subset.demanded_keys_digest = compute_demanded_keys_digest(
            &subset.ordered_subjects[0].relation,
            &subset.ordered_subjects[1].relation,
            &subset.key_domains,
            &subset.left_predicates_digest,
            &keys,
        )
        .expect("subset demanded keys digest");
        let proof = harness.resign_match(&subset);
        (subset, proof)
    }

    /// Deterministic `SplitMix64` PRNG for seeded fuzz/stress tests.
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

    mod golden {
        use super::*;

        #[test]
        fn full_and_key_scoped_witnesses_establish_reverse_anti_over_a_b_c_with_multiplicities_2_0_0()
         {
            let fixture = load_fixture();
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let left_subject = subject_binding("Customer", CUT_A);
            let right_subject = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);

            assert_eq!(
                fixture["catalogs"]["baseDigest"].as_str(),
                Some(h.pair.base_digest())
            );
            assert_eq!(
                fixture["catalogs"]["companionDigest"].as_str(),
                Some(h.pair.companion_digest())
            );

            for mode in [
                JoinMatchCoverageMode::FullRightRelation,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            ] {
                let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
                let spy = CountingJoinProvider::new(&raw);
                let produced = h.produce_reverse_anti(&ir, &spy, mode);
                assert_eq!(
                    (produced.left_scan_count, produced.right_scan_count),
                    (1, 1)
                );
                assert_eq!(spy.total_scans(), 2);

                let outcome = h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT);
                assert_eq!(spy.total_scans(), 2, "admission must execute zero scans");
                assert_eq!(outcome.status(), CoverageDecisionStatus::Established);

                let ctx = outcome.as_admitted().expect("admitted join context");
                assert_eq!(ctx.coverage_mode(), mode);
                assert_eq!(ctx.left_filtered_row_count(), 3);
                assert_eq!(
                    ctx.demanded_keys(),
                    &[str_key("A"), str_key("B"), str_key("C")]
                );
                assert_eq!(ctx.key_multiplicity(&str_key("A")), Some(2));
                assert_eq!(ctx.key_multiplicity(&str_key("B")), Some(0));
                assert_eq!(ctx.key_multiplicity(&str_key("C")), Some(0));
                assert_eq!(ctx.obligations().len(), 2);
                assert!(
                    ctx.obligations()
                        .iter()
                        .all(|o| o.status == ObligationStatus::Established)
                );

                let cancelled = AtomicBool::new(false);
                let pinned = h.pinned_pair();
                let contracts = CheckedJoinDispatchContracts {
                    left_subject: &left_subject,
                    right_subject: &right_subject,
                    catalog_pair: &pinned,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot_digest: &h.snapshot_digest,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    dispatch_time: ts(DISPATCH_TIME),
                    cancelled: &cancelled,
                };
                revalidate_join_dispatch(ctx, &ir, &contracts)
                    .expect("dispatch recheck passes for matching contracts");
                let dispatched =
                    dispatch_checked_join(ctx, &ir, &contracts, |c| c.binding_digest().to_owned())
                        .expect("dispatch closure runs");
                assert_eq!(dispatched, ctx.binding_digest());
            }
        }

        #[test]
        fn proven_empty_left_input_requires_zero_right_scans() {
            let h = Harness::new();

            // Case 1: Empty Customer relation.
            let ir_empty = reverse_anti_ir(&h.pair);
            let raw_empty = build_provider(CUT_A, Vec::new(), rfc11_orders());
            let spy_empty = CountingJoinProvider::new(&raw_empty);
            let produced_empty = h.produce_reverse_anti(
                &ir_empty,
                &spy_empty,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            assert_eq!(
                (
                    produced_empty.left_scan_count,
                    produced_empty.right_scan_count
                ),
                (1, 0)
            );
            assert_eq!(spy_empty.scans_for("Customer"), 1);
            assert_eq!(spy_empty.scans_for("Order"), 0);
            assert_eq!(
                produced_empty.match_witness.coverage_mode,
                JoinMatchCoverageMode::EmptyLeftNoScan
            );

            let out_empty =
                h.admit_reverse_anti(&ir_empty, &produced_empty, JoinCoverageBudget::DEFAULT);
            let ctx = out_empty.as_admitted().expect("empty left admits");
            assert_eq!(ctx.demanded_keys(), []);
            assert_eq!(ctx.left_filtered_row_count(), 0);
            assert_eq!(spy_empty.scans_for("Order"), 0);

            // Case 2: Non-empty Customer relation filtered to empty L by local left predicate.
            let ir_filtered = reverse_anti_filtered_left_ir(&h.pair, "ap-south");
            let raw_nonempty = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy_filtered = CountingJoinProvider::new(&raw_nonempty);
            let produced_filtered = h.produce_reverse_anti(
                &ir_filtered,
                &spy_filtered,
                JoinMatchCoverageMode::FullRightRelation,
            );
            assert_eq!(
                (
                    produced_filtered.left_scan_count,
                    produced_filtered.right_scan_count
                ),
                (1, 0)
            );
            assert_eq!(spy_filtered.scans_for("Order"), 0);
            let out_filtered = h.admit_reverse_anti(
                &ir_filtered,
                &produced_filtered,
                JoinCoverageBudget::DEFAULT,
            );
            assert_eq!(out_filtered.status(), CoverageDecisionStatus::Established);
            assert_eq!(spy_filtered.scans_for("Order"), 0);
        }

        #[test]
        fn forward_left_excludes_null_buyer_and_is_canonical_under_row_permutation() {
            let h = Harness::new();
            let ir = forward_join_ir(&h.pair, JoinKind::Left);
            let left_subject = subject_binding("Order", CUT_A);
            let right_subject = subject_binding("Customer", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Left, JoinDirection::Forward);
            let prod_auth = h.producer_auth();
            let cancelled = AtomicBool::new(false);

            let raw1 = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy1 = CountingJoinProvider::new(&raw1);
            let produced1 = produce_join_evidence(
                &JoinProducerRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left_subject,
                    right_subject: &right_subject,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &prod_auth,
                    cancelled: &cancelled,
                },
                &spy1,
            )
            .expect("produce forward left evidence");

            let out = h.admit_with(
                &ir,
                &left_subject,
                &right_subject,
                &join_auth,
                &h.auth,
                &produced1,
                JoinCoverageBudget::DEFAULT,
            );
            let ctx = out.as_admitted().expect("forward left must admit");
            assert_eq!(ctx.left_filtered_row_count(), 3);
            assert_eq!(ctx.demanded_keys(), &[str_key("A")]);
            assert_eq!(ctx.key_multiplicity(&str_key("A")), Some(1));

            let mut rev_customers = rfc11_customers();
            rev_customers.reverse();
            let mut rev_orders = rfc11_orders();
            rev_orders.reverse();
            let raw2 = build_provider(CUT_A, rev_customers, rev_orders);
            let spy2 = CountingJoinProvider::new(&raw2);
            let produced2 = produce_join_evidence(
                &JoinProducerRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left_subject,
                    right_subject: &right_subject,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &prod_auth,
                    cancelled: &cancelled,
                },
                &spy2,
            )
            .expect("produce reversed forward left evidence");
            assert_eq!(
                produced1.match_witness.demanded_keys_digest,
                produced2.match_witness.demanded_keys_digest
            );
            assert_eq!(
                join_match_witness_digest_hex(
                    &produced1.match_witness,
                    &JoinCoverageBudget::DEFAULT
                )
                .expect("digest 1"),
                join_match_witness_digest_hex(
                    &produced2.match_witness,
                    &JoinCoverageBudget::DEFAULT
                )
                .expect("digest 2")
            );
        }

        #[test]
        fn json_roundtrip_preserves_canonical_join_match_witness_digest() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);
            let bytes = canonical_join_match_witness_bytes(
                &produced.match_witness,
                &JoinCoverageBudget::DEFAULT,
            )
            .expect("canonical bytes");
            let json_str = String::from_utf8(bytes).expect("utf-8 json");
            let decoded = decode_join_match_witness_json(&json_str, &JoinCoverageBudget::DEFAULT)
                .expect("decode witness json");
            assert_eq!(decoded.format, JOIN_MATCH_WITNESS_DOMAIN);
            assert_eq!(
                join_match_witness_digest_hex(&decoded, &JoinCoverageBudget::DEFAULT)
                    .expect("decoded digest"),
                join_match_witness_digest_hex(
                    &produced.match_witness,
                    &JoinCoverageBudget::DEFAULT
                )
                .expect("original digest")
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn omitting_b_gives_requires_evidence_even_with_valid_witness_for_a() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            // Case 1: Remove ONLY zero-match key B (valid witness for A and C).
            let (wit_ac, proof_ac) =
                build_subset_witness(&produced.match_witness, &[str_key("A"), str_key("C")], &h);
            let out_b = h.admit_custom_match(
                &ir,
                &produced,
                RightMatchEvidence::Witnessed {
                    witness: &wit_ac,
                    proof: &proof_ac,
                    full_right_coverage: None,
                },
                ts(EVAL_TIME),
            );
            assert_eq!(out_b.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(run_if_join_checked_admitted(&out_b, |_| ()).is_none());
            assert!(matches!(
                out_b,
                CheckedJoinAdmissionOutcome::RequiresEvidence { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageGapReason::MissingDemandedKeys { missing_keys }
                            if missing_keys == &[str_key("B")]
                    ))
            ));

            // Case 2: Valid witness covering ONLY surviving match A (omitting B and C).
            let (wit_a, proof_a) =
                build_subset_witness(&produced.match_witness, &[str_key("A")], &h);
            let out_a = h.admit_custom_match(
                &ir,
                &produced,
                RightMatchEvidence::Witnessed {
                    witness: &wit_a,
                    proof: &proof_a,
                    full_right_coverage: None,
                },
                ts(EVAL_TIME),
            );
            assert_eq!(out_a.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(matches!(
                out_a,
                CheckedJoinAdmissionOutcome::RequiresEvidence { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageGapReason::MissingDemandedKeys { missing_keys }
                            if missing_keys == &[str_key("B"), str_key("C")]
                    ))
            ));
        }

        #[test]
        fn mismatched_cut_with_same_timestamp_gives_rejected() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let left_a = subject_binding("Customer", CUT_A);
            let right_b_same_ts = subject_binding("Order", CUT_B);
            assert_eq!(left_a.cut_timestamp, right_b_same_ts.cut_timestamp);
            assert_ne!(left_a.native_cut_digest, right_b_same_ts.native_cut_digest);

            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            // Request subjects misaligned with identical timestamp.
            let out_req = h.admit_with(
                &ir,
                &left_a,
                &right_b_same_ts,
                &join_auth,
                &h.auth,
                &produced,
                JoinCoverageBudget::DEFAULT,
            );
            assert_eq!(out_req.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                out_req,
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::MisalignedCut { same_timestamp: true, .. }
                    ))
            ));

            // Witness right subject carries CUT_B with identical timestamp.
            let mut skewed = produced.match_witness.clone();
            skewed.witness_digest = None;
            skewed.ordered_subjects[1].native_cut_digest = CUT_B.to_owned();
            let skewed_proof = h.resign_match(&skewed);
            let out_wit = h.admit_custom_match(
                &ir,
                &produced,
                RightMatchEvidence::Witnessed {
                    witness: &skewed,
                    proof: &skewed_proof,
                    full_right_coverage: None,
                },
                ts(EVAL_TIME),
            );
            assert_eq!(out_wit.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                out_wit,
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::MisalignedCut { same_timestamp: true, .. }
                    ))
            ));
        }

        #[test]
        fn duplicate_forward_target_gives_rejected() {
            let h = Harness::new();
            let left_subject = subject_binding("Order", CUT_A);
            let right_subject = subject_binding("Customer", CUT_A);
            let prod_auth = h.producer_auth();

            for kind in [JoinKind::Inner, JoinKind::Left, JoinKind::Anti] {
                let ir = forward_join_ir(&h.pair, kind);
                let join_auth =
                    JoinAuthorizationPolicy::allow("purchase", kind, JoinDirection::Forward);
                let raw = build_provider(CUT_A, duplicate_target_customers(), rfc11_orders());
                let spy = CountingJoinProvider::new(&raw);
                let cancelled = AtomicBool::new(false);

                for mode in [
                    JoinMatchCoverageMode::FullRightRelation,
                    JoinMatchCoverageMode::KeyScopedMultiplicities,
                ] {
                    let produced = produce_join_evidence(
                        &JoinProducerRequest {
                            ir: &ir,
                            catalog_pair: &h.pair,
                            left_subject: &left_subject,
                            right_subject: &right_subject,
                            join_authorization: &join_auth,
                            checked_authorization: &h.auth,
                            desired_mode: mode,
                            budget: JoinCoverageBudget::DEFAULT,
                            producer_auth: &prod_auth,
                            cancelled: &cancelled,
                        },
                        &spy,
                    )
                    .expect("producer records observed multiplicity 2");

                    assert_eq!(
                        produced.match_witness.key_multiplicities[0].right_match_count,
                        2
                    );
                    let out = h.admit_with(
                        &ir,
                        &left_subject,
                        &right_subject,
                        &join_auth,
                        &h.auth,
                        &produced,
                        JoinCoverageBudget::DEFAULT,
                    );
                    assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
                    assert!(matches!(
                        out,
                        CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                            if reasons.iter().any(|r| matches!(
                                r,
                                JoinCoverageRejectionReason::ForwardCardinalityViolation {
                                    key,
                                    observed_multiplicity: 2,
                                } if *key == str_key("A")
                            ))
                    ));
                }
            }
        }

        #[test]
        fn missing_witness_unverified_issuer_revoked_issuer_and_empty_left_auth_gate() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            // Missing match witness => RequiresEvidence.
            assert_eq!(
                h.admit_custom_match(&ir, &produced, RightMatchEvidence::Missing, ts(EVAL_TIME))
                    .status(),
                CoverageDecisionStatus::RequiresEvidence
            );

            // Nonempty issuer without cryptographic proof => RequiresEvidence (no v1 upgrade).
            assert_eq!(
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &produced.match_witness,
                        proof: &JoinMatchWitnessProof::None,
                        full_right_coverage: None,
                    },
                    ts(EVAL_TIME),
                )
                .status(),
                CoverageDecisionStatus::RequiresEvidence
            );

            // Unknown issuer authority => RequiresEvidence.
            let mut unknown_wit = produced.match_witness.clone();
            unknown_wit.witness_digest = None;
            unknown_wit.authority_ref.issuer_id = UNKNOWN_ISSUER_ID.to_owned();
            let unknown_proof = h.resign_match(&unknown_wit);
            assert_eq!(
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &unknown_wit,
                        proof: &unknown_proof,
                        full_right_coverage: None,
                    },
                    ts(EVAL_TIME),
                )
                .status(),
                CoverageDecisionStatus::RequiresEvidence
            );

            // Revoked issuer authority => Rejected.
            let mut revoked_wit = produced.match_witness.clone();
            revoked_wit.witness_digest = None;
            revoked_wit.authority_ref.issuer_id = REVOKED_ISSUER_ID.to_owned();
            let revoked_proof = JoinMatchWitnessProof::Attestation(
                OfflineJoinWitnessVerifier::sign_match_attestation(
                    &revoked_wit,
                    &h.snapshot_digest,
                    AUDIENCE,
                    REVOKED_KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    REVOKED_SECRET_HEX,
                    &JoinCoverageBudget::DEFAULT,
                )
                .expect("sign with revoked key"),
            );
            assert_eq!(
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &revoked_wit,
                        proof: &revoked_proof,
                        full_right_coverage: None,
                    },
                    ts(EVAL_TIME),
                )
                .status(),
                CoverageDecisionStatus::Rejected
            );

            // Empty left still requires relationship authorization (zero scans on unauthorized).
            let raw_empty = build_provider(CUT_A, Vec::new(), rfc11_orders());
            let spy_empty = CountingJoinProvider::new(&raw_empty);
            let deny_all = JoinAuthorizationPolicy::deny_all();
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let prod_auth = h.producer_auth();
            let cancelled = AtomicBool::new(false);
            let err = produce_join_evidence(
                &JoinProducerRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &deny_all,
                    checked_authorization: &h.auth,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &prod_auth,
                    cancelled: &cancelled,
                },
                &spy_empty,
            )
            .expect_err("unauthorized relationship fails even on empty left");
            assert!(matches!(err, JoinCoverageError::TypeCheck(_)));
            assert_eq!(spy_empty.total_scans(), 0);
        }

        #[test]
        fn binding_replay_rejects_changed_scope_namespace_branch_resolver_and_catalog() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            let test_mutation = |mutate: &dyn Fn(&mut JoinMatchWitness)| {
                let mut mutated = produced.match_witness.clone();
                mutated.witness_digest = None;
                mutate(&mut mutated);
                let proof = h.resign_match(&mutated);
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &mutated,
                        proof: &proof,
                        full_right_coverage: None,
                    },
                    ts(EVAL_TIME),
                )
            };

            let alt_scope = ScopeBinding::new(AUDIENCE, ALT_POPULATION_SCOPE).expect("alt scope");
            assert!(matches!(
                test_mutation(&|w| w.scope_digest = alt_scope.scope_digest().to_owned()),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::BindingMismatch { field: "scopeDigest", .. }
                    ))
            ));
            assert!(matches!(
                test_mutation(&|w| {
                    w.ordered_subjects[0].namespace = ALT_NAMESPACE.to_owned();
                    w.ordered_subjects[1].namespace = ALT_NAMESPACE.to_owned();
                }),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::OrderedSubjectMismatch { field: "namespace", .. }
                    ))
            ));
            assert!(matches!(
                test_mutation(&|w| {
                    w.ordered_subjects[0].branch_id = BRANCH_REHEARSAL.to_owned();
                    w.ordered_subjects[1].branch_id = BRANCH_REHEARSAL.to_owned();
                }),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::OrderedSubjectMismatch { field: "branchId", .. }
                    ))
            ));
            assert!(matches!(
                test_mutation(&|w| {
                    w.ordered_subjects[0].resolver_version = ALT_RESOLVER_VERSION.to_owned();
                    w.ordered_subjects[1].resolver_version = ALT_RESOLVER_VERSION.to_owned();
                }),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::OrderedSubjectMismatch { field: "resolverVersion", .. }
                    ))
            ));
            assert!(matches!(
                test_mutation(&|w| w.base_catalog_digest = ALT_BASE_DIGEST.to_owned()),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::BindingMismatch { field: "baseCatalogDigest", .. }
                    ))
            ));
        }

        #[test]
        fn binding_replay_rejects_changed_predicate_key_domain_and_obligation() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            // Changed right predicate.
            let filtered_right_ir = reverse_anti_filtered_right_ir(&h.pair, 150);
            let produced_filtered = h.produce_reverse_anti(
                &filtered_right_ir,
                &spy,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            assert!(matches!(
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &produced_filtered.match_witness,
                        proof: &produced_filtered.match_proof,
                        full_right_coverage: None,
                    },
                    ts(EVAL_TIME),
                ),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::PredicateMismatch { .. }
                    ))
            ));

            // Changed key domain.
            let mut dom_mut = produced.match_witness.clone();
            dom_mut.witness_digest = None;
            dom_mut.key_domains[0].identity_domain = "storeB.customer/v1".to_owned();
            let keys: Vec<JoinKeyTuple> = dom_mut
                .key_multiplicities
                .iter()
                .map(|m| m.key.clone())
                .collect();
            dom_mut.demanded_keys_digest = compute_demanded_keys_digest(
                "Customer",
                "Order",
                &dom_mut.key_domains,
                &dom_mut.left_predicates_digest,
                &keys,
            )
            .expect("recomputed demanded keys digest");
            let dom_proof = h.resign_match(&dom_mut);
            assert!(matches!(
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &dom_mut,
                        proof: &dom_proof,
                        full_right_coverage: None,
                    },
                    ts(EVAL_TIME),
                ),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::KeyDomainMismatch { pair_index: 0, .. }
                    ))
            ));

            // Changed obligation ID.
            let mut obl_mut = produced.match_witness.clone();
            obl_mut.witness_digest = None;
            obl_mut.obligation_id = "join.coverage.match:other:reverse:Order".to_owned();
            let obl_proof = h.resign_match(&obl_mut);
            assert!(matches!(
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &obl_mut,
                        proof: &obl_proof,
                        full_right_coverage: None,
                    },
                    ts(EVAL_TIME),
                ),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::ObligationIdMismatch { .. }
                    ))
            ));
        }

        #[test]
        fn expired_window_requires_evidence_and_false_empty_left_claim_rejects() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            // Expired effective window => RequiresEvidence.
            assert!(matches!(
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &produced.match_witness,
                        proof: &produced.match_proof,
                        full_right_coverage: None,
                    },
                    ts(EXPIRED_TIME),
                ),
                CheckedJoinAdmissionOutcome::RequiresEvidence { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageGapReason::StaleEffectiveWindow { .. }
                    ))
            ));

            // EmptyLeftNoScan claimed when verified L has 3 rows => Rejected.
            let mut fake_empty = produced.match_witness.clone();
            fake_empty.witness_digest = None;
            fake_empty.coverage_mode = JoinMatchCoverageMode::EmptyLeftNoScan;
            fake_empty.left_filtered_row_count = 0;
            fake_empty.key_multiplicities.clear();
            fake_empty.demanded_keys_digest = compute_demanded_keys_digest(
                "Customer",
                "Order",
                &fake_empty.key_domains,
                &fake_empty.left_predicates_digest,
                &[],
            )
            .expect("empty digest");
            let fake_empty_proof = h.resign_match(&fake_empty);
            assert!(matches!(
                h.admit_custom_match(
                    &ir,
                    &produced,
                    RightMatchEvidence::Witnessed {
                        witness: &fake_empty,
                        proof: &fake_empty_proof,
                        full_right_coverage: None,
                    },
                    ts(EVAL_TIME),
                ),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::EmptyLeftClaimContradicted {
                            observed_left_rows: 3
                        }
                    ))
            ));
        }

        #[test]
        fn dispatch_recheck_blocks_cut_branch_plan_and_policy_drift() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);
            let out = h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT);
            let ctx = out.as_admitted().expect("admitted context");
            let pinned = h.pinned_pair();
            let cancelled = AtomicBool::new(false);

            let right_cut_b = subject_binding("Order", CUT_B);
            let base = CheckedJoinDispatchContracts {
                left_subject: &left,
                right_subject: &right,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &h.auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &cancelled,
            };

            let mut cut_drift = base;
            cut_drift.right_subject = &right_cut_b;
            assert!(matches!(
                revalidate_join_dispatch(ctx, &ir, &cut_drift),
                Err(JoinDispatchError::MisalignedCut {
                    same_timestamp: true,
                    ..
                })
            ));

            let mut left_reh = left.clone();
            let mut right_reh = right.clone();
            left_reh.branch_id = BRANCH_REHEARSAL.to_owned();
            right_reh.branch_id = BRANCH_REHEARSAL.to_owned();
            let mut branch_drift = base;
            branch_drift.left_subject = &left_reh;
            branch_drift.right_subject = &right_reh;
            assert!(matches!(
                revalidate_join_dispatch(ctx, &ir, &branch_drift),
                Err(JoinDispatchError::SubjectMismatch {
                    field: "branchId",
                    ..
                })
            ));

            let filtered_ir = reverse_anti_filtered_right_ir(&h.pair, 150);
            assert!(matches!(
                revalidate_join_dispatch(ctx, &filtered_ir, &base),
                Err(JoinDispatchError::PlanMismatch { .. })
            ));

            let mut policy_drift = base;
            policy_drift.admission_policy_digest = ALT_ADMISSION_POLICY_DIGEST;
            assert!(matches!(
                revalidate_join_dispatch(ctx, &ir, &policy_drift),
                Err(JoinDispatchError::ContractMismatch { .. })
            ));
        }

        #[test]
        fn dispatch_recheck_blocks_expiry_revoked_grants_and_cancellation() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);
            let out = h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT);
            let ctx = out.as_admitted().expect("admitted context");
            let pinned = h.pinned_pair();
            let cancelled = AtomicBool::new(false);
            let base = CheckedJoinDispatchContracts {
                left_subject: &left,
                right_subject: &right,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &h.auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &cancelled,
            };

            let mut expired = base;
            expired.dispatch_time = ts(EXPIRED_TIME);
            assert!(matches!(
                revalidate_join_dispatch(ctx, &ir, &expired),
                Err(JoinDispatchError::StaleAdmissionToken { .. })
            ));

            let mut denied_auth = h.auth.clone();
            denied_auth.grant = AudienceGrant::Denied;
            let mut denied_contracts = base;
            denied_contracts.checked_authorization = &denied_auth;
            assert!(matches!(
                revalidate_join_dispatch(ctx, &ir, &denied_contracts),
                Err(JoinDispatchError::AccessDenied { .. })
            ));

            let deny_join = JoinAuthorizationPolicy::deny_all();
            let mut unauth_join = base;
            unauth_join.join_authorization = &deny_join;
            assert!(matches!(
                revalidate_join_dispatch(ctx, &ir, &unauth_join),
                Err(JoinDispatchError::UnauthorizedRelationship { .. })
            ));

            let cancelled_true = AtomicBool::new(true);
            let mut cancel_contracts = base;
            cancel_contracts.cancelled = &cancelled_true;
            let mut invoked = false;
            let err = dispatch_checked_join(ctx, &ir, &cancel_contracts, |_| invoked = true)
                .expect_err("cancelled dispatch fails");
            assert!(matches!(err, JoinDispatchError::Cancelled));
            assert!(!invoked);
        }

        #[test]
        fn exceeding_distinct_key_or_witness_byte_limit_by_one_rejects() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            assert_eq!(
                h.admit_reverse_anti(
                    &ir,
                    &produced,
                    JoinCoverageBudget {
                        max_distinct_keys: 3,
                        ..JoinCoverageBudget::DEFAULT
                    },
                )
                .status(),
                CoverageDecisionStatus::Established
            );
            assert!(matches!(
                h.admit_reverse_anti(
                    &ir,
                    &produced,
                    JoinCoverageBudget {
                        max_distinct_keys: 2,
                        ..JoinCoverageBudget::DEFAULT
                    },
                ),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::LimitExceeded {
                            limit: "maxDistinctKeys",
                            observed: 3,
                            max: 2,
                        }
                    ))
            ));

            let exact_bytes = canonical_join_match_witness_bytes(
                &produced.match_witness,
                &JoinCoverageBudget::DEFAULT,
            )
            .expect("canonical bytes")
            .len();
            assert_eq!(
                h.admit_reverse_anti(
                    &ir,
                    &produced,
                    JoinCoverageBudget {
                        max_witness_bytes: exact_bytes,
                        ..JoinCoverageBudget::DEFAULT
                    },
                )
                .status(),
                CoverageDecisionStatus::Established
            );
            assert!(matches!(
                h.admit_reverse_anti(
                    &ir,
                    &produced,
                    JoinCoverageBudget {
                        max_witness_bytes: exact_bytes - 1,
                        ..JoinCoverageBudget::DEFAULT
                    },
                ),
                CheckedJoinAdmissionOutcome::Rejected { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageRejectionReason::LimitExceeded {
                            limit: "maxWitnessBytes",
                            observed,
                            max,
                        } if *observed == exact_bytes && *max == exact_bytes - 1
                    ))
            ));
        }

        #[test]
        fn seeded_fuzz_remove_keys_replay_scopes_and_budget_edges() {
            const SEED: u64 = 0x5630_334A_3034_2026;
            let mut rng = SplitMix64::new(SEED);
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);

            for case_idx in 0..24 {
                let n_customers = 2 + rng.next_usize(6);
                let customers: Vec<SegmentRow> = (0..n_customers)
                    .map(|i| customer_row(&format!("C{i:02}"), "us-east"))
                    .collect();
                let n_orders = rng.next_usize(10);
                let orders: Vec<SegmentRow> = (0..n_orders)
                    .map(|j| {
                        let pick = rng.next_usize(n_customers + 2);
                        let buyer = (pick < n_customers).then(|| format!("C{pick:02}"));
                        order_row(&format!("O{j:02}"), buyer.as_deref(), 100)
                    })
                    .collect();

                let raw = build_provider(CUT_A, customers, orders);
                let spy = CountingJoinProvider::new(&raw);
                let produced = h.produce_reverse_anti(
                    &ir,
                    &spy,
                    JoinMatchCoverageMode::KeyScopedMultiplicities,
                );
                assert_eq!(
                    h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT)
                        .status(),
                    CoverageDecisionStatus::Established,
                    "seed {SEED} case {case_idx}"
                );

                // Drop one random key => RequiresEvidence.
                let drop_idx = rng.next_usize(n_customers);
                let dropped = str_key(&format!("C{drop_idx:02}"));
                let keep: Vec<JoinKeyTuple> = produced
                    .match_witness
                    .key_multiplicities
                    .iter()
                    .filter(|m| m.key != dropped)
                    .map(|m| m.key.clone())
                    .collect();
                let (partial, partial_proof) =
                    build_subset_witness(&produced.match_witness, &keep, &h);
                assert_eq!(
                    h.admit_custom_match(
                        &ir,
                        &produced,
                        RightMatchEvidence::Witnessed {
                            witness: &partial,
                            proof: &partial_proof,
                            full_right_coverage: None,
                        },
                        ts(EVAL_TIME),
                    )
                    .status(),
                    CoverageDecisionStatus::RequiresEvidence,
                    "seed {SEED} case {case_idx} dropped {dropped:?}"
                );

                // Replay under changed audience/scope => Rejected.
                let mut alt_auth = h.auth.clone();
                alt_auth.audience = ALT_AUDIENCE.to_owned();
                alt_auth.population_scope = format!("scope-alt-{case_idx}");
                assert_eq!(
                    h.admit_with(
                        &ir,
                        &left,
                        &right,
                        &join_auth,
                        &alt_auth,
                        &produced,
                        JoinCoverageBudget::DEFAULT,
                    )
                    .status(),
                    CoverageDecisionStatus::Rejected
                );

                // Exceed max_distinct_keys by 1 => Rejected.
                assert_eq!(
                    h.admit_reverse_anti(
                        &ir,
                        &produced,
                        JoinCoverageBudget {
                            max_distinct_keys: n_customers - 1,
                            ..JoinCoverageBudget::DEFAULT
                        },
                    )
                    .status(),
                    CoverageDecisionStatus::Rejected
                );
            }

            let (empty_digest, _) = canonical_segment_rows_digest_hex(&[]).expect("empty digest");
            let dummy = JoinKeyMultiplicity {
                key: str_key("Z"),
                right_match_count: 0,
                right_bag_digest: empty_digest,
            };
            assert_eq!(dummy.right_match_count, 0);
        }

        #[test]
        fn local_reconstruction_requires_registered_inventory_and_establishes_when_present() {
            let mut h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let inv_digest = "a".repeat(64);
            let prefix_digest = "b".repeat(64);
            let rec_auth = JoinEvidenceProducerAuth {
                issuer_id: ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: h.snapshot_digest.clone(),
                valid_from: ts(VALID_FROM),
                valid_until: ts(VALID_UNTIL),
                signing_mode: JoinProducerSigningMode::Reconstructed {
                    authoritative_inventory_digest: inv_digest.clone(),
                    verified_prefix_digests: vec![prefix_digest.clone()],
                },
            };
            let cancelled = AtomicBool::new(false);
            let produced = produce_join_evidence(
                &JoinProducerRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &rec_auth,
                    cancelled: &cancelled,
                },
                &spy,
            )
            .expect("produce reconstructed evidence");

            assert_eq!(
                h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT)
                    .status(),
                CoverageDecisionStatus::RequiresEvidence
            );

            let (left_digest, _) =
                canonical_segment_rows_digest_hex(&produced.left_rows).expect("left digest");
            h.verifier
                .register_coverage_inventory(AuthoritativeInventoryRecord {
                    inventory_digest: inv_digest.clone(),
                    provider_kind: PROVIDER_KIND.to_owned(),
                    namespace: NAMESPACE.to_owned(),
                    native_cut_digest: CUT_A.to_owned(),
                    layer: Layer::Silver,
                    relation: "Customer".to_owned(),
                    claim_kind: CompletenessKind::CompleteRelation,
                    domain: PopulationDomain {
                        equalities: Vec::new(),
                        key_sets: Vec::new(),
                        intervals: Vec::new(),
                        null_constraints: Vec::new(),
                        temporal_role: None,
                        unrestricted: true,
                    },
                    verified_prefix_digests: vec![prefix_digest.clone()],
                    resolved_segment_digests: vec![left_digest],
                })
                .expect("register left inventory");
            let right_digests: Vec<String> = produced
                .match_witness
                .key_multiplicities
                .iter()
                .map(|m| m.right_bag_digest.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            h.verifier
                .register_match_inventory(JoinMatchInventoryRecord {
                    inventory_digest: inv_digest,
                    provider_kind: PROVIDER_KIND.to_owned(),
                    namespace: NAMESPACE.to_owned(),
                    native_cut_digest: CUT_A.to_owned(),
                    branch_id: BRANCH_MAIN.to_owned(),
                    right_relation: "Order".to_owned(),
                    verified_prefix_digests: vec![prefix_digest],
                    resolved_right_digests: right_digests,
                })
                .expect("register match inventory");

            assert_eq!(
                h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT)
                    .status(),
                CoverageDecisionStatus::Established
            );
        }

        #[test]
        fn withheld_key_requires_evidence_and_embedded_key_rejects_with_redacted_diagnostics() {
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            // Withheld/redacted left key field (absent from map, NOT SQL NULL) => RequiresEvidence.
            let mut withheld_rows = produced.left_rows.clone();
            withheld_rows[1].values.remove("id");
            let withheld_out = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot: &h.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts(EVAL_TIME),
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &produced.left_witness,
                        proof: &produced.left_proof,
                        rows: &withheld_rows,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &produced.match_witness,
                        proof: &produced.match_proof,
                        full_right_coverage: None,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &h.verifier,
                &h.verifier,
            );
            assert!(matches!(
                withheld_out,
                CheckedJoinAdmissionOutcome::RequiresEvidence { ref reasons, .. }
                    if reasons.iter().any(|r| matches!(
                        r,
                        JoinCoverageGapReason::WithheldKeyField { field_id, row_index: 1, .. }
                            if field_id == "id"
                    ))
            ));

            // Embedded self-authorizing key => Rejected + redacted generic diagnostic.
            let JoinMatchWitnessProof::Attestation(mut bad_proof) = produced.match_proof.clone()
            else {
                panic!("expected attestation proof");
            };
            bad_proof.embedded_key_material = Some("deadbeef".to_owned());
            let mut redacted_auth = h.auth.clone();
            redacted_auth.disclosure_policy = DiagnosticDisclosurePolicy::RedactedGeneric;
            let embedded_out = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &redacted_auth,
                    trust_snapshot: &h.snapshot,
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
                        proof: &JoinMatchWitnessProof::Attestation(bad_proof),
                        full_right_coverage: None,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &h.verifier,
                &h.verifier,
            );
            assert_eq!(embedded_out.status(), CoverageDecisionStatus::Rejected);
            let diag = embedded_out.consumer_diagnostic();
            assert!(diag.redacted);
            assert_eq!(diag.code, "UNAVAILABLE");
            assert!(!diag.message.contains("Customer"));
            assert!(!diag.message.contains("Order"));
        }

        fn register_unrestricted_inventory(
            verifier: &mut OfflineJoinWitnessVerifier,
            inv_digest: &str,
            prefix_digest: &str,
            relation: &str,
            seg_digest: String,
        ) {
            verifier
                .register_coverage_inventory(AuthoritativeInventoryRecord {
                    inventory_digest: inv_digest.to_owned(),
                    provider_kind: PROVIDER_KIND.to_owned(),
                    namespace: NAMESPACE.to_owned(),
                    native_cut_digest: CUT_A.to_owned(),
                    layer: Layer::Silver,
                    relation: relation.to_owned(),
                    claim_kind: CompletenessKind::CompleteRelation,
                    domain: PopulationDomain {
                        equalities: Vec::new(),
                        key_sets: Vec::new(),
                        intervals: Vec::new(),
                        null_constraints: Vec::new(),
                        temporal_role: None,
                        unrestricted: true,
                    },
                    verified_prefix_digests: vec![prefix_digest.to_owned()],
                    resolved_segment_digests: vec![seg_digest],
                })
                .expect("register coverage inventory");
        }

        fn register_order_match_inventory(
            verifier: &mut OfflineJoinWitnessVerifier,
            inv_digest: &str,
            prefix_digest: &str,
            resolved_right_digests: Vec<String>,
        ) {
            verifier
                .register_match_inventory(JoinMatchInventoryRecord {
                    inventory_digest: inv_digest.to_owned(),
                    provider_kind: PROVIDER_KIND.to_owned(),
                    namespace: NAMESPACE.to_owned(),
                    native_cut_digest: CUT_A.to_owned(),
                    branch_id: BRANCH_MAIN.to_owned(),
                    right_relation: "Order".to_owned(),
                    verified_prefix_digests: vec![prefix_digest.to_owned()],
                    resolved_right_digests,
                })
                .expect("register match inventory");
        }

        fn reconstructed_producer_auth(
            snapshot_digest: &str,
            inv_digest: &str,
            prefix_digest: &str,
        ) -> JoinEvidenceProducerAuth {
            JoinEvidenceProducerAuth {
                issuer_id: ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: snapshot_digest.to_owned(),
                valid_from: ts(VALID_FROM),
                valid_until: ts(VALID_UNTIL),
                signing_mode: JoinProducerSigningMode::Reconstructed {
                    authoritative_inventory_digest: inv_digest.to_owned(),
                    verified_prefix_digests: vec![prefix_digest.to_owned()],
                },
            }
        }

        fn assert_reconstruction_rejected(outcome: &CheckedJoinAdmissionOutcome) {
            assert!(
                matches!(
                    outcome,
                    CheckedJoinAdmissionOutcome::Rejected { reasons, .. }
                        if reasons.iter().any(|r| matches!(
                            r,
                            JoinCoverageRejectionReason::MatchWitnessRejected { reasons }
                                if reasons.iter().any(|wr| matches!(
                                    wr,
                                    WitnessRejectionReason::ReconstructionFailed { .. }
                                ))
                        ))
                ),
                "expected MatchWitnessRejected(ReconstructionFailed), got {outcome:?}"
            );
        }

        fn produce_reconstructed_reverse_anti(
            h: &Harness,
            ir: &QueryIrV2,
            customers: Vec<SegmentRow>,
            orders: Vec<SegmentRow>,
            mode: JoinMatchCoverageMode,
            inv_digest: &str,
            prefix_digest: &str,
        ) -> ProducedJoinEvidence {
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, customers, orders);
            let spy = CountingJoinProvider::new(&raw);
            let rec_auth =
                reconstructed_producer_auth(&h.snapshot_digest, inv_digest, prefix_digest);
            let cancelled = AtomicBool::new(false);
            produce_join_evidence(
                &JoinProducerRequest {
                    ir,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    desired_mode: mode,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &rec_auth,
                    cancelled: &cancelled,
                },
                &spy,
            )
            .expect("produce reconstructed evidence")
        }

        fn reverse_anti_left_region_is_null_ir(pair: &CheckedCatalogPair) -> QueryIrV2 {
            wrap_v2(
                pair,
                QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Reverse,
                    left: JoinOperand::Filter {
                        input: Box::new(scan("Customer")),
                        predicate: Expr::IsNull {
                            input: Box::new(Expr::Field {
                                field_id: "region".to_owned(),
                                semantic_type: SemanticType::String,
                            }),
                            negated: false,
                        },
                    },
                    right: scan("Order"),
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "id".to_owned(),
                        right_field: "buyer".to_owned(),
                    }],
                }),
            )
        }

        fn add_scoped_issuer(
            h: &mut Harness,
            issuer_id: &str,
            key_id: &str,
            secret_hex: &str,
            valid_from: &str,
            valid_until: &str,
        ) {
            let key_digest = h
                .verifier
                .register_key(key_id, KEN_HMAC_SHA256_ALG, secret_hex)
                .expect("register issuer key");
            let base_scope = h.snapshot.authorities[0].scope.clone();
            h.snapshot.authorities.push(TrustedAuthority {
                issuer_id: issuer_id.to_owned(),
                scope: base_scope,
                pinned_keys: vec![TrustedKey {
                    key_id: key_id.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some(valid_from.to_owned()),
                valid_until: Some(valid_until.to_owned()),
                revoked: false,
            });
            h.snapshot_digest = trust_snapshot_digest_hex(&h.snapshot).expect("snapshot digest");
        }

        #[test]
        fn reconstructed_match_witness_rejects_forged_key_multiplicities_with_real_inventory_digests()
         {
            // Oracle: RFC-11 §J04 (F-1) — local reconstruction must bind witness bag digests
            // to the authoritative inventory's resolved_right_digests.
            let mut h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let inv_digest = "a".repeat(64);
            let prefix_digest = "b".repeat(64);
            let produced = produce_reconstructed_reverse_anti(
                &h,
                &ir,
                rfc11_customers(),
                rfc11_orders(),
                JoinMatchCoverageMode::KeyScopedMultiplicities,
                &inv_digest,
                &prefix_digest,
            );
            let (left_digest, _) =
                canonical_segment_rows_digest_hex(&produced.left_rows).expect("left digest");
            register_unrestricted_inventory(
                &mut h.verifier,
                &inv_digest,
                &prefix_digest,
                "Customer",
                left_digest,
            );
            let real_right_digests: Vec<String> = produced
                .match_witness
                .key_multiplicities
                .iter()
                .map(|m| m.right_bag_digest.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            register_order_match_inventory(
                &mut h.verifier,
                &inv_digest,
                &prefix_digest,
                real_right_digests.clone(),
            );
            assert_eq!(
                h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT)
                    .status(),
                CoverageDecisionStatus::Established
            );

            // Forge witness: lie that Customer A has 0 matching orders while supplying
            // the real inventory's resolved_right_digests to the proof.
            let (empty_bag_digest, _) =
                canonical_segment_rows_digest_hex(&[]).expect("empty bag digest");
            let mut forged_witness = produced.match_witness.clone();
            forged_witness.witness_digest = None;
            let entry_a = forged_witness
                .key_multiplicities
                .iter_mut()
                .find(|m| m.key == str_key("A"))
                .expect("entry A");
            entry_a.right_match_count = 0;
            entry_a.right_bag_digest = empty_bag_digest;

            let forged_proof = JoinMatchWitnessProof::LocalReconstruction(
                OfflineJoinWitnessVerifier::build_match_reconstruction_proof(
                    &forged_witness,
                    &h.snapshot_digest,
                    AUDIENCE,
                    inv_digest,
                    std::slice::from_ref(&prefix_digest),
                    &real_right_digests,
                    &JoinCoverageBudget::DEFAULT,
                )
                .expect("build forged reconstruction proof"),
            );
            let out = h.admit_custom_match(
                &ir,
                &produced,
                RightMatchEvidence::Witnessed {
                    witness: &forged_witness,
                    proof: &forged_proof,
                    full_right_coverage: None,
                },
                ts(EVAL_TIME),
            );
            assert_reconstruction_rejected(&out);
        }

        #[test]
        fn reconstructed_full_right_match_witness_binds_full_content_digest_to_inventory() {
            // Oracle: RFC-11 §J04 (F-1) — FullRightRelation must include rightFullContentDigest
            // in resolved_right_digests and reject proofs omitting it.
            let mut h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let inv_digest = "c".repeat(64);
            let prefix_digest = "d".repeat(64);
            let produced = produce_reconstructed_reverse_anti(
                &h,
                &ir,
                rfc11_customers(),
                rfc11_orders(),
                JoinMatchCoverageMode::FullRightRelation,
                &inv_digest,
                &prefix_digest,
            );
            let (left_digest, _) =
                canonical_segment_rows_digest_hex(&produced.left_rows).expect("left digest");
            let full_right_digest = produced
                .match_witness
                .right_full_content_digest
                .clone()
                .expect("rightFullContentDigest");
            register_unrestricted_inventory(
                &mut h.verifier,
                &inv_digest,
                &prefix_digest,
                "Customer",
                left_digest,
            );
            register_unrestricted_inventory(
                &mut h.verifier,
                &inv_digest,
                &prefix_digest,
                "Order",
                full_right_digest.clone(),
            );

            let mut full_expected: BTreeSet<String> = produced
                .match_witness
                .key_multiplicities
                .iter()
                .map(|m| m.right_bag_digest.clone())
                .collect();
            let bag_only: Vec<String> = full_expected.iter().cloned().collect();
            full_expected.insert(full_right_digest);
            register_order_match_inventory(
                &mut h.verifier,
                &inv_digest,
                &prefix_digest,
                full_expected.into_iter().collect(),
            );
            assert_eq!(
                h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT)
                    .status(),
                CoverageDecisionStatus::Established
            );

            let inv_missing_full = "e".repeat(64);
            register_order_match_inventory(
                &mut h.verifier,
                &inv_missing_full,
                &prefix_digest,
                bag_only.clone(),
            );
            let proof_missing_full = JoinMatchWitnessProof::LocalReconstruction(
                OfflineJoinWitnessVerifier::build_match_reconstruction_proof(
                    &produced.match_witness,
                    &h.snapshot_digest,
                    AUDIENCE,
                    inv_missing_full,
                    std::slice::from_ref(&prefix_digest),
                    &bag_only,
                    &JoinCoverageBudget::DEFAULT,
                )
                .expect("build proof omitting full right digest"),
            );
            let right_full = produced.right_full_witness.as_ref().map(|(w, p)| (w, p));
            let out_missing_full = h.admit_custom_match(
                &ir,
                &produced,
                RightMatchEvidence::Witnessed {
                    witness: &produced.match_witness,
                    proof: &proof_missing_full,
                    full_right_coverage: right_full,
                },
                ts(EVAL_TIME),
            );
            assert_reconstruction_rejected(&out_missing_full);
        }

        #[test]
        fn reconstructed_empty_left_match_witness_requires_empty_resolved_right_digests() {
            // Oracle: RFC-11 §J04 (F-1) — EmptyLeftNoScan must require empty resolved_right_digests.
            let mut h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let inv_digest = "c".repeat(64);
            let prefix_digest = "d".repeat(64);
            let produced_empty = produce_reconstructed_reverse_anti(
                &h,
                &ir,
                Vec::new(),
                rfc11_orders(),
                JoinMatchCoverageMode::KeyScopedMultiplicities,
                &inv_digest,
                &prefix_digest,
            );
            let (empty_left_digest, _) = canonical_segment_rows_digest_hex(&[]).expect("empty");
            register_unrestricted_inventory(
                &mut h.verifier,
                &inv_digest,
                &prefix_digest,
                "Customer",
                empty_left_digest.clone(),
            );
            register_order_match_inventory(
                &mut h.verifier,
                &inv_digest,
                &prefix_digest,
                Vec::new(),
            );
            assert_eq!(
                h.admit_reverse_anti(&ir, &produced_empty, JoinCoverageBudget::DEFAULT)
                    .status(),
                CoverageDecisionStatus::Established
            );

            let inv_nonempty = "f".repeat(64);
            register_order_match_inventory(
                &mut h.verifier,
                &inv_nonempty,
                &prefix_digest,
                vec![empty_left_digest.clone()],
            );
            let bad_empty_proof = JoinMatchWitnessProof::LocalReconstruction(
                OfflineJoinWitnessVerifier::build_match_reconstruction_proof(
                    &produced_empty.match_witness,
                    &h.snapshot_digest,
                    AUDIENCE,
                    inv_nonempty,
                    std::slice::from_ref(&prefix_digest),
                    std::slice::from_ref(&empty_left_digest),
                    &JoinCoverageBudget::DEFAULT,
                )
                .expect("build non-empty proof for empty-left witness"),
            );
            let out_bad_empty = h.admit_custom_match(
                &ir,
                &produced_empty,
                RightMatchEvidence::Witnessed {
                    witness: &produced_empty.match_witness,
                    proof: &bad_empty_proof,
                    full_right_coverage: None,
                },
                ts(EVAL_TIME),
            );
            assert_reconstruction_rejected(&out_bad_empty);
        }

        #[test]
        fn withheld_left_equality_filter_column_requires_evidence_not_empty_left() {
            // Oracle: RFC-11 §J04 (F-2) — withheld local filter columns must fail closed as
            // RequiresEvidence rather than coercing to SQL NULL and admitting EmptyLeftNoScan.
            let h = Harness::new();
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let ir_eq = reverse_anti_filtered_left_ir(&h.pair, "us-east");
            let raw_empty_left = build_provider(CUT_A, Vec::new(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw_empty_left);
            let base_empty = h.produce_reverse_anti(
                &ir_eq,
                &spy,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );

            let mut withheld_customers = rfc11_customers();
            for row in &mut withheld_customers {
                row.values.remove("region");
            }
            let (withheld_digest, _) =
                canonical_segment_rows_digest_hex(&withheld_customers).expect("withheld digest");

            let mut left_wit = base_empty.left_witness.clone();
            left_wit.witness_digest = None;
            left_wit.covered_content_digests = vec![withheld_digest.clone()];
            let left_proof = WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    &left_wit,
                    &h.snapshot_digest,
                    AUDIENCE,
                    KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    SECRET_HEX,
                )
                .expect("sign left witness over withheld rows"),
            );
            let mut empty_match_wit = base_empty.match_witness.clone();
            empty_match_wit.witness_digest = None;
            empty_match_wit.left_input_content_digest = withheld_digest;
            let empty_match_proof = h.resign_match(&empty_match_wit);

            let out_eq = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &ir_eq,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot: &h.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts(EVAL_TIME),
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &left_wit,
                        proof: &left_proof,
                        rows: &withheld_customers,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &empty_match_wit,
                        proof: &empty_match_proof,
                        full_right_coverage: None,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &h.verifier,
                &h.verifier,
            );
            assert!(
                matches!(
                    out_eq,
                    CheckedJoinAdmissionOutcome::RequiresEvidence { ref reasons, .. }
                        if reasons.iter().any(|r| matches!(
                            r,
                            JoinCoverageGapReason::WithheldFilterField {
                                relation,
                                field_id,
                                row_index: 0,
                            } if relation == "Customer"
                                && field_id == "region"
                                && r.reason_code() == "WITHHELD_FILTER_FIELD"
                        ))
                ),
                "withheld filter column must fail closed as RequiresEvidence(WithheldFilterField): {out_eq:?}"
            );
        }

        #[test]
        fn withheld_left_is_null_filter_column_requires_evidence_while_explicit_null_admits() {
            // Oracle: RFC-11 §J04 (F-2) — explicit CanonicalValue::Null must satisfy IS NULL,
            // while an absent (withheld) column must fail closed as RequiresEvidence.
            let h = Harness::new();
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let ir_is_null = reverse_anti_left_region_is_null_ir(&h.pair);

            let explicit_null_customers = vec![
                SegmentRow {
                    values: BTreeMap::from([
                        ("id".to_owned(), CanonicalValue::String("A".to_owned())),
                        ("region".to_owned(), CanonicalValue::Null),
                    ]),
                },
                customer_row("B", "us-west"),
            ];
            let raw_null = build_provider(CUT_A, explicit_null_customers, rfc11_orders());
            let spy_null = CountingJoinProvider::new(&raw_null);
            let produced_null = h.produce_reverse_anti(
                &ir_is_null,
                &spy_null,
                JoinMatchCoverageMode::KeyScopedMultiplicities,
            );
            let out_null =
                h.admit_reverse_anti(&ir_is_null, &produced_null, JoinCoverageBudget::DEFAULT);
            let ctx_null = out_null
                .as_admitted()
                .expect("explicit CanonicalValue::Null must satisfy IS NULL");
            assert_eq!(ctx_null.left_filtered_row_count(), 1);
            assert_eq!(ctx_null.demanded_keys(), &[str_key("A")]);

            let mut withheld_row = customer_row("A", "us-east");
            withheld_row.values.remove("region");
            let withheld_rows = vec![withheld_row, customer_row("B", "us-west")];
            let (withheld_digest, _) =
                canonical_segment_rows_digest_hex(&withheld_rows).expect("withheld digest");
            let mut left_wit = produced_null.left_witness.clone();
            left_wit.witness_digest = None;
            left_wit.covered_content_digests = vec![withheld_digest.clone()];
            let left_proof = WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    &left_wit,
                    &h.snapshot_digest,
                    AUDIENCE,
                    KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    SECRET_HEX,
                )
                .expect("sign left witness"),
            );
            let mut match_wit = produced_null.match_witness.clone();
            match_wit.witness_digest = None;
            match_wit.left_input_content_digest = withheld_digest;
            let match_proof = h.resign_match(&match_wit);

            let out_withheld = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &ir_is_null,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot: &h.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts(EVAL_TIME),
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &left_wit,
                        proof: &left_proof,
                        rows: &withheld_rows,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &match_wit,
                        proof: &match_proof,
                        full_right_coverage: None,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &h.verifier,
                &h.verifier,
            );
            assert!(
                matches!(
                    out_withheld,
                    CheckedJoinAdmissionOutcome::RequiresEvidence { ref reasons, .. }
                        if reasons.iter().any(|r| matches!(
                            r,
                            JoinCoverageGapReason::WithheldFilterField {
                                relation,
                                field_id,
                                row_index: 0,
                            } if relation == "Customer" && field_id == "region"
                        ))
                ),
                "withheld column must never satisfy IS NULL: {out_withheld:?}"
            );
        }

        #[test]
        fn withheld_right_filter_column_fails_closed_in_producer() {
            // Oracle: RFC-11 §J04 (F-2) — right-side local filters must also fail closed on
            // withheld columns rather than coercing to SQL NULL and silently dropping rows.
            let h = Harness::new();
            let ir = reverse_anti_filtered_right_ir(&h.pair, 150);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let mut withheld_orders = rfc11_orders();
            withheld_orders[0].values.remove("cents");

            let raw = build_provider(CUT_A, rfc11_customers(), withheld_orders);
            let spy = CountingJoinProvider::new(&raw);
            let prod_auth = h.producer_auth();
            let cancelled = AtomicBool::new(false);
            let res = produce_join_evidence(
                &JoinProducerRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    budget: JoinCoverageBudget::DEFAULT,
                    producer_auth: &prod_auth,
                    cancelled: &cancelled,
                },
                &spy,
            );
            assert!(
                matches!(
                    res,
                    Err(JoinCoverageError::WithheldFilterField {
                        ref relation,
                        ref field_id,
                        row_index: 0,
                    }) if relation == "Order" && field_id == "cents"
                ),
                "withheld right filter column must error with WithheldFilterField: {res:?}"
            );
        }

        #[test]
        fn effective_join_window_intersects_left_issuer_authority_horizon() {
            // Oracle: RFC-11 §J04 (F-3) — effective validity window must intersect the left
            // witness issuer's TrustedAuthority horizon, not only the left witness fields.
            const LEFT_ISSUER: &str = "ken.left-issuer/v1";
            const LEFT_KEY_ID: &str = "key-v03-left-2026";
            const LEFT_SECRET: &str =
                "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

            let mut h = Harness::new();
            add_scoped_issuer(
                &mut h,
                LEFT_ISSUER,
                LEFT_KEY_ID,
                LEFT_SECRET,
                "2026-02-01T00:00:00Z",
                "2026-08-01T00:00:00Z",
            );

            let ir = reverse_anti_ir(&h.pair);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);

            let mut left_wit = produced.left_witness.clone();
            left_wit.witness_digest = None;
            left_wit.authority_ref.issuer_id = LEFT_ISSUER.to_owned();
            let left_proof = WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    &left_wit,
                    &h.snapshot_digest,
                    AUDIENCE,
                    LEFT_KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    LEFT_SECRET,
                )
                .expect("sign left witness under LEFT_ISSUER"),
            );
            let out = admit_join_checked(
                &CheckedJoinAdmissionRequest {
                    ir: &ir,
                    catalog_pair: &h.pair,
                    left_subject: &left,
                    right_subject: &right,
                    join_authorization: &join_auth,
                    checked_authorization: &h.auth,
                    trust_snapshot: &h.snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    evaluation_time: ts(EVAL_TIME),
                    live_revocation_verified: false,
                    left_evidence: Some(LeftInputEvidence {
                        witness: &left_wit,
                        proof: &left_proof,
                        rows: &produced.left_rows,
                    }),
                    right_evidence: RightMatchEvidence::Witnessed {
                        witness: &produced.match_witness,
                        proof: &produced.match_proof,
                        full_right_coverage: None,
                    },
                    budget: JoinCoverageBudget::DEFAULT,
                },
                &h.verifier,
                &h.verifier,
            );
            let ctx = out.as_admitted().expect("must admit with narrowed window");
            assert_eq!(
                ctx.validity_window().valid_from(),
                ts("2026-02-01T00:00:00Z")
            );
            assert_eq!(
                ctx.validity_window().valid_until(),
                ts("2026-08-01T00:00:00Z")
            );

            let pinned = h.pinned_pair();
            let cancelled = AtomicBool::new(false);
            let stale_contracts = CheckedJoinDispatchContracts {
                left_subject: &left,
                right_subject: &right,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &h.auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts("2026-08-01T00:00:00Z"),
                cancelled: &cancelled,
            };
            assert!(matches!(
                revalidate_join_dispatch(ctx, &ir, &stale_contracts),
                Err(JoinDispatchError::StaleAdmissionToken { .. })
            ));
        }

        fn sign_coverage_attestation(
            witness: &ken_compiler::evidence::CoverageWitness,
            snapshot_digest: &str,
            key_id: &str,
            secret_hex: &str,
        ) -> WitnessProof {
            WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    witness,
                    snapshot_digest,
                    AUDIENCE,
                    key_id,
                    KEN_HMAC_SHA256_ALG,
                    secret_hex,
                )
                .expect("sign coverage witness attestation"),
            )
        }

        #[test]
        fn effective_join_window_intersects_full_right_witness_and_issuer_horizons() {
            // Oracle: RFC-11 §J04 (F-3) — FullRightRelation admission must intersect both the
            // full-right F05 witness horizon and its issuer's TrustedAuthority horizon.
            const RIGHT_FULL_ISSUER: &str = "ken.right-full-issuer/v1";
            const RIGHT_FULL_KEY_ID: &str = "key-v03-right-full-2026";
            const RIGHT_FULL_SECRET: &str =
                "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f";

            let mut h = Harness::new();
            add_scoped_issuer(
                &mut h,
                RIGHT_FULL_ISSUER,
                RIGHT_FULL_KEY_ID,
                RIGHT_FULL_SECRET,
                "2026-04-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
            );

            let ir = reverse_anti_ir(&h.pair);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::FullRightRelation);
            let (base_right_wit, _) = produced
                .right_full_witness
                .as_ref()
                .expect("full right witness");

            // Subcase A: Full-right F05 witness horizon [2026-03-01, 2026-09-01).
            let mut right_wit_narrow = base_right_wit.clone();
            right_wit_narrow.witness_digest = None;
            right_wit_narrow.authority_ref.valid_from = Some("2026-03-01T00:00:00Z".to_owned());
            right_wit_narrow.authority_ref.valid_until = Some("2026-09-01T00:00:00Z".to_owned());
            let right_proof_narrow = sign_coverage_attestation(
                &right_wit_narrow,
                &h.snapshot_digest,
                KEY_ID,
                SECRET_HEX,
            );
            let out_a = h.admit_custom_match(
                &ir,
                &produced,
                RightMatchEvidence::Witnessed {
                    witness: &produced.match_witness,
                    proof: &produced.match_proof,
                    full_right_coverage: Some((&right_wit_narrow, &right_proof_narrow)),
                },
                ts(EVAL_TIME),
            );
            let ctx_a = out_a.as_admitted().expect("subcase A must admit");
            assert_eq!(
                ctx_a.validity_window().valid_from(),
                ts("2026-03-01T00:00:00Z")
            );
            assert_eq!(
                ctx_a.validity_window().valid_until(),
                ts("2026-09-01T00:00:00Z")
            );

            // Subcase B: Full-right F05 issuer horizon [2026-04-01, 2026-07-01) is tighter.
            let mut right_wit_issuer = right_wit_narrow;
            right_wit_issuer.witness_digest = None;
            right_wit_issuer.authority_ref.issuer_id = RIGHT_FULL_ISSUER.to_owned();
            let right_proof_issuer = sign_coverage_attestation(
                &right_wit_issuer,
                &h.snapshot_digest,
                RIGHT_FULL_KEY_ID,
                RIGHT_FULL_SECRET,
            );
            let out_b = h.admit_custom_match(
                &ir,
                &produced,
                RightMatchEvidence::Witnessed {
                    witness: &produced.match_witness,
                    proof: &produced.match_proof,
                    full_right_coverage: Some((&right_wit_issuer, &right_proof_issuer)),
                },
                ts(EVAL_TIME),
            );
            let ctx_b = out_b.as_admitted().expect("subcase B must admit");
            assert_eq!(
                ctx_b.validity_window().valid_from(),
                ts("2026-04-01T00:00:00Z")
            );
            assert_eq!(
                ctx_b.validity_window().valid_until(),
                ts("2026-07-01T00:00:00Z")
            );

            let pinned = h.pinned_pair();
            let cancelled = AtomicBool::new(false);
            let stale_contracts = CheckedJoinDispatchContracts {
                left_subject: &left,
                right_subject: &right,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &h.auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts("2026-07-01T00:00:00Z"),
                cancelled: &cancelled,
            };
            assert!(matches!(
                revalidate_join_dispatch(ctx_b, &ir, &stale_contracts),
                Err(JoinDispatchError::StaleAdmissionToken { .. })
            ));
        }

        #[test]
        fn dispatch_recheck_blocks_disclosure_policy_drift() {
            // Oracle: RFC-11 §J04 (F-4) — dispatch revalidation must reject disclosurePolicy drift.
            let h = Harness::new();
            let ir = reverse_anti_ir(&h.pair);
            let left = subject_binding("Customer", CUT_A);
            let right = subject_binding("Order", CUT_A);
            let join_auth =
                JoinAuthorizationPolicy::allow("purchase", JoinKind::Anti, JoinDirection::Reverse);
            let raw = build_provider(CUT_A, rfc11_customers(), rfc11_orders());
            let spy = CountingJoinProvider::new(&raw);
            let produced =
                h.produce_reverse_anti(&ir, &spy, JoinMatchCoverageMode::KeyScopedMultiplicities);
            let pinned = h.pinned_pair();
            let cancelled = AtomicBool::new(false);

            let out_full = h.admit_reverse_anti(&ir, &produced, JoinCoverageBudget::DEFAULT);
            let ctx_full = out_full.as_admitted().expect("admitted full internal");
            let mut redacted_auth = h.auth.clone();
            redacted_auth.disclosure_policy = DiagnosticDisclosurePolicy::RedactedGeneric;
            let contracts_redacted = CheckedJoinDispatchContracts {
                left_subject: &left,
                right_subject: &right,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &redacted_auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &cancelled,
            };
            assert!(matches!(
                revalidate_join_dispatch(ctx_full, &ir, &contracts_redacted),
                Err(JoinDispatchError::AccessDenied {
                    reason: AccessDenialKind::ScopeBindingMismatch,
                    ..
                })
            ));

            let out_redacted = h.admit_with(
                &ir,
                &left,
                &right,
                &join_auth,
                &redacted_auth,
                &produced,
                JoinCoverageBudget::DEFAULT,
            );
            let ctx_redacted = out_redacted.as_admitted().expect("admitted redacted");
            let contracts_full = CheckedJoinDispatchContracts {
                left_subject: &left,
                right_subject: &right,
                catalog_pair: &pinned,
                join_authorization: &join_auth,
                checked_authorization: &h.auth,
                trust_snapshot_digest: &h.snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                dispatch_time: ts(DISPATCH_TIME),
                cancelled: &cancelled,
            };
            assert!(matches!(
                revalidate_join_dispatch(ctx_redacted, &ir, &contracts_full),
                Err(JoinDispatchError::AccessDenied {
                    reason: AccessDenialKind::ScopeBindingMismatch,
                    ..
                })
            ));
        }
    }
}
