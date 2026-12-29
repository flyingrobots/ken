//! Contract tests for `F05` — verify the authority and binding of coverage witnesses (`EF04`).
//!
//! Structured into `ken_f05_contract::golden` and `ken_f05_contract::boundary` so
//! `cargo test --test ken_f05_contract`, `cargo test ken_f05_contract::golden`, and
//! `cargo test ken_f05_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f05_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ken_canon::domain_digest_hex;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_DECISION_DOMAIN, COVERAGE_MANIFEST_DOMAIN,
        COVERAGE_WITNESS_DOMAIN, CanonicalValue, CompletenessKind, ContentRef, CoverageClaim,
        CoverageDecision, CoverageDecisionStatus, CoverageManifest, CoverageWitness,
        DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits, EvidenceSubject,
        FieldEquality, FieldInterval, PopulationDomain, SegmentDescriptor, TemporalAxis,
        TypedFieldRef, WitnessCheckResult, validate_coverage_decision, witness_digest_hex,
    };
    use ken_compiler::trust::{
        AdapterVerdict, AttestationContext, AttestationProof, AuthoritativeInventoryRecord,
        CheckedWitness, EvidenceVerifier, ExpectedWitnessBinding, FreshnessPolicy,
        KEN_HMAC_SHA256_ALG, ManifestVerificationRequest, OfflineTrustVerifier, PinnedCatalogPair,
        ReconstructionContext, ReconstructionProof, ScopeBinding, TRUST_SNAPSHOT_DOMAIN,
        TrustSnapshot, UtcTimestamp, VerificationRequest, WitnessGapReason, WitnessProof,
        WitnessRejectionReason, WitnessVerificationOutcome, decode_trust_snapshot_json,
        trust_snapshot_digest_hex, verify_coverage_witness, verify_manifest_witness,
    };
    use ken_compiler::{
        AdmissionOutcome, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr,
        FieldMeta, GroupKey, Layer, Measure, MeasureLaw, ObligationEvidence, QueryIr, QueryNode,
        RelationMeta, RelationRef, SemanticType, TemporalRole, admit_query,
    };
    use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};
    use serde_json::Value;

    const TRUST_SNAPSHOT_FIXTURE: &str =
        include_str!("../../../fixtures/evidence/ef04_trust_snapshot_v1.json");
    const MUTATION_MATRIX_FIXTURE: &str =
        include_str!("../../../fixtures/evidence/ef04_witness_mutation_matrix.json");
    const CATALOG_COMPANION_VECTOR: &str =
        include_str!("../../../vectors/evidence_catalog_v1_valid.json");

    const ACTIVE_ATTESTER_KEY_ID: &str = "key-attester-ed-2026-01";
    const ACTIVE_ATTESTER_SECRET_HEX: &str =
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const REVOKED_KEY_ID: &str = "key-attester-revoked-2025-12";
    const REVOKED_SECRET_HEX: &str =
        "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
    const OTHER_ISSUER_KEY_ID: &str = "key-secondary-2026-01";
    const OTHER_ISSUER_SECRET_HEX: &str =
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";

    const CUT_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER_CUT_DIGEST: &str =
        "1212121212121212121212121212121212121212121212121212121212121212";
    const NUMERIC_PROFILE_DIGEST: &str =
        "4444444444444444444444444444444444444444444444444444444444444444";
    const SEG_DAY1_DIGEST: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SEG_DAY2_DIGEST: &str =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const INVENTORY_DIGEST: &str =
        "abababababababababababababababababababababababababababababababab";
    const PREFIX_1_DIGEST: &str =
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const PREFIX_2_DIGEST: &str =
        "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef";

    const AUDIENCE_INTERNAL: &str = "audience:internal-analytics";
    const POPULATION_SCOPE: &str = "repo=flyingrobots/ken;layer=silver";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const ATTESTER_ISSUER_ID: &str = "ken.trusted-attester/v1";
    const RECONSTRUCTOR_ISSUER_ID: &str = "ken.local-adapter/v1";
    const REVOKED_ISSUER_ID: &str = "ken.revoked-attester/v1";
    const UNKNOWN_ISSUER_ID: &str = "ken.unknown-attester/v1";

    const EVAL_TIME_ACTIVE: &str = "2026-06-15T12:00:00Z";
    const WITNESS_VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const WITNESS_VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

    fn pinned_catalog_pair_from_vector() -> PinnedCatalogPair {
        let companion_val: Value =
            serde_json::from_str(CATALOG_COMPANION_VECTOR).expect("valid companion vector JSON");
        let base_digest = companion_val["baseCatalogDigest"]
            .as_str()
            .expect("baseCatalogDigest present");
        let companion_digest =
            domain_digest_hex("ken.evidence-catalog/v1", &companion_val).expect("companion digest");
        PinnedCatalogPair::new(base_digest, companion_digest).expect("valid pinned catalog pair")
    }

    fn scope_binding() -> ScopeBinding {
        ScopeBinding::new(AUDIENCE_INTERNAL, POPULATION_SCOPE).expect("valid scope binding")
    }

    fn base_subject() -> EvidenceSubject {
        let pair = pinned_catalog_pair_from_vector();
        let scope = scope_binding();
        EvidenceSubject {
            provider_kind: "parley-vous".to_owned(),
            namespace: "flyingrobots/ken".to_owned(),
            native_cut_digest: CUT_DIGEST.to_owned(),
            resolver_version: "ken.resolver/v1".to_owned(),
            catalog_digest: pair.base_catalog_digest().to_owned(),
            evidence_catalog_digest: Some(pair.evidence_catalog_digest().to_owned()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: NUMERIC_PROFILE_DIGEST.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        }
    }

    fn two_day_domain() -> PopulationDomain {
        PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "repo".to_owned(),
                value: CanonicalValue::String("flyingrobots/ken".to_owned()),
            }],
            key_sets: vec![],
            intervals: vec![FieldInterval {
                field_id: "day".to_owned(),
                lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
                upper_exclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
            }],
            null_constraints: vec![],
            temporal_role: Some(TemporalRole::EventTime),
            unrestricted: false,
        }
    }

    fn event_time_axis() -> TemporalAxis {
        TemporalAxis {
            field_id: "day".to_owned(),
            temporal_role: TemporalRole::EventTime,
        }
    }

    fn load_fixture_snapshot() -> (TrustSnapshot, String) {
        let snapshot =
            decode_trust_snapshot_json(TRUST_SNAPSHOT_FIXTURE).expect("valid trust snapshot");
        let digest = trust_snapshot_digest_hex(&snapshot).expect("snapshot digest");
        (snapshot, digest)
    }

    fn build_offline_verifier() -> OfflineTrustVerifier {
        let mut verifier = OfflineTrustVerifier::new();
        verifier
            .register_key(
                ACTIVE_ATTESTER_KEY_ID,
                KEN_HMAC_SHA256_ALG,
                ACTIVE_ATTESTER_SECRET_HEX,
            )
            .expect("register active key");
        verifier
            .register_key(REVOKED_KEY_ID, KEN_HMAC_SHA256_ALG, REVOKED_SECRET_HEX)
            .expect("register revoked key");
        verifier
            .register_key(
                OTHER_ISSUER_KEY_ID,
                KEN_HMAC_SHA256_ALG,
                OTHER_ISSUER_SECRET_HEX,
            )
            .expect("register secondary key");
        verifier
            .register_inventory(AuthoritativeInventoryRecord {
                inventory_digest: INVENTORY_DIGEST.to_owned(),
                provider_kind: "parley-vous".to_owned(),
                namespace: "flyingrobots/ken".to_owned(),
                native_cut_digest: CUT_DIGEST.to_owned(),
                layer: Layer::Silver,
                relation: "gh_profile_repo_daily".to_owned(),
                claim_kind: CompletenessKind::CompleteRange,
                domain: two_day_domain(),
                verified_prefix_digests: vec![
                    PREFIX_1_DIGEST.to_owned(),
                    PREFIX_2_DIGEST.to_owned(),
                ],
                resolved_segment_digests: vec![
                    SEG_DAY1_DIGEST.to_owned(),
                    SEG_DAY2_DIGEST.to_owned(),
                ],
            })
            .expect("register inventory");
        verifier
    }

    fn build_expected_binding() -> ExpectedWitnessBinding {
        ExpectedWitnessBinding {
            subject: base_subject(),
            catalog_pair: pinned_catalog_pair_from_vector(),
            layer: Layer::Silver,
            relation: "gh_profile_repo_daily".to_owned(),
            claim_kind: CompletenessKind::CompleteRange,
            temporal_axis: Some(event_time_axis()),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            audience: AUDIENCE_INTERNAL.to_owned(),
            scope_binding: Some(scope_binding()),
            domain: Some(two_day_domain()),
            covered_content_digests: vec![SEG_DAY1_DIGEST.to_owned(), SEG_DAY2_DIGEST.to_owned()],
            instantiated_requirement_digest: None,
            derivation_digest: None,
        }
    }

    fn build_attested_witness(snapshot_digest: &str) -> (CoverageWitness, WitnessProof) {
        let mut witness = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: "wit-ef04-attested-two-days".to_owned(),
            subject: base_subject(),
            layer: Layer::Silver,
            relation: "gh_profile_repo_daily".to_owned(),
            claim_kind: CompletenessKind::CompleteRange,
            domain: two_day_domain(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![SEG_DAY2_DIGEST.to_owned(), SEG_DAY1_DIGEST.to_owned()],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Attested,
                issuer_id: ATTESTER_ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: Some(snapshot_digest.to_owned()),
                valid_from: Some(WITNESS_VALID_FROM.to_owned()),
                valid_until: Some(WITNESS_VALID_UNTIL.to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: vec![],
            metadata: None,
        };
        let digest = witness_digest_hex(&witness).expect("witness digest");
        witness.witness_digest = Some(digest);
        let proof = OfflineTrustVerifier::sign_attestation(
            &witness,
            snapshot_digest,
            AUDIENCE_INTERNAL,
            ACTIVE_ATTESTER_KEY_ID,
            KEN_HMAC_SHA256_ALG,
            ACTIVE_ATTESTER_SECRET_HEX,
        )
        .expect("sign attestation");
        (witness, WitnessProof::Attestation(proof))
    }

    fn build_reconstructed_witness(snapshot_digest: &str) -> (CoverageWitness, WitnessProof) {
        let mut witness = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: "wit-ef04-reconstructed-two-days".to_owned(),
            subject: base_subject(),
            layer: Layer::Silver,
            relation: "gh_profile_repo_daily".to_owned(),
            claim_kind: CompletenessKind::CompleteRange,
            domain: two_day_domain(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![SEG_DAY1_DIGEST.to_owned(), SEG_DAY2_DIGEST.to_owned()],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Reconstructed,
                issuer_id: RECONSTRUCTOR_ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: Some(snapshot_digest.to_owned()),
                valid_from: Some(WITNESS_VALID_FROM.to_owned()),
                valid_until: Some(WITNESS_VALID_UNTIL.to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: vec![],
            metadata: None,
        };
        let digest = witness_digest_hex(&witness).expect("witness digest");
        witness.witness_digest = Some(digest);
        let proof = OfflineTrustVerifier::build_reconstruction_proof(
            &witness,
            snapshot_digest,
            AUDIENCE_INTERNAL,
            INVENTORY_DIGEST,
            &[PREFIX_1_DIGEST.to_owned(), PREFIX_2_DIGEST.to_owned()],
            &[SEG_DAY1_DIGEST.to_owned(), SEG_DAY2_DIGEST.to_owned()],
        )
        .expect("build reconstruction proof");
        (witness, WitnessProof::LocalReconstruction(proof))
    }

    fn build_manifest_for_witness(
        witness: &CoverageWitness,
        establishment_kind: EstablishmentKind,
    ) -> CoverageManifest {
        let w_digest = witness_digest_hex(witness).expect("witness digest");
        CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: witness.subject.clone(),
            segments: vec![SegmentDescriptor {
                segment_id: "seg-ken-two-days".to_owned(),
                layer: witness.layer,
                relation: witness.relation.clone(),
                grain: vec!["day".to_owned(), "repo".to_owned()],
                fields: vec![
                    TypedFieldRef {
                        field_id: "day".to_owned(),
                        semantic_type: SemanticType::String,
                        unit: Some("day".to_owned()),
                        currency: None,
                        temporal_role: Some(TemporalRole::EventTime),
                    },
                    TypedFieldRef {
                        field_id: "repo".to_owned(),
                        semantic_type: SemanticType::String,
                        unit: Some("id".to_owned()),
                        currency: None,
                        temporal_role: None,
                    },
                    TypedFieldRef {
                        field_id: "views".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                        unit: Some("count".to_owned()),
                        currency: None,
                        temporal_role: None,
                    },
                ],
                domain: witness.domain.clone(),
                temporal_axis: Some(event_time_axis()),
                completeness_kind: witness.claim_kind,
                content_ref: ContentRef::Local {
                    content_digest: SEG_DAY1_DIGEST.to_owned(),
                    byte_length: 480,
                },
            }],
            coverage_claims: vec![CoverageClaim {
                claim_id: "claim-ken-two-days".to_owned(),
                segment_id: "seg-ken-two-days".to_owned(),
                witness_digest: Some(w_digest),
                establishment_kind,
            }],
            issuer_id: witness.authority_ref.issuer_id.clone(),
            verifier_profile_id: witness.authority_ref.verifier_profile_id.clone(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        }
    }

    struct CountingVerifierSpy {
        inner: OfflineTrustVerifier,
        attestation_calls: AtomicUsize,
        reconstruction_calls: AtomicUsize,
    }

    impl CountingVerifierSpy {
        fn new(inner: OfflineTrustVerifier) -> Self {
            Self {
                inner,
                attestation_calls: AtomicUsize::new(0),
                reconstruction_calls: AtomicUsize::new(0),
            }
        }

        fn total_calls(&self) -> usize {
            self.attestation_calls.load(Ordering::SeqCst)
                + self.reconstruction_calls.load(Ordering::SeqCst)
        }
    }

    impl EvidenceVerifier for CountingVerifierSpy {
        fn verify_attestation(
            &self,
            ctx: &AttestationContext<'_>,
            proof: &AttestationProof,
        ) -> AdapterVerdict {
            self.attestation_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.verify_attestation(ctx, proof)
        }

        fn verify_reconstruction(
            &self,
            ctx: &ReconstructionContext<'_>,
            proof: &ReconstructionProof,
        ) -> AdapterVerdict {
            self.reconstruction_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.verify_reconstruction(ctx, proof)
        }
    }

    fn eval_ts(s: &str) -> UtcTimestamp {
        UtcTimestamp::parse(s).expect("valid UTC timestamp")
    }

    fn rehash_witness(witness: &mut CoverageWitness) {
        witness.witness_digest = None;
        let digest = witness_digest_hex(witness).expect("recompute witness digest");
        witness.witness_digest = Some(digest);
    }

    mod golden {
        use super::*;

        /// Oracle: RFC 10 §2 & F05 Acceptance — An offline authenticated attestation verifies
        /// against the pinned trust snapshot only for its exact bound cut, provider, catalog pair,
        /// temporal axis, profile, audience, and scope.
        #[test]
        fn offline_attested_witness_establishes_checked_witness_for_exact_binding() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            assert_eq!(snapshot.format, TRUST_SNAPSHOT_DOMAIN);
            let verifier = CountingVerifierSpy::new(build_offline_verifier());
            let expected = build_expected_binding();
            let (witness, proof) = build_attested_witness(&snapshot_digest);

            let req = VerificationRequest {
                witness: &witness,
                expected: &expected,
                proof: &proof,
                trust_snapshot: &snapshot,
                evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                live_revocation_verified: false,
                limits: &EvidenceLimits::DEFAULT,
            };

            let outcome = verify_coverage_witness(&req, &verifier);
            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            assert_eq!(verifier.total_calls(), 1);

            let checked: &CheckedWitness = outcome
                .as_established()
                .expect("attested witness must establish CheckedWitness");
            assert_eq!(
                checked.witness_digest(),
                witness_digest_hex(&witness).unwrap()
            );
            assert_eq!(checked.subject(), &expected.subject);
            assert_eq!(checked.catalog_pair(), &expected.catalog_pair);
            assert_eq!(checked.audience(), AUDIENCE_INTERNAL);
            assert_eq!(checked.temporal_axis(), Some(&event_time_axis()));
            assert_eq!(checked.trust_snapshot_digest(), snapshot_digest);
            assert_eq!(checked.authority_kind(), AuthorityKind::Attested);
            assert_eq!(checked.issuer_id(), ATTESTER_ISSUER_ID);
            assert_eq!(checked.verifier_profile_id(), VERIFIER_PROFILE_ID);
            assert_eq!(
                checked.covered_content_digests(),
                &[SEG_DAY1_DIGEST.to_owned(), SEG_DAY2_DIGEST.to_owned()]
            );

            // CheckedWitness converts cleanly into a validated CoverageDecision obligation.
            let obl = checked
                .to_decision_obligation(
                    "obl-001",
                    "4f84291855a1274135b2937d9a683d0b95f45c02e39040df36b6fa2c9634cbda",
                )
                .expect("valid decision obligation");
            assert_eq!(obl.reason_code, "OK_ATTESTED");
            let decision = CoverageDecision {
                format: COVERAGE_DECISION_DOMAIN.to_owned(),
                footprint_digest: "a".repeat(64),
                manifest_digest: "b".repeat(64),
                admission_policy_digest: "c".repeat(64),
                trust_profile_digest: snapshot_digest,
                selected_alternative_id: Some("alt-silver".to_owned()),
                status: CoverageDecisionStatus::Established,
                obligations: vec![obl],
                decision_digest: None,
                signatures: vec![],
                metadata: None,
            };
            validate_coverage_decision(&decision, &EvidenceLimits::DEFAULT)
                .expect("CheckedWitness produces valid CoverageDecision");
        }

        /// Oracle: RFC 10 §2 — Local reconstruction verifies committed prefixes and resolved
        /// segment digests against an authoritative source inventory.
        #[test]
        fn offline_reconstructed_witness_establishes_checked_witness_and_manifest_claim() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = CountingVerifierSpy::new(build_offline_verifier());
            let expected = build_expected_binding();
            let (witness, proof) = build_reconstructed_witness(&snapshot_digest);
            let manifest = build_manifest_for_witness(&witness, EstablishmentKind::Reconstructed);

            let manifest_req = ManifestVerificationRequest {
                manifest: &manifest,
                claim_id: "claim-ken-two-days",
                witness_request: VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
            };

            let outcome = verify_manifest_witness(&manifest_req, &verifier);
            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            assert_eq!(verifier.total_calls(), 1);
            let checked = outcome.as_established().expect("reconstructed established");
            assert_eq!(checked.authority_kind(), AuthorityKind::Reconstructed);
            let obl = checked
                .to_decision_obligation(
                    "obl-recon-1",
                    "4f84291855a1274135b2937d9a683d0b95f45c02e39040df36b6fa2c9634cbda",
                )
                .expect("decision obligation");
            assert_eq!(obl.reason_code, "OK_RECONSTRUCTED");
        }

        /// Oracle: RFC 10 half-open validity horizon `[valid_from, valid_until)` —
        /// valid at exact `valid_from` and 1 second before `valid_until`; expired at `valid_until`.
        #[test]
        fn half_open_validity_boundaries_enforce_exact_endpoints() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let expected = build_expected_binding();
            let (witness, proof) = build_attested_witness(&snapshot_digest);

            let check_at = |ts: &str| {
                verify_coverage_witness(
                    &VerificationRequest {
                        witness: &witness,
                        expected: &expected,
                        proof: &proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(ts),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                    &verifier,
                )
            };

            assert_eq!(
                check_at("2026-01-01T00:00:00Z").status(),
                CoverageDecisionStatus::Established,
                "inclusive validFrom boundary must be accepted"
            );
            assert_eq!(
                check_at("2026-12-31T23:59:58Z").status(),
                CoverageDecisionStatus::Established,
                "1s prior to validUntil must be accepted"
            );
            assert_eq!(
                check_at("2026-12-31T23:59:59Z").status(),
                CoverageDecisionStatus::RequiresEvidence,
                "exact exclusive validUntil boundary must expire"
            );
            assert_eq!(
                check_at("2025-12-31T23:59:59Z").status(),
                CoverageDecisionStatus::RequiresEvidence,
                "1s before validFrom must not yet be valid"
            );
        }

        /// Oracle: EF04 fixture matrix (`fixtures/evidence/ef04_witness_mutation_matrix.json`).
        /// Verifies every single mutation case with a non-zero witness count assertion.
        #[test]
        fn ef04_mutation_matrix_fixture_matches_every_case() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let matrix: Value =
                serde_json::from_str(MUTATION_MATRIX_FIXTURE).expect("valid mutation matrix JSON");
            let cases = matrix["cases"]
                .as_array()
                .expect("cases array must be present");
            assert!(
                cases.len() >= 25,
                "EF04 mutation matrix must cover all subject, scope, trust, and expiry bindings"
            );

            let mut evaluated = 0usize;
            for case in cases {
                let id = case["id"].as_str().expect("case id");
                let mutation = case["mutation"].as_str().expect("case mutation");
                let expected_status = case["expectedStatus"].as_str().expect("expectedStatus");
                let expected_reason_code = case["expectedReasonCode"]
                    .as_str()
                    .expect("expectedReasonCode");

                let outcome = run_matrix_case(mutation, &snapshot, &snapshot_digest, &verifier);
                let actual_status = match &outcome {
                    WitnessVerificationOutcome::Established(_) => "established",
                    WitnessVerificationOutcome::RequiresEvidence { .. } => "requiresEvidence",
                    WitnessVerificationOutcome::Rejected { .. } => "rejected",
                };
                assert_eq!(
                    actual_status, expected_status,
                    "matrix case {id} ({mutation}) status mismatch: outcome={outcome:?}"
                );
                let actual_codes = outcome.reason_codes();
                assert!(
                    actual_codes.contains(&expected_reason_code),
                    "matrix case {id} ({mutation}) expected reason code {expected_reason_code:?}, got {actual_codes:?}"
                );
                evaluated += 1;
            }
            assert_eq!(evaluated, cases.len());
            assert!(evaluated > 0, "must verify non-zero matrix witnesses");
        }
    }

    struct MatrixState {
        expected: ExpectedWitnessBinding,
        witness: CoverageWitness,
        proof: WitnessProof,
        snapshot: TrustSnapshot,
        eval_time: UtcTimestamp,
        live_revocation: bool,
    }

    fn apply_expected_binding_mutation(mutation: &str, state: &mut MatrixState) -> bool {
        match mutation {
            "mutate_cut_digest" => {
                OTHER_CUT_DIGEST.clone_into(&mut state.expected.subject.native_cut_digest);
            }
            "mutate_provider_kind" => {
                "other-provider".clone_into(&mut state.expected.subject.provider_kind);
            }
            "mutate_namespace" => {
                "other-org/other-repo".clone_into(&mut state.expected.subject.namespace);
            }
            "mutate_resolver_version" => {
                "ken.resolver/v2".clone_into(&mut state.expected.subject.resolver_version);
            }
            "mutate_base_catalog_digest" => {
                let alt_pair = PinnedCatalogPair::new(
                    "9".repeat(64),
                    state
                        .expected
                        .catalog_pair
                        .evidence_catalog_digest()
                        .to_owned(),
                )
                .unwrap();
                alt_pair
                    .base_catalog_digest()
                    .clone_into(&mut state.expected.subject.catalog_digest);
                state.expected.catalog_pair = alt_pair;
            }
            "mutate_evidence_catalog_digest" => {
                let alt_pair = PinnedCatalogPair::new(
                    state.expected.catalog_pair.base_catalog_digest().to_owned(),
                    "8".repeat(64),
                )
                .unwrap();
                state.expected.subject.evidence_catalog_digest =
                    Some(alt_pair.evidence_catalog_digest().to_owned());
                state.expected.catalog_pair = alt_pair;
            }
            "mutate_numeric_profile_id" => {
                KEN_BINARY64_PROFILE_ID.clone_into(&mut state.expected.subject.numeric_profile_id);
            }
            "mutate_numeric_profile_digest" => {
                state.expected.subject.numeric_profile_digest = "7".repeat(64);
            }
            "mutate_execution_profile" => {
                "ken.exec/v2".clone_into(&mut state.expected.subject.execution_profile);
            }
            "mutate_scope_digest" => {
                let other_scope =
                    ScopeBinding::new(AUDIENCE_INTERNAL, "repo=flyingrobots/other").unwrap();
                other_scope
                    .scope_digest()
                    .clone_into(&mut state.expected.subject.scope_digest);
                state.expected.scope_binding = Some(other_scope);
            }
            "mutate_audience" => {
                "audience:public-export".clone_into(&mut state.expected.audience);
                state.expected.scope_binding = None;
            }
            "mutate_temporal_axis_role" => {
                state.expected.temporal_axis = Some(TemporalAxis {
                    field_id: "day".to_owned(),
                    temporal_role: TemporalRole::ObservationTime,
                });
            }
            "mutate_temporal_axis_field" => {
                state.expected.temporal_axis = Some(TemporalAxis {
                    field_id: "observed_at".to_owned(),
                    temporal_role: TemporalRole::EventTime,
                });
            }
            "mutate_verifier_profile" => {
                "ken.verifier/v2".clone_into(&mut state.expected.verifier_profile_id);
            }
            "mutate_layer" => state.expected.layer = Layer::Bronze,
            "mutate_relation" => "other_relation".clone_into(&mut state.expected.relation),
            "mutate_claim_kind" => state.expected.claim_kind = CompletenessKind::CompleteRelation,
            "mutate_covered_content" => {
                state.expected.covered_content_digests = vec!["d".repeat(64)];
            }
            _ => return false,
        }
        true
    }

    fn resign_active_witness(witness: &CoverageWitness, snapshot_digest: &str) -> WitnessProof {
        WitnessProof::Attestation(
            OfflineTrustVerifier::sign_attestation(
                witness,
                snapshot_digest,
                AUDIENCE_INTERNAL,
                ACTIVE_ATTESTER_KEY_ID,
                KEN_HMAC_SHA256_ALG,
                ACTIVE_ATTESTER_SECRET_HEX,
            )
            .unwrap(),
        )
    }

    fn apply_authority_or_horizon_mutation(
        mutation: &str,
        snapshot_digest: &str,
        state: &mut MatrixState,
    ) {
        match mutation {
            "baseline_attested_valid" => {}
            "baseline_reconstructed_valid" => {
                let (w, p) = build_reconstructed_witness(snapshot_digest);
                state.witness = w;
                state.proof = p;
            }
            "mutate_trust_snapshot" => {
                "trust-snapshot-rotated-v2".clone_into(&mut state.snapshot.snapshot_id);
                state.snapshot.snapshot_digest = None;
            }
            "unknown_authority" => {
                UNKNOWN_ISSUER_ID.clone_into(&mut state.witness.authority_ref.issuer_id);
                rehash_witness(&mut state.witness);
                state.proof = WitnessProof::Attestation(
                    OfflineTrustVerifier::sign_attestation(
                        &state.witness,
                        snapshot_digest,
                        AUDIENCE_INTERNAL,
                        OTHER_ISSUER_KEY_ID,
                        KEN_HMAC_SHA256_ALG,
                        OTHER_ISSUER_SECRET_HEX,
                    )
                    .unwrap(),
                );
            }
            "revoked_authority" => {
                REVOKED_ISSUER_ID.clone_into(&mut state.witness.authority_ref.issuer_id);
                rehash_witness(&mut state.witness);
            }
            "revoked_key" => {
                state.proof = WitnessProof::Attestation(
                    OfflineTrustVerifier::sign_attestation(
                        &state.witness,
                        snapshot_digest,
                        AUDIENCE_INTERNAL,
                        REVOKED_KEY_ID,
                        KEN_HMAC_SHA256_ALG,
                        REVOKED_SECRET_HEX,
                    )
                    .unwrap(),
                );
            }
            "embedded_self_signed_key" => {
                if let WitnessProof::Attestation(ref mut att) = state.proof {
                    att.embedded_key_material = Some(ACTIVE_ATTESTER_SECRET_HEX.to_owned());
                }
            }
            "tampered_signature" => {
                if let WitnessProof::Attestation(ref mut att) = state.proof {
                    att.signature = "0".repeat(64);
                }
            }
            "nonempty_verifier_name_only" => state.proof = WitnessProof::None,
            "witness_check_failed" => {
                state.witness.check_result = WitnessCheckResult::Failed;
                rehash_witness(&mut state.witness);
            }
            "witness_check_indeterminate" => {
                state.witness.check_result = WitnessCheckResult::Indeterminate;
                rehash_witness(&mut state.witness);
                state.proof = resign_active_witness(&state.witness, snapshot_digest);
            }
            "witness_expired" => {
                state.eval_time = eval_ts("2027-01-01T00:00:00Z");
                "2028-01-01T00:00:00Z".clone_into(&mut state.snapshot.valid_until);
                state.snapshot.snapshot_digest = None;
                let new_snap_digest = trust_snapshot_digest_hex(&state.snapshot).unwrap();
                state.witness.authority_ref.trust_snapshot_digest = Some(new_snap_digest.clone());
                rehash_witness(&mut state.witness);
                state.proof = resign_active_witness(&state.witness, &new_snap_digest);
            }
            "trust_snapshot_stale" => state.eval_time = eval_ts("2028-06-01T00:00:00Z"),
            "live_revocation_unavailable" => {
                state.snapshot.freshness_policy = FreshnessPolicy::RequireLiveRevocation;
                state.snapshot.snapshot_digest = None;
                let new_snap_digest = trust_snapshot_digest_hex(&state.snapshot).unwrap();
                state.witness.authority_ref.trust_snapshot_digest = Some(new_snap_digest.clone());
                rehash_witness(&mut state.witness);
                state.proof = resign_active_witness(&state.witness, &new_snap_digest);
                state.live_revocation = false;
            }
            "issuer_scope_namespace_exceeded" => {
                "flyingrobots/unauthorized-repo".clone_into(&mut state.expected.subject.namespace);
                "flyingrobots/unauthorized-repo".clone_into(&mut state.witness.subject.namespace);
                rehash_witness(&mut state.witness);
                state.proof = resign_active_witness(&state.witness, snapshot_digest);
            }
            other => panic!("unhandled matrix mutation: {other}"),
        }
    }

    fn run_matrix_case(
        mutation: &str,
        snapshot: &TrustSnapshot,
        snapshot_digest: &str,
        verifier: &OfflineTrustVerifier,
    ) -> WitnessVerificationOutcome {
        let (witness, proof) = build_attested_witness(snapshot_digest);
        let mut state = MatrixState {
            expected: build_expected_binding(),
            witness,
            proof,
            snapshot: snapshot.clone(),
            eval_time: eval_ts(EVAL_TIME_ACTIVE),
            live_revocation: false,
        };
        if !apply_expected_binding_mutation(mutation, &mut state) {
            apply_authority_or_horizon_mutation(mutation, snapshot_digest, &mut state);
        }
        verify_coverage_witness(
            &VerificationRequest {
                witness: &state.witness,
                expected: &state.expected,
                proof: &state.proof,
                trust_snapshot: &state.snapshot,
                evaluation_time: state.eval_time,
                live_revocation_verified: state.live_revocation,
                limits: &EvidenceLimits::DEFAULT,
            },
            verifier,
        )
    }

    fn build_legacy_s05_catalog_and_ir() -> (BTreeMap<String, RelationMeta>, QueryIr) {
        let catalog = BTreeMap::from([(
            "gh_profile_repo_daily".to_owned(),
            RelationMeta {
                name: "gh_profile_repo_daily".to_owned(),
                grain: vec!["day".to_owned(), "repo".to_owned()],
                fields: BTreeMap::from([
                    (
                        "day".to_owned(),
                        FieldMeta {
                            field_id: "day".to_owned(),
                            quantity_kind: "DateDay".to_owned(),
                            unit: "date".to_owned(),
                            currency: None,
                            temporal_role: Some(TemporalRole::EventTime),
                            law: MeasureLaw::NonAdditive,
                            additive_across: BTreeSet::new(),
                        },
                    ),
                    (
                        "repo".to_owned(),
                        FieldMeta {
                            field_id: "repo".to_owned(),
                            quantity_kind: "RepoId".to_owned(),
                            unit: "id".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law: MeasureLaw::NonAdditive,
                            additive_across: BTreeSet::new(),
                        },
                    ),
                    (
                        "views".to_owned(),
                        FieldMeta {
                            field_id: "views".to_owned(),
                            quantity_kind: "Views".to_owned(),
                            unit: "count".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law: MeasureLaw::Sum,
                            additive_across: ["day", "repo"]
                                .into_iter()
                                .map(str::to_owned)
                                .collect(),
                        },
                    ),
                ]),
            },
        )]);
        let ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            root: QueryNode::Group {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "gh_profile_repo_daily".to_owned(),
                        schema_digest: None,
                    },
                }),
                keys: vec![GroupKey {
                    alias: "repo".to_owned(),
                    expr: Expr::Field {
                        field_id: "repo".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![Measure {
                    alias: "total".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(Expr::Field {
                        field_id: "views".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        };
        (catalog, ir)
    }

    fn build_independent_mutated_expectations(
        base: &ExpectedWitnessBinding,
    ) -> Vec<(&'static str, ExpectedWitnessBinding)> {
        let mut out = Vec::new();
        let mut push_mut = |label: &'static str, mutate: fn(&mut ExpectedWitnessBinding)| {
            let mut copy = base.clone();
            mutate(&mut copy);
            out.push((label, copy));
        };
        push_mut("subject.provider_kind", |e| {
            "alt-provider".clone_into(&mut e.subject.provider_kind);
        });
        push_mut("subject.namespace", |e| {
            "alt-org/alt-repo".clone_into(&mut e.subject.namespace);
        });
        push_mut("subject.native_cut_digest", |e| {
            OTHER_CUT_DIGEST.clone_into(&mut e.subject.native_cut_digest);
        });
        push_mut("subject.resolver_version", |e| {
            "ken.resolver/v99".clone_into(&mut e.subject.resolver_version);
        });
        push_mut("subject.catalog_digest", |e| {
            e.subject.catalog_digest = "a".repeat(64);
        });
        push_mut("subject.evidence_catalog_digest", |e| {
            e.subject.evidence_catalog_digest = Some("b".repeat(64));
        });
        push_mut("subject.evidence_catalog_digest_none", |e| {
            e.subject.evidence_catalog_digest = None;
        });
        push_mut("subject.numeric_profile_id", |e| {
            KEN_BINARY64_PROFILE_ID.clone_into(&mut e.subject.numeric_profile_id);
        });
        push_mut("subject.numeric_profile_digest", |e| {
            e.subject.numeric_profile_digest = "c".repeat(64);
        });
        push_mut("subject.execution_profile", |e| {
            "ken.exec/v99".clone_into(&mut e.subject.execution_profile);
        });
        push_mut("subject.scope_digest", |e| {
            e.subject.scope_digest = "d".repeat(64);
        });
        push_mut("catalog_pair.base", |e| {
            e.catalog_pair = PinnedCatalogPair::new(
                "e".repeat(64),
                e.catalog_pair.evidence_catalog_digest().to_owned(),
            )
            .unwrap();
        });
        push_mut("catalog_pair.companion", |e| {
            e.catalog_pair = PinnedCatalogPair::new(
                e.catalog_pair.base_catalog_digest().to_owned(),
                "f".repeat(64),
            )
            .unwrap();
        });
        push_mut("layer", |e| e.layer = Layer::Gold);
        push_mut("relation", |e| "other_table".clone_into(&mut e.relation));
        push_mut("claim_kind", |e| {
            e.claim_kind = CompletenessKind::CompleteKeySet;
        });
        push_mut("temporal_axis.role", |e| {
            e.temporal_axis = Some(TemporalAxis {
                field_id: "day".to_owned(),
                temporal_role: TemporalRole::ObservationTime,
            });
        });
        push_mut("temporal_axis.field", |e| {
            e.temporal_axis = Some(TemporalAxis {
                field_id: "event_day".to_owned(),
                temporal_role: TemporalRole::EventTime,
            });
        });
        push_mut("temporal_axis.none", |e| e.temporal_axis = None);
        push_mut("verifier_profile_id", |e| {
            "ken.verifier/v99".clone_into(&mut e.verifier_profile_id);
        });
        push_mut("audience", |e| {
            "audience:external-partner".clone_into(&mut e.audience);
            e.scope_binding = None;
        });
        push_mut("covered_content_digests", |e| {
            e.covered_content_digests = vec![SEG_DAY1_DIGEST.to_owned()];
        });
        push_mut("domain.upper_bound", |e| {
            let mut wider = two_day_domain();
            wider.intervals[0].upper_exclusive =
                Some(CanonicalValue::String("2026-01-04".to_owned()));
            e.domain = Some(wider);
        });
        out
    }

    mod boundary {
        use super::*;

        /// Oracle: F05 Acceptance — An unknown authority requires evidence (never Established,
        /// and never invokes the cryptographic adapter).
        #[test]
        fn unknown_authority_requires_evidence_without_invoking_adapter() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = CountingVerifierSpy::new(build_offline_verifier());
            let expected = build_expected_binding();
            let (mut witness, _) = build_attested_witness(&snapshot_digest);
            witness.authority_ref.issuer_id = UNKNOWN_ISSUER_ID.to_owned();
            rehash_witness(&mut witness);
            let proof = WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    &witness,
                    &snapshot_digest,
                    AUDIENCE_INTERNAL,
                    OTHER_ISSUER_KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    OTHER_ISSUER_SECRET_HEX,
                )
                .unwrap(),
            );

            let outcome = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(outcome.as_established().is_none());
            assert_eq!(verifier.total_calls(), 0);
            assert!(matches!(
                outcome,
                WitnessVerificationOutcome::RequiresEvidence { ref reasons }
                    if reasons.contains(&WitnessGapReason::UnknownAuthority {
                        issuer_id: UNKNOWN_ISSUER_ID.to_owned(),
                    })
            ));
        }

        /// Oracle: F05 Acceptance — A nonempty verifier name or content digest alone
        /// establishes nothing (`RequiresEvidence`, zero adapter calls).
        #[test]
        fn nonempty_verifier_name_and_digest_alone_establish_nothing() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = CountingVerifierSpy::new(build_offline_verifier());
            let expected = build_expected_binding();
            let (witness, _) = build_attested_witness(&snapshot_digest);

            let outcome = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &WitnessProof::None,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(outcome.as_established().is_none());
            assert_eq!(verifier.total_calls(), 0);
            assert!(matches!(
                outcome,
                WitnessVerificationOutcome::RequiresEvidence { ref reasons }
                    if reasons.contains(&WitnessGapReason::MissingVerificationEvidence)
            ));
        }

        /// Oracle: F05 Safe intermediate state — Legacy S05 `ObligationEvidence` strings remain
        /// confined to `admit_query` and cannot construct or promote into a `CheckedWitness`.
        #[test]
        fn legacy_s05_obligation_evidence_does_not_promote_to_coverage_witness() {
            let legacy_ev = ObligationEvidence {
                obligation_id: "disjointness:views:day".to_owned(),
                cut_digest: CUT_DIGEST.to_owned(),
                catalog_digest: pinned_catalog_pair_from_vector()
                    .base_catalog_digest()
                    .to_owned(),
                verifier: VERIFIER_PROFILE_ID.to_owned(),
                evidence_digest: SEG_DAY1_DIGEST.to_owned(),
            };
            let (catalog, ir) = build_legacy_s05_catalog_and_ir();
            let s05_outcome = admit_query(
                &ir,
                &catalog,
                &legacy_ev.cut_digest,
                &legacy_ev.catalog_digest,
                std::slice::from_ref(&legacy_ev),
                &BTreeSet::from(["views".to_owned()]),
            )
            .expect("legacy S05 runs");
            assert!(matches!(s05_outcome, AdmissionOutcome::Admitted(_)));

            // Attempting to use only those legacy strings (verifier name + evidence digest)
            // in the F05 protected verifier MUST NOT establish coverage.
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let expected = build_expected_binding();
            let (mut witness, _) = build_attested_witness(&snapshot_digest);
            witness.authority_ref.verifier_profile_id = legacy_ev.verifier;
            witness.covered_content_digests =
                vec![SEG_DAY1_DIGEST.to_owned(), SEG_DAY2_DIGEST.to_owned()];
            rehash_witness(&mut witness);

            let outcome = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &WitnessProof::None,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(outcome.as_established().is_none());
        }

        /// Oracle: RFC 10 §2 & F05 Acceptance — Rejected always prevails over `RequiresEvidence`:
        /// an unknown authority presenting a mismatched or tampered statement is Rejected,
        /// and an expired statement with a tampered signature is Rejected.
        #[test]
        fn known_invalid_statement_rejects_even_when_authority_unknown_or_expired() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let mut expected = build_expected_binding();

            // Case 1: Unknown authority + namespace mismatch -> Rejected (not RequiresEvidence).
            let (mut witness, proof) = build_attested_witness(&snapshot_digest);
            UNKNOWN_ISSUER_ID.clone_into(&mut witness.authority_ref.issuer_id);
            rehash_witness(&mut witness);
            "other-org/wrong".clone_into(&mut expected.subject.namespace);

            let outcome1 = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(outcome1.status(), CoverageDecisionStatus::Rejected);

            // Case 2: Known authority + expired timestamp + tampered signature -> Rejected.
            let expected = build_expected_binding();
            let (witness2, mut proof2) = build_attested_witness(&snapshot_digest);
            if let WitnessProof::Attestation(ref mut att) = proof2 {
                att.signature = "f".repeat(64);
            }
            let outcome2 = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness2,
                    expected: &expected,
                    proof: &proof2,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts("2027-06-01T00:00:00Z"),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(outcome2.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                outcome2,
                WitnessVerificationOutcome::Rejected { ref reasons }
                    if reasons.iter().any(|r| matches!(r, WitnessRejectionReason::InvalidAttestation { .. }))
            ));
        }

        /// Oracle: RFC 10 §2 — An embedded key can never authorize itself, and an issuer's
        /// valid signature cannot be verified under another issuer's key.
        #[test]
        fn embedded_and_cross_issuer_keys_are_rejected() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = CountingVerifierSpy::new(build_offline_verifier());
            let expected = build_expected_binding();
            let (witness, mut proof) = build_attested_witness(&snapshot_digest);

            if let WitnessProof::Attestation(ref mut att) = proof {
                att.embedded_key_material = Some(ACTIVE_ATTESTER_SECRET_HEX.to_owned());
            }
            let embedded_outcome = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(embedded_outcome.status(), CoverageDecisionStatus::Rejected);
            assert_eq!(verifier.total_calls(), 0);
            assert!(matches!(
                embedded_outcome,
                WitnessVerificationOutcome::Rejected { ref reasons }
                    if reasons.contains(&WitnessRejectionReason::SelfAuthorizedKeyForbidden)
            ));

            // Key belonging to another issuer is rejected even with a valid signature.
            let cross_proof = WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    &witness,
                    &snapshot_digest,
                    AUDIENCE_INTERNAL,
                    OTHER_ISSUER_KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    OTHER_ISSUER_SECRET_HEX,
                )
                .unwrap(),
            );
            let cross_outcome = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &cross_proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(cross_outcome.status(), CoverageDecisionStatus::Rejected);
            assert_eq!(verifier.total_calls(), 0);
        }

        /// Oracle: RFC 10 §2 — Local reconstruction rejects tampered prefixes, tampered segment
        /// digests, and proof-kind mismatches; unavailable offline history yields `RequiresEvidence`.
        #[test]
        fn reconstruction_boundary_rejects_mismatches_and_requires_evidence_on_missing_history() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let expected = build_expected_binding();
            let (witness, proof) = build_reconstructed_witness(&snapshot_digest);

            // Missing history -> RequiresEvidence.
            let missing_outcome = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &WitnessProof::HistoryUnavailable {
                        detail: "committed prefix store absent offline".to_owned(),
                    },
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(
                missing_outcome.status(),
                CoverageDecisionStatus::RequiresEvidence
            );

            // Tampered prefix list -> Rejected.
            let mut bad_proof = proof.clone();
            if let WitnessProof::LocalReconstruction(ref mut rec) = bad_proof {
                rec.verified_prefix_digests = vec![PREFIX_1_DIGEST.to_owned()];
            }
            let bad_prefix_outcome = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &bad_proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(
                bad_prefix_outcome.status(),
                CoverageDecisionStatus::Rejected
            );

            // Supplying an attestation proof for a Reconstructed witness -> Rejected.
            let (_, att_proof) = build_attested_witness(&snapshot_digest);
            let kind_mismatch = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &att_proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(kind_mismatch.status(), CoverageDecisionStatus::Rejected);
        }

        /// Oracle: RFC 10 §2 — Manifest claim verification rejects witness digest mismatches,
        /// subject/segment discrepancies, and yields `RequiresEvidence` for Unestablished claims.
        #[test]
        fn manifest_claim_verification_rejects_mismatches_and_blocks_unestablished_claims() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let expected = build_expected_binding();
            let (witness, proof) = build_reconstructed_witness(&snapshot_digest);

            // Unestablished claim -> RequiresEvidence.
            let mut unestablished_manifest =
                build_manifest_for_witness(&witness, EstablishmentKind::Reconstructed);
            unestablished_manifest.coverage_claims[0].establishment_kind =
                EstablishmentKind::Unestablished;
            unestablished_manifest.coverage_claims[0].witness_digest = None;
            let outcome = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &unestablished_manifest,
                    claim_id: "claim-ken-two-days",
                    witness_request: VerificationRequest {
                        witness: &witness,
                        expected: &expected,
                        proof: &proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &verifier,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);

            // Segment temporal axis mismatch -> Rejected.
            let mut bad_axis_manifest =
                build_manifest_for_witness(&witness, EstablishmentKind::Reconstructed);
            bad_axis_manifest.segments[0].temporal_axis = Some(TemporalAxis {
                field_id: "day".to_owned(),
                temporal_role: TemporalRole::ObservationTime,
            });
            let bad_axis = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &bad_axis_manifest,
                    claim_id: "claim-ken-two-days",
                    witness_request: VerificationRequest {
                        witness: &witness,
                        expected: &expected,
                        proof: &proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &verifier,
            );
            assert_eq!(bad_axis.status(), CoverageDecisionStatus::Rejected);
        }

        /// Oracle: F05 Fuzz/Stress — Systematically mutate every single binding independently
        /// (all 10 subject fields, catalog pair, layer, relation, claim kind, axis role & field,
        /// verifier profile, audience, domain, covered content, trust snapshot, and expiry) across
        /// BOTH Attested and Reconstructed witnesses; zero mutations may produce `Established`.
        #[test]
        fn systematic_independent_binding_mutation_sweep_never_establishes() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let base_expected = build_expected_binding();
            let mutated_expectations = build_independent_mutated_expectations(&base_expected);

            let (att_w, att_p) = build_attested_witness(&snapshot_digest);
            let (rec_w, rec_p) = build_reconstructed_witness(&snapshot_digest);
            let baselines: [(&str, &CoverageWitness, &WitnessProof); 2] = [
                ("attested", &att_w, &att_p),
                ("reconstructed", &rec_w, &rec_p),
            ];

            let mut total_mutations = 0usize;
            for (mode, witness, proof) in baselines {
                let pos = verify_coverage_witness(
                    &VerificationRequest {
                        witness,
                        expected: &base_expected,
                        proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                    &verifier,
                );
                assert_eq!(
                    pos.status(),
                    CoverageDecisionStatus::Established,
                    "{mode} positive control must establish"
                );

                for (label, mutated) in &mutated_expectations {
                    let out = verify_coverage_witness(
                        &VerificationRequest {
                            witness,
                            expected: mutated,
                            proof,
                            trust_snapshot: &snapshot,
                            evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                            live_revocation_verified: false,
                            limits: &EvidenceLimits::DEFAULT,
                        },
                        &verifier,
                    );
                    assert_eq!(
                        out.status(),
                        CoverageDecisionStatus::Rejected,
                        "{mode} mutation {label} must be Rejected, got {out:?}"
                    );
                    assert!(out.as_established().is_none());
                    total_mutations += 1;
                }

                let mut rotated_snapshot = snapshot.clone();
                "rotated-snapshot".clone_into(&mut rotated_snapshot.snapshot_id);
                rotated_snapshot.snapshot_digest = None;
                let snap_out = verify_coverage_witness(
                    &VerificationRequest {
                        witness,
                        expected: &base_expected,
                        proof,
                        trust_snapshot: &rotated_snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                    &verifier,
                );
                assert_eq!(
                    snap_out.status(),
                    CoverageDecisionStatus::Rejected,
                    "{mode} rotated trust snapshot must be Rejected"
                );
                total_mutations += 1;
            }
            assert!(
                total_mutations >= 48,
                "must exercise every independent binding across both modes"
            );
        }

        /// Oracle: Timestamp parser enforces strict Gregorian calendar & leap-year boundaries.
        #[test]
        fn strict_utc_timestamp_rejects_invalid_dates_and_non_utc_formats() {
            assert!(UtcTimestamp::parse("2024-02-29T23:59:59Z").is_ok());
            assert!(UtcTimestamp::parse("2026-02-29T00:00:00Z").is_err());
            assert!(UtcTimestamp::parse("2026-04-31T00:00:00Z").is_err());
            assert!(UtcTimestamp::parse("2026-13-01T00:00:00Z").is_err());
            assert!(UtcTimestamp::parse("2026-01-01T24:00:00Z").is_err());
            assert!(UtcTimestamp::parse("2026-01-01T00:00:00+00:00").is_err());
            assert!(UtcTimestamp::parse("2026-01-01").is_err());
        }

        /// Oracle: RFC 10 §2 — Malformed witness self-digest, inverted validity window,
        /// and malformed trust snapshot JSON are rejected unconditionally.
        #[test]
        fn malformed_witness_and_trust_snapshot_inputs_are_rejected() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = CountingVerifierSpy::new(build_offline_verifier());
            let expected = build_expected_binding();

            // Stale witness self-digest -> Rejected before adapter runs.
            let (mut bad_digest_witness, proof) = build_attested_witness(&snapshot_digest);
            bad_digest_witness.witness_digest = Some("0".repeat(64));
            let out_digest = verify_coverage_witness(
                &VerificationRequest {
                    witness: &bad_digest_witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(out_digest.status(), CoverageDecisionStatus::Rejected);
            assert_eq!(verifier.total_calls(), 0);

            // Inverted validity window (validFrom >= validUntil) -> Rejected before adapter runs.
            let (mut inverted_witness, _) = build_attested_witness(&snapshot_digest);
            inverted_witness.authority_ref.valid_from = Some("2026-12-31T23:59:59Z".to_owned());
            inverted_witness.authority_ref.valid_until = Some("2026-01-01T00:00:00Z".to_owned());
            rehash_witness(&mut inverted_witness);
            let out_inv = verify_coverage_witness(
                &VerificationRequest {
                    witness: &inverted_witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(out_inv.status(), CoverageDecisionStatus::Rejected);
            assert_eq!(verifier.total_calls(), 0);

            // Trust snapshot strict JSON decoding rejects unknown fields, empty scope sets,
            // and attested issuers without pinned keys.
            let mut raw: Value = serde_json::from_str(TRUST_SNAPSHOT_FIXTURE).unwrap();
            raw["unknownExtra"] = Value::Bool(true);
            assert!(decode_trust_snapshot_json(&raw.to_string()).is_err());

            let mut empty_scope: Value = serde_json::from_str(TRUST_SNAPSHOT_FIXTURE).unwrap();
            empty_scope["authorities"][2]["scope"]["allowedNamespaces"] = Value::Array(vec![]);
            assert!(decode_trust_snapshot_json(&empty_scope.to_string()).is_err());

            let mut no_keys: Value = serde_json::from_str(TRUST_SNAPSHOT_FIXTURE).unwrap();
            no_keys["authorities"][2]["pinnedKeys"] = Value::Array(vec![]);
            assert!(decode_trust_snapshot_json(&no_keys.to_string()).is_err());
        }

        /// Oracle: RFC 10 §2 — Live revocation freshness policy refuses offline when unverified
        /// and succeeds only when live revocation freshness is explicitly established.
        #[test]
        fn live_revocation_policy_requires_freshness_confirmation() {
            let (mut snapshot, _) = load_fixture_snapshot();
            snapshot.freshness_policy = FreshnessPolicy::RequireLiveRevocation;
            snapshot.snapshot_digest = None;
            let snap_digest = trust_snapshot_digest_hex(&snapshot).unwrap();
            let verifier = build_offline_verifier();
            let expected = build_expected_binding();
            let (witness, proof) = build_attested_witness(&snap_digest);

            let offline_out = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(
                offline_out.status(),
                CoverageDecisionStatus::RequiresEvidence
            );

            let fresh_out = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: true,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(fresh_out.status(), CoverageDecisionStatus::Established);
        }

        /// Regression (BS-6): Per RFC 10 §2, `ContentRef::ExternalUnresolved` can never
        /// supply an offline witness — must refuse to establish for BOTH `Reconstructed`
        /// (`Rejected`) AND `Attested` (never `Established`).
        #[test]
        fn bs6_external_unresolved_segment_never_establishes_offline_for_reconstructed_or_attested()
        {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let expected = build_expected_binding();

            // 1. Reconstructed witness backed by ExternalUnresolved segment -> Rejected.
            let (rec_witness, rec_proof) = build_reconstructed_witness(&snapshot_digest);
            let mut rec_manifest =
                build_manifest_for_witness(&rec_witness, EstablishmentKind::Reconstructed);
            rec_manifest.segments[0].content_ref = ContentRef::ExternalUnresolved {
                uri: "s3://synthetic-bucket/external/segment-day1.parquet".to_owned(),
            };
            let rec_out = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &rec_manifest,
                    claim_id: "claim-ken-two-days",
                    witness_request: VerificationRequest {
                        witness: &rec_witness,
                        expected: &expected,
                        proof: &rec_proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &verifier,
            );
            assert_eq!(rec_out.status(), CoverageDecisionStatus::Rejected);
            assert!(rec_out.as_established().is_none());

            // 2. Validly signed Attested witness backed by ExternalUnresolved segment -> never Established.
            let (att_witness, att_proof) = build_attested_witness(&snapshot_digest);
            let mut att_manifest =
                build_manifest_for_witness(&att_witness, EstablishmentKind::Attested);
            att_manifest.segments[0].content_ref = ContentRef::ExternalUnresolved {
                uri: "s3://synthetic-bucket/external/segment-day1.parquet".to_owned(),
            };
            let att_out = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &att_manifest,
                    claim_id: "claim-ken-two-days",
                    witness_request: VerificationRequest {
                        witness: &att_witness,
                        expected: &expected,
                        proof: &att_proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &verifier,
            );
            assert_ne!(
                att_out.status(),
                CoverageDecisionStatus::Established,
                "ExternalUnresolved segment must never establish offline even for Attested witness: {att_out:?}"
            );
            assert_eq!(att_out.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(att_out.as_established().is_none());

            // 3. Invalid Attested witness + ExternalUnresolved -> Rejected still wins over RequiresEvidence.
            let mut bad_proof = att_proof;
            if let WitnessProof::Attestation(ref mut att) = bad_proof {
                att.signature = "0".repeat(64);
            }
            let invalid_att_out = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &att_manifest,
                    claim_id: "claim-ken-two-days",
                    witness_request: VerificationRequest {
                        witness: &att_witness,
                        expected: &expected,
                        proof: &bad_proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &verifier,
            );
            assert_eq!(invalid_att_out.status(), CoverageDecisionStatus::Rejected);
        }

        /// Regression (BLIND-5): An `Unestablished` manifest claim must STILL validate the
        /// supplied witness so known-invalid witnesses (`Failed`, tampered digest, revoked
        /// authority, embedded key) return `Rejected` instead of downgrading to `RequiresEvidence`.
        #[test]
        fn blind5_unestablished_manifest_claim_still_rejects_invalid_witness() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let expected = build_expected_binding();

            let (mut failed_witness, proof) = build_attested_witness(&snapshot_digest);
            let mut unestablished_manifest =
                build_manifest_for_witness(&failed_witness, EstablishmentKind::Attested);
            unestablished_manifest.coverage_claims[0].establishment_kind =
                EstablishmentKind::Unestablished;
            unestablished_manifest.coverage_claims[0].witness_digest = None;

            // 1. Tampered witness self-digest + Unestablished claim -> Rejected (not RequiresEvidence).
            failed_witness.witness_digest = Some("0".repeat(64));
            let tampered_out = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &unestablished_manifest,
                    claim_id: "claim-ken-two-days",
                    witness_request: VerificationRequest {
                        witness: &failed_witness,
                        expected: &expected,
                        proof: &proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &verifier,
            );
            assert_eq!(
                tampered_out.status(),
                CoverageDecisionStatus::Rejected,
                "tampered witness under Unestablished manifest claim must be Rejected: {tampered_out:?}"
            );

            // 2. Embedded self-authorized key + Unestablished claim -> Rejected.
            let (clean_witness, mut embedded_proof) = build_attested_witness(&snapshot_digest);
            if let WitnessProof::Attestation(ref mut att) = embedded_proof {
                att.embedded_key_material = Some(ACTIVE_ATTESTER_SECRET_HEX.to_owned());
            }
            let embedded_out = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &unestablished_manifest,
                    claim_id: "claim-ken-two-days",
                    witness_request: VerificationRequest {
                        witness: &clean_witness,
                        expected: &expected,
                        proof: &embedded_proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &verifier,
            );
            assert_eq!(
                embedded_out.status(),
                CoverageDecisionStatus::Rejected,
                "embedded key under Unestablished manifest claim must be Rejected: {embedded_out:?}"
            );
            assert!(matches!(
                embedded_out,
                WitnessVerificationOutcome::Rejected { ref reasons }
                    if reasons.contains(&WitnessRejectionReason::SelfAuthorizedKeyForbidden)
            ));
        }

        /// Regression (CR-12): An `Unestablished` manifest claim carrying a mismatched
        /// `witness_digest` must return `Rejected`, not `RequiresEvidence`.
        #[test]
        fn cr12_unestablished_claim_with_mismatched_witness_digest_is_rejected() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let expected = build_expected_binding();
            let (witness, proof) = build_attested_witness(&snapshot_digest);
            let mut manifest = build_manifest_for_witness(&witness, EstablishmentKind::Attested);
            manifest.coverage_claims[0].establishment_kind = EstablishmentKind::Unestablished;
            manifest.coverage_claims[0].witness_digest = Some("f".repeat(64));

            let out = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &manifest,
                    claim_id: "claim-ken-two-days",
                    witness_request: VerificationRequest {
                        witness: &witness,
                        expected: &expected,
                        proof: &proof,
                        trust_snapshot: &snapshot,
                        evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &verifier,
            );
            assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        }

        /// Regression (CR-13): Equality-only temporal domains must still bind
        /// `expected.temporal_axis.field_id`; changing only `field_id` must NOT establish.
        #[test]
        fn cr13_equality_only_domain_enforces_temporal_axis_field_binding() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = build_offline_verifier();
            let eq_domain = PopulationDomain {
                unrestricted: false,
                equalities: vec![FieldEquality {
                    field_id: "day".to_owned(),
                    value: CanonicalValue::String("2026-01-01".to_owned()),
                }],
                key_sets: vec![],
                intervals: vec![],
                null_constraints: vec![],
                temporal_role: Some(TemporalRole::EventTime),
            };
            let (mut witness, _) = build_attested_witness(&snapshot_digest);
            witness.domain = eq_domain.clone();
            rehash_witness(&mut witness);
            let proof = WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    &witness,
                    &snapshot_digest,
                    AUDIENCE_INTERNAL,
                    ACTIVE_ATTESTER_KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    ACTIVE_ATTESTER_SECRET_HEX,
                )
                .unwrap(),
            );
            let mut expected = build_expected_binding();
            expected.domain = Some(eq_domain);
            expected.temporal_axis = Some(TemporalAxis {
                field_id: "delivery_day".to_owned(),
                temporal_role: TemporalRole::EventTime,
            });
            let out = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
            assert!(out.as_established().is_none());
        }

        /// Regression (CR-14, CR-15, CR-16):
        /// - CR-15: Malformed reconstruction proof (`verified_prefix_digests = []`) returns
        ///   `Rejected` even when the inventory is absent offline (not `RequiresEvidence`).
        /// - CR-16: Narrow registered 2-day domain must NOT establish a forged wider 3-day witness.
        #[test]
        fn cr15_cr16_reconstruction_proof_structure_and_domain_binding() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let expected = build_expected_binding();
            let (witness, _) = build_reconstructed_witness(&snapshot_digest);

            // CR-15: Empty verifier (absent inventory) + empty verified_prefix_digests -> Rejected.
            let empty_verifier = OfflineTrustVerifier::new();
            let malformed_proof = WitnessProof::LocalReconstruction(ReconstructionProof {
                authoritative_inventory_digest: INVENTORY_DIGEST.to_owned(),
                verified_prefix_digests: Vec::new(),
                resolved_segment_digests: vec![
                    SEG_DAY1_DIGEST.to_owned(),
                    SEG_DAY2_DIGEST.to_owned(),
                ],
                bound_audience: AUDIENCE_INTERNAL.to_owned(),
                reconstruction_receipt_digest: "a".repeat(64),
            });
            let cr15_out = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &malformed_proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &empty_verifier,
            );
            assert_eq!(
                cr15_out.status(),
                CoverageDecisionStatus::Rejected,
                "malformed reconstruction proof must be Rejected even without inventory: {cr15_out:?}"
            );

            // CR-16: Registered 2-day inventory must NOT establish a forged 3-day witness.
            let verifier = build_offline_verifier();
            let mut wider_domain = two_day_domain();
            wider_domain.intervals[0].upper_exclusive =
                Some(CanonicalValue::String("2026-01-04".to_owned()));
            let mut wider_witness = witness;
            wider_witness.domain = wider_domain.clone();
            rehash_witness(&mut wider_witness);
            let wider_proof = WitnessProof::LocalReconstruction(
                OfflineTrustVerifier::build_reconstruction_proof(
                    &wider_witness,
                    &snapshot_digest,
                    AUDIENCE_INTERNAL,
                    INVENTORY_DIGEST,
                    &[PREFIX_1_DIGEST.to_owned(), PREFIX_2_DIGEST.to_owned()],
                    &[SEG_DAY1_DIGEST.to_owned(), SEG_DAY2_DIGEST.to_owned()],
                )
                .unwrap(),
            );
            let mut wider_expected = expected;
            wider_expected.domain = Some(wider_domain);
            let cr16_out = verify_coverage_witness(
                &VerificationRequest {
                    witness: &wider_witness,
                    expected: &wider_expected,
                    proof: &wider_proof,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &verifier,
            );
            assert_eq!(
                cr16_out.status(),
                CoverageDecisionStatus::Rejected,
                "narrow 2-day registered reconstruction must not establish 3-day witness: {cr16_out:?}"
            );
        }

        #[test]
        fn cr14_multi_segment_registration_under_same_cut_preserves_both() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();

            // CR-14: Registering a second segment under the SAME cut must NOT overwrite the first.
            let mut multi_verifier = build_offline_verifier();
            let day1_only_domain = PopulationDomain {
                unrestricted: false,
                equalities: vec![FieldEquality {
                    field_id: "repo".to_owned(),
                    value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                }],
                key_sets: vec![],
                intervals: vec![FieldInterval {
                    field_id: "day".to_owned(),
                    lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
                    upper_exclusive: Some(CanonicalValue::String("2026-01-02".to_owned())),
                }],
                null_constraints: vec![],
                temporal_role: Some(TemporalRole::EventTime),
            };
            multi_verifier
                .register_inventory(AuthoritativeInventoryRecord {
                    inventory_digest: INVENTORY_DIGEST.to_owned(),
                    provider_kind: "parley-vous".to_owned(),
                    namespace: "flyingrobots/ken".to_owned(),
                    native_cut_digest: CUT_DIGEST.to_owned(),
                    layer: Layer::Silver,
                    relation: "gh_profile_repo_daily".to_owned(),
                    claim_kind: CompletenessKind::CompleteRange,
                    domain: day1_only_domain.clone(),
                    verified_prefix_digests: vec![
                        PREFIX_1_DIGEST.to_owned(),
                        PREFIX_2_DIGEST.to_owned(),
                    ],
                    resolved_segment_digests: vec![SEG_DAY1_DIGEST.to_owned()],
                })
                .expect("register second segment on same cut");

            // Original 2-day witness still establishes after second registration!
            let (orig_w, orig_p) = build_reconstructed_witness(&snapshot_digest);
            let orig_out = verify_coverage_witness(
                &VerificationRequest {
                    witness: &orig_w,
                    expected: &build_expected_binding(),
                    proof: &orig_p,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &multi_verifier,
            );
            assert_eq!(
                orig_out.status(),
                CoverageDecisionStatus::Established,
                "first registered segment on same cut must still establish: {orig_out:?}"
            );

            // Second day-1-only witness ALSO establishes!
            let mut day1_w = orig_w;
            day1_w.domain = day1_only_domain.clone();
            day1_w.covered_content_digests = vec![SEG_DAY1_DIGEST.to_owned()];
            rehash_witness(&mut day1_w);
            let day1_p = WitnessProof::LocalReconstruction(
                OfflineTrustVerifier::build_reconstruction_proof(
                    &day1_w,
                    &snapshot_digest,
                    AUDIENCE_INTERNAL,
                    INVENTORY_DIGEST,
                    &[PREFIX_1_DIGEST.to_owned(), PREFIX_2_DIGEST.to_owned()],
                    &[SEG_DAY1_DIGEST.to_owned()],
                )
                .unwrap(),
            );
            let mut day1_expected = build_expected_binding();
            day1_expected.domain = Some(day1_only_domain);
            day1_expected.covered_content_digests = vec![SEG_DAY1_DIGEST.to_owned()];
            let day1_out = verify_coverage_witness(
                &VerificationRequest {
                    witness: &day1_w,
                    expected: &day1_expected,
                    proof: &day1_p,
                    trust_snapshot: &snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &multi_verifier,
            );
            assert_eq!(
                day1_out.status(),
                CoverageDecisionStatus::Established,
                "second registered segment on same cut must also establish: {day1_out:?}"
            );
        }

        fn verify_unknown_issuer_case(
            witness: &CoverageWitness,
            proof: &WitnessProof,
            expected: &ExpectedWitnessBinding,
            snapshot: &TrustSnapshot,
            verifier: &CountingVerifierSpy,
        ) -> WitnessVerificationOutcome {
            verify_coverage_witness(
                &VerificationRequest {
                    witness,
                    expected,
                    proof,
                    trust_snapshot: snapshot,
                    evaluation_time: eval_ts(EVAL_TIME_ACTIVE),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                verifier,
            )
        }

        fn assert_malformed_reconstruction_cases_rejected(
            snapshot: &TrustSnapshot,
            snapshot_digest: &str,
            expected: &ExpectedWitnessBinding,
            verifier: &CountingVerifierSpy,
        ) {
            let (mut witness, _) = build_reconstructed_witness(snapshot_digest);
            UNKNOWN_ISSUER_ID.clone_into(&mut witness.authority_ref.issuer_id);
            rehash_witness(&mut witness);
            let valid = OfflineTrustVerifier::build_reconstruction_proof(
                &witness,
                snapshot_digest,
                AUDIENCE_INTERNAL,
                INVENTORY_DIGEST,
                &[PREFIX_1_DIGEST.to_owned(), PREFIX_2_DIGEST.to_owned()],
                &[SEG_DAY1_DIGEST.to_owned(), SEG_DAY2_DIGEST.to_owned()],
            )
            .expect("valid reconstruction proof");

            let control = verify_unknown_issuer_case(
                &witness,
                &WitnessProof::LocalReconstruction(valid.clone()),
                expected,
                snapshot,
                verifier,
            );
            assert_eq!(control.status(), CoverageDecisionStatus::RequiresEvidence);

            let mut bad_inv = valid.clone();
            "not-a-valid-sha256-digest".clone_into(&mut bad_inv.authoritative_inventory_digest);
            let mut bad_segments = valid.clone();
            bad_segments.resolved_segment_digests = vec![SEG_DAY1_DIGEST.to_owned()];
            let mut empty_prefixes = valid.clone();
            empty_prefixes.verified_prefix_digests.clear();
            let mut bad_receipt = valid;
            "SHORT".clone_into(&mut bad_receipt.reconstruction_receipt_digest);

            for (label, malformed) in [
                ("invalid authoritative_inventory_digest", bad_inv),
                ("contradictory resolved_segment_digests", bad_segments),
                ("empty verified_prefix_digests", empty_prefixes),
                ("invalid reconstruction_receipt_digest", bad_receipt),
            ] {
                let out = verify_unknown_issuer_case(
                    &witness,
                    &WitnessProof::LocalReconstruction(malformed),
                    expected,
                    snapshot,
                    verifier,
                );
                assert_eq!(
                    out.status(),
                    CoverageDecisionStatus::Rejected,
                    "{label} with unknown issuer must be Rejected: {out:?}"
                );
            }
        }

        fn assert_malformed_attestation_cases_rejected(
            snapshot: &TrustSnapshot,
            snapshot_digest: &str,
            expected: &ExpectedWitnessBinding,
            verifier: &CountingVerifierSpy,
        ) {
            let (mut witness, _) = build_attested_witness(snapshot_digest);
            UNKNOWN_ISSUER_ID.clone_into(&mut witness.authority_ref.issuer_id);
            rehash_witness(&mut witness);
            let valid = OfflineTrustVerifier::sign_attestation(
                &witness,
                snapshot_digest,
                AUDIENCE_INTERNAL,
                OTHER_ISSUER_KEY_ID,
                KEN_HMAC_SHA256_ALG,
                OTHER_ISSUER_SECRET_HEX,
            )
            .expect("valid attestation proof");

            let control = verify_unknown_issuer_case(
                &witness,
                &WitnessProof::Attestation(valid.clone()),
                expected,
                snapshot,
                verifier,
            );
            assert_eq!(control.status(), CoverageDecisionStatus::RequiresEvidence);

            let mut empty_key = valid.clone();
            empty_key.key_id.clear();
            let mut empty_alg = valid.clone();
            "   ".clone_into(&mut empty_alg.algorithm);
            let mut empty_sig = valid;
            empty_sig.signature.clear();

            for (label, malformed) in [
                ("empty AttestationProof key_id", empty_key),
                ("whitespace AttestationProof algorithm", empty_alg),
                ("empty AttestationProof signature", empty_sig),
            ] {
                let out = verify_unknown_issuer_case(
                    &witness,
                    &WitnessProof::Attestation(malformed),
                    expected,
                    snapshot,
                    verifier,
                );
                assert_eq!(
                    out.status(),
                    CoverageDecisionStatus::Rejected,
                    "{label} with unknown issuer must be Rejected: {out:?}"
                );
            }
        }

        /// Regression (F-8): Malformed/contradictory `ReconstructionProof` and empty
        /// `AttestationProof` fields must ALWAYS yield `Rejected` even when `issuer_id`
        /// is unknown (never downgrading to `RequiresEvidence(UnknownAuthority)`).
        #[test]
        fn f8_malformed_proof_with_unknown_issuer_returns_rejected_over_unknown_authority() {
            let (snapshot, snapshot_digest) = load_fixture_snapshot();
            let verifier = CountingVerifierSpy::new(build_offline_verifier());
            let expected = build_expected_binding();

            assert_malformed_reconstruction_cases_rejected(
                &snapshot,
                &snapshot_digest,
                &expected,
                &verifier,
            );
            assert_malformed_attestation_cases_rejected(
                &snapshot,
                &snapshot_digest,
                &expected,
                &verifier,
            );
            assert_eq!(
                verifier.total_calls(),
                0,
                "unknown-issuer structural validation must reject before invoking adapter"
            );
        }
    }
}
