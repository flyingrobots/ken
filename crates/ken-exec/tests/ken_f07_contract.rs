//! Contract tests for `F07` — Require checked coverage at execution dispatch (`EF08`, `EF10`).
//!
//! Structured into `ken_f07_contract::golden` and `ken_f07_contract::boundary` so
//! `cargo test --test ken_f07_contract`, `cargo test ken_f07_contract::golden`, and
//! `cargo test ken_f07_contract::boundary` execute the exact acceptance probes for
//! `flyingrobots/ken#89`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f07_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_canon::{ExactInt, domain_digest_hex};
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget,
        SegmentRow, VerifiedSegmentClaim,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageDecisionStatus,
        CoverageManifest, CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind,
        EvidenceLimits, EvidenceSubject, FieldEquality, FieldInterval, ObservationKind,
        OperationKind, PopulationDomain, SegmentDescriptor, TemporalAxis, TypedFieldRef,
        WitnessCheckResult, manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintLimits;
    use ken_compiler::trust::{
        AuthorityScope, ExpectedWitnessBinding, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus,
        ManifestVerificationRequest, OfflineTrustVerifier, PinnedCatalogPair, ScopeBinding,
        TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey, UtcTimestamp,
        VerificationRequest, WitnessProof, trust_snapshot_digest_hex, verify_coverage_witness,
        verify_manifest_witness,
    };
    use ken_compiler::{
        AccessDenialKind, AudienceGrant, CheckedAdmissionOutcome, CheckedAdmissionRequest,
        CheckedAdmissionWithClaimsRequest, CheckedAuthorization, CheckedExecutionContext,
        CheckedRefusalReason, DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, FieldMeta,
        Layer, LiteralValue, MeasureLaw, ObligationEvidence, ObligationStatus, QueryIr,
        RelationMeta, SemanticType, TemporalRole, admit_checked_query,
        admit_checked_query_with_claims, parse_sql_to_ir, run_if_checked_admitted,
    };
    use ken_exec::{
        CHECKED_EXECUTION_RECEIPT_DOMAIN, CHECKED_EXECUTION_RECEIPT_VERSION,
        CheckedDispatchContracts, CheckedDispatchRequest, CheckedExecError,
        CheckedExecutionReceipt, DERIVATION_RECEIPT_DOMAIN, DERIVATION_RECEIPT_VERSION,
        ExecContext, ExecError, ExecutionMetadata, InMemoryCutProvider, Row, ScanSpyFault,
        ScanSpyOutcome, ScanSpyProvider, Value, execute_checked, verify_checked_execution_receipt,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID,
        NumericProfile, profile_digest_hex,
    };
    use serde_json::{Value as JsonValue, json};

    const RFC10_TWO_DAY_KEN_SQL: &str = "\
        SELECT repo, SUM(views) AS views \
        FROM gh_profile_repo_daily \
        WHERE repo = 'flyingrobots/ken' \
          AND day >= '2026-01-01' AND day < '2026-01-03' \
        GROUP BY repo";

    const RFC10_THREE_DAY_KEN_SQL: &str = "\
        SELECT repo, SUM(views) AS views \
        FROM gh_profile_repo_daily \
        WHERE repo = 'flyingrobots/ken' \
          AND day >= '2026-01-01' AND day < '2026-01-04' \
        GROUP BY repo";

    const CUT1_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CUT2_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const BASE_CATALOG_DIGEST: &str =
        "3333333333333333333333333333333333333333333333333333333333333333";
    const ALT_BASE_CATALOG_DIGEST: &str =
        "3434343434343434343434343434343434343434343434343434343434343434";
    const COMPANION_CATALOG_DIGEST: &str =
        "4444444444444444444444444444444444444444444444444444444444444444";
    const ALT_COMPANION_CATALOG_DIGEST: &str =
        "4545454545454545454545454545454545454545454545454545454545454545";
    const ADMISSION_POLICY_DIGEST: &str =
        "6666666666666666666666666666666666666666666666666666666666666666";
    const ALT_ADMISSION_POLICY_DIGEST: &str =
        "6767676767676767676767676767676767676767676767676767676767676767";

    const PROVIDER_KIND: &str = "parley-vous";
    const NAMESPACE: &str = "flyingrobots/ken";
    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const ISSUER_ID: &str = "ken.trusted-attester/v1";
    const REVOKED_ISSUER_ID: &str = "ken.revoked-attester/v1";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const AUDIENCE_INTERNAL: &str = "audience:internal-analytics";
    const AUDIENCE_EXTERNAL: &str = "audience:external-partner";
    const POPULATION_SCOPE: &str = "repo=flyingrobots/ken;layer=silver";
    const ACTIVE_KEY_ID: &str = "key-f07-active-2026";
    const ACTIVE_SECRET_HEX: &str =
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";
    const EXPIRED_TIME: &str = "2027-01-01T00:00:00Z";

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn load_f07_fixture() -> JsonValue {
        let path = repo_root().join("fixtures/evidence/ef08_ef10_checked_dispatch_cases.json");
        let raw = fs::read_to_string(&path).expect("read ef08_ef10_checked_dispatch_cases.json");
        serde_json::from_str(&raw).expect("parse ef08_ef10_checked_dispatch_cases.json")
    }

    fn gh_profile_catalog() -> BTreeMap<String, RelationMeta> {
        let path = repo_root().join("fixtures/gh-profile/catalog_v2.json");
        let raw = fs::read_to_string(&path).expect("read catalog_v2.json");
        let doc: JsonValue = serde_json::from_str(&raw).expect("parse catalog_v2.json");
        let mut out = BTreeMap::new();
        for rel in doc["relations"].as_array().expect("relations") {
            let name = rel["name"].as_str().expect("name").to_owned();
            let grain: Vec<String> = rel["grain"]
                .as_array()
                .expect("grain")
                .iter()
                .map(|g| g.as_str().expect("grain str").to_owned())
                .collect();
            let mut fields = BTreeMap::new();
            for field in rel["fields"].as_array().expect("fields") {
                let field_id = field["id"].as_str().expect("id").to_owned();
                let st = &field["semanticType"];
                let law = match st["law"].as_str().expect("law") {
                    "SUM" => MeasureLaw::Sum,
                    "RATIO" => MeasureLaw::Ratio,
                    _ => MeasureLaw::NonAdditive,
                };
                let temporal_role = st["temporalRole"].as_str().map(|r| match r {
                    "EVENT_TIME" => TemporalRole::EventTime,
                    "OBSERVATION_TIME" => TemporalRole::ObservationTime,
                    other => panic!("unexpected temporalRole {other}"),
                });
                let additive_across = st["additiveAcross"]
                    .as_array()
                    .expect("additiveAcross")
                    .iter()
                    .map(|d| d.as_str().expect("dim").to_owned())
                    .collect();
                fields.insert(
                    field_id.clone(),
                    FieldMeta {
                        field_id,
                        quantity_kind: st["quantityKind"].as_str().expect("qk").to_owned(),
                        unit: st["unit"].as_str().expect("unit").to_owned(),
                        currency: st["currency"].as_str().map(str::to_owned),
                        temporal_role,
                        law,
                        additive_across,
                    },
                );
            }
            out.insert(
                name.clone(),
                RelationMeta {
                    name,
                    grain,
                    fields,
                },
            );
        }
        out
    }

    fn gh_profile_exec_rows() -> Vec<Row> {
        let path = repo_root().join("fixtures/gh-profile/frozen_cut.json");
        let raw = fs::read_to_string(&path).expect("read frozen_cut.json");
        let doc: JsonValue = serde_json::from_str(&raw).expect("parse frozen_cut.json");
        let tracker = ExactTracker::new(ExactBudget::default());
        let mut out = Vec::new();
        for row in doc["rows"].as_array().expect("rows") {
            let mut fields = BTreeMap::new();
            fields.insert(
                "day".to_owned(),
                Value::String(row["day"].as_str().expect("day").to_owned()),
            );
            fields.insert(
                "repo".to_owned(),
                Value::String(row["repo"].as_str().expect("repo").to_owned()),
            );
            fields.insert(
                "observed_at".to_owned(),
                Value::String(row["observed_at"].as_str().expect("observed_at").to_owned()),
            );
            fields.insert(
                "commits".to_owned(),
                Value::ExactInt(
                    ExactBigInt::from_i128(
                        i128::from(row["commits"].as_i64().expect("commits")),
                        &tracker,
                    )
                    .expect("commits"),
                ),
            );
            fields.insert(
                "views".to_owned(),
                Value::ExactInt(
                    ExactBigInt::from_i128(
                        i128::from(row["views"].as_i64().expect("views")),
                        &tracker,
                    )
                    .expect("views"),
                ),
            );
            if let Some(c) = row["clones"].as_i64() {
                fields.insert(
                    "clones".to_owned(),
                    Value::ExactInt(
                        ExactBigInt::from_i128(i128::from(c), &tracker).expect("clones"),
                    ),
                );
            } else {
                fields.insert("clones".to_owned(), Value::Null);
            }
            fields.insert(
                "unique_visitors".to_owned(),
                Value::ExactInt(
                    ExactBigInt::from_i128(
                        i128::from(row["unique_visitors"].as_i64().expect("uv")),
                        &tracker,
                    )
                    .expect("uv"),
                ),
            );
            let evidence_refs: Vec<String> = row["evidenceRefs"]
                .as_array()
                .expect("evidenceRefs")
                .iter()
                .map(|v| v.as_str().expect("ev").to_owned())
                .collect();
            out.push(Row::with_evidence(fields, evidence_refs));
        }
        out
    }

    fn gh_field_types() -> BTreeMap<(String, String), SemanticType> {
        BTreeMap::from([
            (
                ("gh_profile_repo_daily".to_owned(), "day".to_owned()),
                SemanticType::String,
            ),
            (
                ("gh_profile_repo_daily".to_owned(), "repo".to_owned()),
                SemanticType::String,
            ),
            (
                ("gh_profile_repo_daily".to_owned(), "observed_at".to_owned()),
                SemanticType::Timestamp,
            ),
            (
                ("gh_profile_repo_daily".to_owned(), "commits".to_owned()),
                SemanticType::ExactInt,
            ),
            (
                ("gh_profile_repo_daily".to_owned(), "views".to_owned()),
                SemanticType::ExactInt,
            ),
            (
                ("gh_profile_repo_daily".to_owned(), "clones".to_owned()),
                SemanticType::ExactInt,
            ),
        ])
    }

    fn silver_repo_daily_fields() -> Vec<TypedFieldRef> {
        vec![
            TypedFieldRef {
                field_id: "clones".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "commits".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "day".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("day".to_owned()),
                currency: None,
                temporal_role: Some(TemporalRole::EventTime),
            },
            TypedFieldRef {
                field_id: "observed_at".to_owned(),
                semantic_type: SemanticType::Timestamp,
                unit: Some("timestamp".to_owned()),
                currency: None,
                temporal_role: Some(TemporalRole::ObservationTime),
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
        ]
    }

    fn ken_segment_row(day: &str, views: i64) -> SegmentRow {
        let mut values = BTreeMap::new();
        values.insert("day".to_owned(), CanonicalValue::String(day.to_owned()));
        values.insert(
            "repo".to_owned(),
            CanonicalValue::String("flyingrobots/ken".to_owned()),
        );
        values.insert(
            "views".to_owned(),
            CanonicalValue::ExactInt(ExactInt::parse(&views.to_string()).expect("views")),
        );
        SegmentRow { values }
    }

    fn catalog_pair() -> PinnedCatalogPair {
        PinnedCatalogPair::new(BASE_CATALOG_DIGEST, COMPANION_CATALOG_DIGEST).expect("catalog pair")
    }

    fn exact_profile_digest() -> String {
        profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest")
    }

    fn subject_for(cut_digest: &str, audience: &str) -> EvidenceSubject {
        let pair = catalog_pair();
        let scope = ScopeBinding::new(audience, POPULATION_SCOPE).expect("scope binding");
        EvidenceSubject {
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            native_cut_digest: cut_digest.to_owned(),
            resolver_version: RESOLVER_VERSION.to_owned(),
            catalog_digest: pair.base_catalog_digest().to_owned(),
            evidence_catalog_digest: Some(pair.evidence_catalog_digest().to_owned()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: exact_profile_digest(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        }
    }

    fn authorization_for(
        audience: &str,
        grant: AudienceGrant,
        disclosure_policy: DiagnosticDisclosurePolicy,
    ) -> CheckedAuthorization {
        CheckedAuthorization {
            audience: audience.to_owned(),
            population_scope: POPULATION_SCOPE.to_owned(),
            grant,
            authorized_relations: BTreeSet::from(["gh_profile_repo_daily".to_owned()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ]),
            disclosure_policy,
        }
    }

    fn build_trust_snapshot_and_verifier() -> (TrustSnapshot, String, OfflineTrustVerifier) {
        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(ACTIVE_KEY_ID, KEN_HMAC_SHA256_ALG, ACTIVE_SECRET_HEX)
            .expect("register key");

        let scope = AuthorityScope {
            allowed_authority_kinds: vec![AuthorityKind::Attested, AuthorityKind::Reconstructed],
            allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
            allowed_providers: vec![PROVIDER_KIND.to_owned()],
            allowed_namespaces: vec![NAMESPACE.to_owned()],
            allowed_audiences: vec![AUDIENCE_INTERNAL.to_owned(), AUDIENCE_EXTERNAL.to_owned()],
            allowed_layers: vec![Layer::Silver],
            allowed_relations: vec!["gh_profile_repo_daily".to_owned()],
            allowed_claim_kinds: vec![
                CompletenessKind::CompleteRange,
                CompletenessKind::EmptyCompleteRange,
                CompletenessKind::CompleteRelation,
            ],
            allowed_scope_digests: Vec::new(),
        };

        let mut snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "trust-f07-v1".to_owned(),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: ISSUER_ID.to_owned(),
                scope,
                pinned_keys: vec![TrustedKey {
                    key_id: ACTIVE_KEY_ID.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some(VALID_FROM.to_owned()),
                valid_until: Some(VALID_UNTIL.to_owned()),
                revoked: false,
            }],
            revoked_issuers: vec![REVOKED_ISSUER_ID.to_owned()],
            revoked_key_ids: Vec::new(),
            snapshot_digest: None,
        };
        let digest = trust_snapshot_digest_hex(&snapshot).expect("snapshot digest");
        snapshot.snapshot_digest = Some(digest.clone());
        (snapshot, digest, verifier)
    }

    struct TwoDayHarness {
        ir: QueryIr,
        subject: EvidenceSubject,
        catalog: BTreeMap<String, RelationMeta>,
        catalog_pair: PinnedCatalogPair,
        field_types: BTreeMap<(String, String), SemanticType>,
        manifest: CoverageManifest,
        claim_inputs: BTreeMap<String, ClaimVerificationInput>,
        trust_snapshot: TrustSnapshot,
        trust_snapshot_digest: String,
        verifier: OfflineTrustVerifier,
        store: CutBoundSegmentStore,
        solver_config: CoverageSolverConfig,
        authorization: CheckedAuthorization,
        provider: ScanSpyProvider<InMemoryCutProvider>,
        exec_ctx: ExecContext,
    }

    fn two_day_domain() -> PopulationDomain {
        PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "repo".to_owned(),
                value: CanonicalValue::String("flyingrobots/ken".to_owned()),
            }],
            key_sets: Vec::new(),
            intervals: vec![FieldInterval {
                field_id: "day".to_owned(),
                lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
                upper_exclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
            }],
            null_constraints: Vec::new(),
            temporal_role: Some(TemporalRole::EventTime),
            unrestricted: false,
        }
    }

    fn build_two_day_manifest_and_claims(
        subject: &EvidenceSubject,
        trust_snapshot_digest: &str,
        audience: &str,
        content_digest: &str,
        byte_length: u64,
    ) -> (CoverageManifest, BTreeMap<String, ClaimVerificationInput>) {
        let domain = two_day_domain();
        let mut witness = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: "wit-f07-two-day".to_owned(),
            subject: subject.clone(),
            layer: Layer::Silver,
            relation: "gh_profile_repo_daily".to_owned(),
            claim_kind: CompletenessKind::CompleteRange,
            domain: domain.clone(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![content_digest.to_owned()],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Attested,
                issuer_id: ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: Some(trust_snapshot_digest.to_owned()),
                valid_from: Some(VALID_FROM.to_owned()),
                valid_until: Some(VALID_UNTIL.to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let w_digest = witness_digest_hex(&witness).expect("witness digest");
        witness.witness_digest = Some(w_digest.clone());

        let att = OfflineTrustVerifier::sign_attestation(
            &witness,
            trust_snapshot_digest,
            audience,
            ACTIVE_KEY_ID,
            KEN_HMAC_SHA256_ALG,
            ACTIVE_SECRET_HEX,
        )
        .expect("sign attestation");

        let mut manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            segments: vec![SegmentDescriptor {
                segment_id: "seg-ken-days-01-02".to_owned(),
                layer: Layer::Silver,
                relation: "gh_profile_repo_daily".to_owned(),
                grain: vec!["day".to_owned(), "repo".to_owned()],
                fields: silver_repo_daily_fields(),
                domain,
                temporal_axis: Some(TemporalAxis {
                    field_id: "day".to_owned(),
                    temporal_role: TemporalRole::EventTime,
                }),
                completeness_kind: CompletenessKind::CompleteRange,
                content_ref: ContentRef::Local {
                    content_digest: content_digest.to_owned(),
                    byte_length,
                },
            }],
            coverage_claims: vec![CoverageClaim {
                claim_id: "claim-two-day".to_owned(),
                segment_id: "seg-ken-days-01-02".to_owned(),
                establishment_kind: EstablishmentKind::Attested,
                witness_digest: Some(w_digest),
            }],
            manifest_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let m_digest = manifest_digest_hex(&manifest).expect("manifest digest");
        manifest.manifest_digest = Some(m_digest);

        let claim_inputs = BTreeMap::from([(
            "claim-two-day".to_owned(),
            ClaimVerificationInput {
                witness,
                proof: WitnessProof::Attestation(att),
            },
        )]);
        (manifest, claim_inputs)
    }

    impl TwoDayHarness {
        fn new(
            audience: &str,
            grant: AudienceGrant,
            disclosure: DiagnosticDisclosurePolicy,
        ) -> Self {
            let catalog = gh_profile_catalog();
            let ir = parse_sql_to_ir(RFC10_TWO_DAY_KEN_SQL).expect("parse two-day SQL");
            let subject = subject_for(CUT1_DIGEST, audience);
            let pair = catalog_pair();
            let (trust_snapshot, trust_snapshot_digest, verifier) =
                build_trust_snapshot_and_verifier();

            let mut store =
                CutBoundSegmentStore::new(PROVIDER_KIND, NAMESPACE, CUT1_DIGEST).expect("store");
            let (content_digest, byte_length) = store
                .register_segment_rows(
                    "seg-ken-days-01-02",
                    vec![
                        ken_segment_row("2026-01-01", 240),
                        ken_segment_row("2026-01-02", 90),
                    ],
                )
                .expect("register segment");

            let (manifest, claim_inputs) = build_two_day_manifest_and_claims(
                &subject,
                &trust_snapshot_digest,
                audience,
                &content_digest,
                byte_length,
            );

            let solver_config = CoverageSolverConfig {
                admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
                trust_profile_digest: trust_snapshot_digest.clone(),
                proof_budget: ProofBudget::DEFAULT,
                evidence_limits: EvidenceLimits::DEFAULT,
            };

            let mut mem = InMemoryCutProvider::new();
            mem.insert(CUT1_DIGEST, "gh_profile_repo_daily", gh_profile_exec_rows());
            let provider = ScanSpyProvider::new(mem);

            let authorization = authorization_for(audience, grant, disclosure);
            let exec_ctx = ExecContext::with_scopes(["gh_profile_repo_daily"]);

            Self {
                ir,
                subject,
                catalog,
                catalog_pair: pair,
                field_types: gh_field_types(),
                manifest,
                claim_inputs,
                trust_snapshot,
                trust_snapshot_digest,
                verifier,
                store,
                solver_config,
                authorization,
                provider,
                exec_ctx,
            }
        }

        fn admit(&self) -> CheckedAdmissionOutcome {
            let req = CheckedAdmissionRequest {
                ir: &self.ir,
                operation: OperationKind::Query,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &self.subject,
                catalog: &self.catalog,
                catalog_pair: &self.catalog_pair,
                field_types: &self.field_types,
                manifest: &self.manifest,
                claim_inputs: &self.claim_inputs,
                trust_snapshot: &self.trust_snapshot,
                authorization: &self.authorization,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).expect("eval time"),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &BTreeSet::new(),
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &self.solver_config,
            };
            admit_checked_query(&req, &self.verifier, &self.store)
        }

        fn default_contracts(&self) -> CheckedDispatchContracts<'_> {
            CheckedDispatchContracts {
                provider_kind: PROVIDER_KIND,
                namespace: NAMESPACE,
                active_cut_digest: CUT1_DIGEST,
                resolver_version: RESOLVER_VERSION,
                catalog_pair: &self.catalog_pair,
                trust_snapshot_digest: &self.trust_snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                authorization: &self.authorization,
                dispatch_time: UtcTimestamp::parse(DISPATCH_TIME).expect("dispatch time"),
            }
        }

        fn sample_metadata(invocation: &str) -> ExecutionMetadata {
            ExecutionMetadata {
                invocation_id: invocation.to_owned(),
                physical_plan_id: "checked-ref-exec/v1".to_owned(),
                elapsed_ms: 4,
                cache_hit: false,
            }
        }
    }

    fn extract_views_i64(rows: &[Row]) -> i64 {
        assert_eq!(rows.len(), 1, "expected 1 grouped KEN row");
        match rows[0].fields.get("views") {
            Some(Value::ExactInt(v)) => v.to_canonical_string().parse::<i64>().expect("i64"),
            other => panic!("expected ExactInt views, got {other:?}"),
        }
    }

    pub mod golden {
        use super::*;

        /// Acceptance probe `ken_f07_contract::golden` (`EF08`):
        /// An established two-day KEN request reaches the authorized provider exactly once,
        /// produces 330 views with verified lineage, and emits a verified canonical receipt
        /// invariant to non-semantic invocation metadata.
        #[test]
        fn established_two_day_request_reaches_authorized_provider_exactly_once() {
            let fixture = load_f07_fixture();
            let expected_views = fixture["golden"]["expectedViewsSum"].as_i64().unwrap();
            let expected_scans =
                usize::try_from(fixture["golden"]["expectedScanCount"].as_u64().unwrap()).unwrap();
            let expected_refs: Vec<String> = fixture["golden"]["expectedEvidenceRefs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect();

            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );

            // Admission is pure: zero provider scans.
            let outcome = harness.admit();
            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            assert_eq!(harness.provider.scan_count(), 0);

            let checked: CheckedExecutionContext =
                outcome.into_admitted().expect("expected admitted context");
            assert_eq!(
                checked.decision().status,
                CoverageDecisionStatus::Established
            );
            assert_eq!(checked.selected_segment_ids(), &["seg-ken-days-01-02"]);
            assert_ne!(checked.accepted_witness_digests(), &[] as &[String]);
            assert_eq!(checked.binding_digest().len(), 64);

            // Dispatch once with matching contracts and authorized ExecContext.
            let contracts = harness.default_contracts();
            let req = CheckedDispatchRequest::with_default_budget(
                &checked,
                &harness.ir,
                &contracts,
                &harness.exec_ctx,
                TwoDayHarness::sample_metadata("inv-f07-golden-1"),
            );
            let result = execute_checked(&req, &harness.provider).expect("checked execution");

            // Provider reached EXACTLY once!
            assert_eq!(harness.provider.scan_count(), expected_scans);
            let spy_log = harness.provider.log();
            assert_eq!(spy_log.total_scans, 1);
            assert_eq!(spy_log.events.len(), 1);
            assert_eq!(spy_log.events[0].cut_digest, CUT1_DIGEST);
            assert_eq!(spy_log.events[0].relation, "gh_profile_repo_daily");
            assert_eq!(spy_log.events[0].layer, Layer::Silver);
            assert!(matches!(
                spy_log.events[0].outcome,
                ScanSpyOutcome::Succeeded { row_count: 6 }
            ));

            // Exact semantic result and lineage.
            assert_eq!(extract_views_i64(&result.rows), expected_views);
            assert_eq!(result.rows[0].evidence_refs, expected_refs);

            // Verified canonical checked receipt (legacy DerivationReceipt preserved intact).
            assert_eq!(result.receipt.version, CHECKED_EXECUTION_RECEIPT_VERSION);
            assert_eq!(result.receipt.provider_scan_count, 1);
            assert_eq!(
                result.receipt.context_binding_digest,
                checked.binding_digest()
            );
            assert_eq!(result.receipt.decision_digest, checked.decision_digest());
            assert_eq!(result.receipt.audience, AUDIENCE_INTERNAL);
            verify_checked_execution_receipt(&result.receipt, &result.rows)
                .expect("checked receipt must verify");

            // Re-running with different non-semantic metadata yields identical semantic digests.
            let req_b = CheckedDispatchRequest::with_default_budget(
                &checked,
                &harness.ir,
                &contracts,
                &harness.exec_ctx,
                ExecutionMetadata {
                    invocation_id: "inv-f07-golden-2".to_owned(),
                    physical_plan_id: "alt-physical-plan".to_owned(),
                    elapsed_ms: 999,
                    cache_hit: true,
                },
            );
            let result_b = execute_checked(&req_b, &harness.provider).expect("second dispatch");
            assert_eq!(
                result.receipt.checked_receipt_digest,
                result_b.receipt.checked_receipt_digest
            );
            assert_eq!(
                result.receipt.derivation_receipt.derivation_digest,
                result_b.receipt.derivation_receipt.derivation_digest
            );
        }

        /// Helper `run_if_checked_admitted` executes closure only on Admitted.
        #[test]
        fn run_if_checked_admitted_executes_only_when_established() {
            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let outcome = harness.admit();
            let ran = run_if_checked_admitted(&outcome, |ctx| ctx.decision_digest().to_owned());
            assert!(ran.is_some());
        }

        /// Pre-verified F05 `VerifiedSegmentClaim` (carrying private `CheckedWitness`)
        /// admits cleanly via `admit_checked_query_with_claims` and reaches the provider once.
        #[test]
        fn admit_checked_query_with_claims_reaches_provider_once() {
            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let claim_input = harness.claim_inputs.get("claim-two-day").unwrap();
            let seg = &harness.manifest.segments[0];
            let content_digest = match &seg.content_ref {
                ContentRef::Local { content_digest, .. } => content_digest.clone(),
                ContentRef::ExternalUnresolved { .. } => panic!("expected local content ref"),
            };
            let expected = ExpectedWitnessBinding {
                subject: harness.subject.clone(),
                catalog_pair: harness.catalog_pair.clone(),
                layer: seg.layer,
                relation: seg.relation.clone(),
                claim_kind: seg.completeness_kind,
                temporal_axis: seg.temporal_axis.clone(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                audience: AUDIENCE_INTERNAL.to_owned(),
                scope_binding: Some(harness.authorization.scope_binding().unwrap()),
                domain: Some(seg.domain.clone()),
                covered_content_digests: vec![content_digest],
                instantiated_requirement_digest: None,
                derivation_digest: None,
            };
            let verification = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &harness.manifest,
                    claim_id: "claim-two-day",
                    witness_request: VerificationRequest {
                        witness: &claim_input.witness,
                        expected: &expected,
                        proof: &claim_input.proof,
                        trust_snapshot: &harness.trust_snapshot,
                        evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &harness.verifier,
            );
            let verified_claims = vec![VerifiedSegmentClaim {
                claim_id: "claim-two-day".to_owned(),
                segment_id: "seg-ken-days-01-02".to_owned(),
                verification,
            }];

            let req = CheckedAdmissionWithClaimsRequest {
                ir: &harness.ir,
                operation: OperationKind::Query,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &harness.subject,
                catalog: &harness.catalog,
                catalog_pair: &harness.catalog_pair,
                field_types: &harness.field_types,
                manifest: &harness.manifest,
                verified_claims: &verified_claims,
                trust_snapshot: &harness.trust_snapshot,
                authorization: &harness.authorization,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &BTreeSet::new(),
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &harness.solver_config,
            };
            let checked = admit_checked_query_with_claims(&req, &harness.store)
                .into_admitted()
                .expect("pre-verified claims must admit");
            assert_eq!(harness.provider.scan_count(), 0);

            let contracts = harness.default_contracts();
            let dreq = CheckedDispatchRequest::with_default_budget(
                &checked,
                &harness.ir,
                &contracts,
                &harness.exec_ctx,
                TwoDayHarness::sample_metadata("claims-golden"),
            );
            let res = execute_checked(&dreq, &harness.provider).expect("dispatch");
            assert_eq!(harness.provider.scan_count(), 1);
            assert_eq!(extract_views_i64(&res.rows), 330);
        }
    }

    pub mod boundary {
        use super::*;

        fn apply_admission_refusal_scenario(
            harness: &mut TwoDayHarness,
            scenario: &str,
            required_disjointness: &mut BTreeSet<String>,
            eval_time: &mut UtcTimestamp,
        ) {
            match scenario {
                "missing_day_three_coverage" => {
                    harness.ir = parse_sql_to_ir(RFC10_THREE_DAY_KEN_SQL).expect("three-day SQL");
                }
                "open_disjointness_obligation" => {
                    required_disjointness.insert("views".to_owned());
                }
                "static_e042_rejection" => {
                    let bad_sql = "SELECT repo, SUM(unique_visitors) AS bad FROM gh_profile_repo_daily GROUP BY repo";
                    harness.ir = parse_sql_to_ir(bad_sql).expect("bad SQL");
                }
                "unestablished_manifest_claim" => {
                    harness.manifest.coverage_claims[0].establishment_kind =
                        EstablishmentKind::Unestablished;
                    harness.manifest.coverage_claims[0].witness_digest = None;
                    harness.manifest.manifest_digest = None;
                    let md = manifest_digest_hex(&harness.manifest).unwrap();
                    harness.manifest.manifest_digest = Some(md);
                }
                "revoked_issuer" => {
                    harness
                        .trust_snapshot
                        .revoked_issuers
                        .push(ISSUER_ID.to_owned());
                    harness.trust_snapshot.snapshot_digest = None;
                    let td = trust_snapshot_digest_hex(&harness.trust_snapshot).unwrap();
                    harness.trust_snapshot.snapshot_digest = Some(td.clone());
                    harness.solver_config.trust_profile_digest = td;
                }
                "stale_trust_snapshot" => {
                    *eval_time = UtcTimestamp::parse(EXPIRED_TIME).unwrap();
                }
                "relation_scope_denied" => {
                    harness.authorization.authorized_relations.clear();
                }
                "observation_not_permitted" => {
                    harness
                        .authorization
                        .permitted_observations
                        .remove(&ObservationKind::Lineage);
                }
                "numeric_profile_digest_tampered" => {
                    harness.subject.numeric_profile_digest = "9".repeat(64);
                }
                other => panic!("unknown admission refusal scenario {other}"),
            }
        }

        /// Admission refusal matrix (`EF08`): missing coverage, open S05 obligation,
        /// static E042, unestablished claim, revoked issuer, stale snapshot, denied relation,
        /// unpermitted observation, and tampered numeric profile digest ALL perform zero scans.
        #[test]
        fn admission_refusal_matrix_performs_zero_provider_scans() {
            let fixture = load_f07_fixture();
            let cases = fixture["admissionRefusalCases"].as_array().unwrap();
            assert_ne!(cases.len(), 0);

            for case in cases {
                let case_id = case["id"].as_str().unwrap();
                let scenario = case["scenario"].as_str().unwrap();
                let expected_status = case["expectedStatus"].as_str().unwrap();
                let expected_scans =
                    usize::try_from(case["expectedScans"].as_u64().unwrap()).unwrap();

                let mut harness = TwoDayHarness::new(
                    AUDIENCE_INTERNAL,
                    AudienceGrant::Entitled,
                    DiagnosticDisclosurePolicy::FullInternal,
                );
                let mut required_disjointness = BTreeSet::new();
                let mut eval_time = UtcTimestamp::parse(EVAL_TIME).unwrap();
                apply_admission_refusal_scenario(
                    &mut harness,
                    scenario,
                    &mut required_disjointness,
                    &mut eval_time,
                );

                let req = CheckedAdmissionRequest {
                    ir: &harness.ir,
                    operation: OperationKind::Query,
                    requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                    subject: &harness.subject,
                    catalog: &harness.catalog,
                    catalog_pair: &harness.catalog_pair,
                    field_types: &harness.field_types,
                    manifest: &harness.manifest,
                    claim_inputs: &harness.claim_inputs,
                    trust_snapshot: &harness.trust_snapshot,
                    authorization: &harness.authorization,
                    evaluation_time: eval_time,
                    live_revocation_verified: false,
                    disjointness_evidence: &[],
                    required_disjointness_fields: &required_disjointness,
                    footprint_limits: FootprintLimits::DEFAULT,
                    domain_budget: DomainBudget::DEFAULT,
                    solver_config: &harness.solver_config,
                };
                let outcome = admit_checked_query(&req, &harness.verifier, &harness.store);

                assert!(
                    outcome.as_admitted().is_none(),
                    "{case_id}: refused scenario must never mint CheckedExecutionContext"
                );
                let actual_status = match outcome.status() {
                    CoverageDecisionStatus::Established => "established",
                    CoverageDecisionStatus::RequiresEvidence => "requiresEvidence",
                    CoverageDecisionStatus::Rejected => "rejected",
                };
                assert_eq!(actual_status, expected_status, "{case_id}: status mismatch");

                if scenario == "open_disjointness_obligation" {
                    assert!(matches!(
                        outcome.reason(),
                        Some(CheckedRefusalReason::OpenDisjointnessObligations { obligations })
                        if obligations.iter().any(|o| o.status == ObligationStatus::RequiresEvidence)
                    ));
                }

                let dispatched = run_if_checked_admitted(&outcome, |checked| {
                    let contracts = harness.default_contracts();
                    let dreq = CheckedDispatchRequest::with_default_budget(
                        checked,
                        &harness.ir,
                        &contracts,
                        &harness.exec_ctx,
                        TwoDayHarness::sample_metadata(case_id),
                    );
                    execute_checked(&dreq, &harness.provider)
                });
                assert!(dispatched.is_none(), "{case_id}: must not dispatch");
                assert_eq!(
                    harness.provider.scan_count(),
                    expected_scans,
                    "{case_id}: refused admission must perform zero provider scans"
                );
            }
        }

        struct MutableDispatchInputs {
            ir: QueryIr,
            provider_kind: String,
            namespace: String,
            active_cut: String,
            resolver_version: String,
            catalog_pair: PinnedCatalogPair,
            trust_digest: String,
            policy_digest: String,
            auth: CheckedAuthorization,
            dispatch_time: UtcTimestamp,
            exec_ctx: ExecContext,
        }

        fn apply_dispatch_mutation(inputs: &mut MutableDispatchInputs, mutation: &str) {
            match mutation {
                "advance_cut_digest" => CUT2_DIGEST.clone_into(&mut inputs.active_cut),
                "widen_plan_to_three_days" => {
                    inputs.ir = parse_sql_to_ir(RFC10_THREE_DAY_KEN_SQL).expect("three-day SQL");
                }
                "mutate_query_parameter" => {
                    inputs.ir.parameters.insert(
                        "p_repo".to_owned(),
                        LiteralValue::String("flyingrobots/other".to_owned()),
                    );
                }
                "swap_provider_kind" => "other-provider".clone_into(&mut inputs.provider_kind),
                "swap_namespace" => "other-org/other-repo".clone_into(&mut inputs.namespace),
                "swap_resolver_version" => {
                    "ken.resolver/v2".clone_into(&mut inputs.resolver_version);
                }
                "swap_base_catalog_digest" => {
                    inputs.catalog_pair =
                        PinnedCatalogPair::new(ALT_BASE_CATALOG_DIGEST, COMPANION_CATALOG_DIGEST)
                            .unwrap();
                }
                "swap_companion_catalog_digest" => {
                    inputs.catalog_pair =
                        PinnedCatalogPair::new(BASE_CATALOG_DIGEST, ALT_COMPANION_CATALOG_DIGEST)
                            .unwrap();
                }
                "rotate_trust_snapshot_digest" => inputs.trust_digest = "a".repeat(64),
                "rotate_admission_policy_digest" => {
                    ALT_ADMISSION_POLICY_DIGEST.clone_into(&mut inputs.policy_digest);
                }
                "advance_dispatch_time_past_horizon" => {
                    inputs.dispatch_time = UtcTimestamp::parse(EXPIRED_TIME).unwrap();
                }
                "revoke_exec_context_scope" => {
                    inputs.exec_ctx = ExecContext::with_scopes::<[&str; 0], &str>([]);
                }
                "widen_exec_context_scope" => {
                    inputs.exec_ctx = ExecContext::with_scopes([
                        "gh_profile_repo_daily",
                        "unauthorized_extra_relation",
                    ]);
                }
                "revoke_audience_grant" => inputs.auth.grant = AudienceGrant::Denied,
                "cancel_before_dispatch" => inputs.exec_ctx.cancel(),
                other => panic!("unknown dispatch mutation {other}"),
            }
        }

        /// Post-admission / pre-dispatch mutation matrix (`EF08`):
        /// Swapping ANY ONE input after admission and before dispatch refuses with ZERO scans
        /// and emits NO receipt.
        #[test]
        fn post_admission_mutation_matrix_performs_zero_scans_and_emits_no_receipt() {
            let fixture = load_f07_fixture();
            let cases = fixture["dispatchMutationCases"].as_array().unwrap();
            assert_ne!(cases.len(), 0);

            for case in cases {
                let case_id = case["id"].as_str().unwrap();
                let mutation = case["mutation"].as_str().unwrap();
                let expected_code = case["expectedErrorCode"].as_str().unwrap();
                let expected_scans =
                    usize::try_from(case["expectedScans"].as_u64().unwrap()).unwrap();

                let harness = TwoDayHarness::new(
                    AUDIENCE_INTERNAL,
                    AudienceGrant::Entitled,
                    DiagnosticDisclosurePolicy::FullInternal,
                );
                let checked = harness
                    .admit()
                    .into_admitted()
                    .expect("baseline admission must succeed");

                let mut inputs = MutableDispatchInputs {
                    ir: harness.ir.clone(),
                    provider_kind: PROVIDER_KIND.to_owned(),
                    namespace: NAMESPACE.to_owned(),
                    active_cut: CUT1_DIGEST.to_owned(),
                    resolver_version: RESOLVER_VERSION.to_owned(),
                    catalog_pair: harness.catalog_pair.clone(),
                    trust_digest: harness.trust_snapshot_digest.clone(),
                    policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
                    auth: harness.authorization.clone(),
                    dispatch_time: UtcTimestamp::parse(DISPATCH_TIME).unwrap(),
                    exec_ctx: harness.exec_ctx.clone(),
                };
                apply_dispatch_mutation(&mut inputs, mutation);

                let contracts = CheckedDispatchContracts {
                    provider_kind: &inputs.provider_kind,
                    namespace: &inputs.namespace,
                    active_cut_digest: &inputs.active_cut,
                    resolver_version: &inputs.resolver_version,
                    catalog_pair: &inputs.catalog_pair,
                    trust_snapshot_digest: &inputs.trust_digest,
                    admission_policy_digest: &inputs.policy_digest,
                    authorization: &inputs.auth,
                    dispatch_time: inputs.dispatch_time,
                };
                let req = CheckedDispatchRequest::with_default_budget(
                    &checked,
                    &inputs.ir,
                    &contracts,
                    &inputs.exec_ctx,
                    TwoDayHarness::sample_metadata(case_id),
                );
                let err = execute_checked(&req, &harness.provider)
                    .expect_err(&format!("{case_id}: mutated dispatch must fail"));

                assert_eq!(
                    err.error_code(),
                    expected_code,
                    "{case_id}: error code mismatch"
                );
                assert_eq!(
                    harness.provider.scan_count(),
                    expected_scans,
                    "{case_id}: mutated dispatch must invoke ZERO provider scans"
                );
            }
        }

        /// Cancellation and budget exhaustion matrix (`EF08`):
        /// Pre-dispatch cancellation performs zero scans; mid-scan cancellation,
        /// post-scan/mid-pipeline cancellation, and tight `ExactBudget` exhaustion all produce
        /// NO complete result and NO receipt.
        #[test]
        fn cancellation_and_budget_matrix_produce_no_complete_result() {
            let fixture = load_f07_fixture();
            let cases = fixture["cancellationAndBudgetMatrix"].as_array().unwrap();
            assert_ne!(cases.len(), 0);

            for case in cases {
                let case_id = case["id"].as_str().unwrap();
                let mode = case["mode"].as_str().unwrap();
                let expected_code = case["expectedErrorCode"].as_str().unwrap();
                let expected_scans =
                    usize::try_from(case["expectedScans"].as_u64().unwrap()).unwrap();

                let harness = TwoDayHarness::new(
                    AUDIENCE_INTERNAL,
                    AudienceGrant::Entitled,
                    DiagnosticDisclosurePolicy::FullInternal,
                );
                let checked = harness.admit().into_admitted().expect("admit");
                let contracts = harness.default_contracts();
                let mut budget = ExactBudget::default();

                match mode {
                    "cancel_before_dispatch" => {
                        harness.exec_ctx.cancel();
                    }
                    "cancel_before_inner_scan" => {
                        harness
                            .provider
                            .set_fault(ScanSpyFault::CancelBeforeInnerScan);
                    }
                    "cancel_after_inner_scan" => {
                        harness
                            .provider
                            .set_fault(ScanSpyFault::CancelAfterInnerScan);
                    }
                    "tight_exact_budget" => {
                        budget = ExactBudget {
                            max_ops: 1,
                            max_int_bits: 16,
                            max_rational_bits: 16,
                            max_retained_values: 1,
                        };
                    }
                    other => panic!("unknown cancellation/budget mode {other}"),
                }

                let req = CheckedDispatchRequest {
                    checked: &checked,
                    ir: &harness.ir,
                    contracts: &contracts,
                    exec_ctx: &harness.exec_ctx,
                    budget,
                    metadata: TwoDayHarness::sample_metadata(case_id),
                };
                let outcome = execute_checked(&req, &harness.provider);
                assert!(
                    outcome.is_err(),
                    "{case_id}: must produce no complete result and no receipt"
                );
                let err = outcome.unwrap_err();
                assert_eq!(
                    err.error_code(),
                    expected_code,
                    "{case_id}: error code mismatch"
                );
                assert_eq!(
                    harness.provider.scan_count(),
                    expected_scans,
                    "{case_id}: scan count mismatch"
                );
            }
        }

        /// EF10 audience grant & diagnostic redaction isolation:
        /// Given the same complete two-day 330 answer, only the entitled audience executes
        /// and receives the result/receipt; the unentitled audience and cross-audience token
        /// replay perform zero scans and receive only redacted generic diagnostics leaking
        /// zero protected subject markers.
        #[test]
        fn ef10_only_entitled_audience_receives_result_and_unentitled_diagnostics_redacted() {
            let fixture = load_f07_fixture();
            let cases = fixture["audienceGrantCases"].as_array().unwrap();
            assert_eq!(cases.len(), 3);

            // 1. Entitled audience succeeds once and gets 330.
            let entitled_harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let entitled_ctx = entitled_harness
                .admit()
                .into_admitted()
                .expect("entitled audience admitted");
            let entitled_contracts = entitled_harness.default_contracts();
            let entitled_req = CheckedDispatchRequest::with_default_budget(
                &entitled_ctx,
                &entitled_harness.ir,
                &entitled_contracts,
                &entitled_harness.exec_ctx,
                TwoDayHarness::sample_metadata("ef10-entitled"),
            );
            let entitled_output =
                execute_checked(&entitled_req, &entitled_harness.provider).expect("entitled exec");
            assert_eq!(entitled_harness.provider.scan_count(), 1);
            assert_eq!(extract_views_i64(&entitled_output.rows), 330);

            // 2. Unentitled audience denied at admission with zero scans and redacted diagnostic.
            let denied_harness = TwoDayHarness::new(
                AUDIENCE_EXTERNAL,
                AudienceGrant::Denied,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            let denied_outcome = denied_harness.admit();
            assert_eq!(denied_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(denied_outcome.as_admitted().is_none());
            assert_eq!(denied_harness.provider.scan_count(), 0);
            let denied_diag = denied_outcome.consumer_diagnostic();
            assert!(denied_diag.redacted);
            assert_eq!(denied_diag.code, "UNAVAILABLE");
            for leak in cases[1]["forbiddenLeakSubstrings"].as_array().unwrap() {
                let needle = leak.as_str().unwrap();
                assert!(
                    !denied_diag.message.contains(needle),
                    "redacted admission diagnostic leaked {needle:?}: {}",
                    denied_diag.message
                );
            }

            // 3. Cross-audience replay: external audience tries to dispatch using internal
            // audience's CheckedExecutionContext -> refused at dispatch with zero scans & redacted.
            let external_auth = authorization_for(
                AUDIENCE_EXTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            let replay_contracts = CheckedDispatchContracts {
                provider_kind: PROVIDER_KIND,
                namespace: NAMESPACE,
                active_cut_digest: CUT1_DIGEST,
                resolver_version: RESOLVER_VERSION,
                catalog_pair: &entitled_harness.catalog_pair,
                trust_snapshot_digest: &entitled_harness.trust_snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                authorization: &external_auth,
                dispatch_time: UtcTimestamp::parse(DISPATCH_TIME).unwrap(),
            };
            let replay_req = CheckedDispatchRequest::with_default_budget(
                &entitled_ctx,
                &entitled_harness.ir,
                &replay_contracts,
                &denied_harness.exec_ctx,
                TwoDayHarness::sample_metadata("ef10-replay"),
            );
            let replay_err = execute_checked(&replay_req, &denied_harness.provider)
                .expect_err("cross-audience replay must fail");
            assert!(matches!(
                replay_err,
                CheckedExecError::AccessDenied {
                    reason: AccessDenialKind::ScopeBindingMismatch,
                    ..
                }
            ));
            assert_eq!(denied_harness.provider.scan_count(), 0);
            let replay_diag =
                replay_err.consumer_diagnostic(DiagnosticDisclosurePolicy::RedactedGeneric);
            assert!(replay_diag.redacted);
            assert_eq!(replay_diag.code, "UNAVAILABLE");
            for leak in cases[2]["forbiddenLeakSubstrings"].as_array().unwrap() {
                let needle = leak.as_str().unwrap();
                assert!(
                    !replay_diag.message.contains(needle),
                    "redacted dispatch diagnostic leaked {needle:?}: {}",
                    replay_diag.message
                );
            }
        }

        /// Deterministic fuzz/stress matrix (`EF08` Test Plan):
        /// Rotates (cut, plan, scope, cancellation) across all 16 combinations between
        /// admission and dispatch; ONLY the all-unmodified combination `(0, 0, 0, 0)` reaches
        /// the provider (once); all 15 mutated combinations perform zero provider scans and
        /// emit zero receipts.
        #[test]
        fn rotate_cut_plan_scope_and_cancellation_matrix_permits_only_exact_match() {
            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let checked = harness.admit().into_admitted().expect("baseline admit");
            let alt_ir = parse_sql_to_ir(RFC10_THREE_DAY_KEN_SQL).expect("alt ir");

            let mut permitted_count = 0usize;
            let mut refused_count = 0usize;

            for cut_mut in [false, true] {
                for plan_mut in [false, true] {
                    for scope_mut in [false, true] {
                        for cancel_mut in [false, true] {
                            let mut mem = InMemoryCutProvider::new();
                            mem.insert(
                                CUT1_DIGEST,
                                "gh_profile_repo_daily",
                                gh_profile_exec_rows(),
                            );
                            mem.insert(
                                CUT2_DIGEST,
                                "gh_profile_repo_daily",
                                gh_profile_exec_rows(),
                            );
                            let spy = ScanSpyProvider::new(mem);

                            let cut = if cut_mut { CUT2_DIGEST } else { CUT1_DIGEST };
                            let ir = if plan_mut { &alt_ir } else { &harness.ir };
                            let exec_ctx = if scope_mut {
                                ExecContext::with_scopes(["other_relation"])
                            } else {
                                ExecContext::with_scopes(["gh_profile_repo_daily"])
                            };
                            if cancel_mut {
                                exec_ctx.cancel();
                            }

                            let contracts = CheckedDispatchContracts {
                                provider_kind: PROVIDER_KIND,
                                namespace: NAMESPACE,
                                active_cut_digest: cut,
                                resolver_version: RESOLVER_VERSION,
                                catalog_pair: &harness.catalog_pair,
                                trust_snapshot_digest: &harness.trust_snapshot_digest,
                                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                                authorization: &harness.authorization,
                                dispatch_time: UtcTimestamp::parse(DISPATCH_TIME).unwrap(),
                            };
                            let req = CheckedDispatchRequest::with_default_budget(
                                &checked,
                                ir,
                                &contracts,
                                &exec_ctx,
                                TwoDayHarness::sample_metadata("rotate-matrix"),
                            );
                            let res = execute_checked(&req, &spy);
                            let exact_match = !cut_mut && !plan_mut && !scope_mut && !cancel_mut;

                            if exact_match {
                                let ok = res.expect("unmodified tuple must succeed");
                                assert_eq!(spy.scan_count(), 1);
                                assert_eq!(extract_views_i64(&ok.rows), 330);
                                permitted_count += 1;
                            } else {
                                assert!(
                                    res.is_err(),
                                    "mutated tuple (cut={cut_mut}, plan={plan_mut}, scope={scope_mut}, cancel={cancel_mut}) must fail"
                                );
                                assert_eq!(
                                    spy.scan_count(),
                                    0,
                                    "mutated tuple (cut={cut_mut}, plan={plan_mut}, scope={scope_mut}, cancel={cancel_mut}) must perform ZERO scans"
                                );
                                refused_count += 1;
                            }
                        }
                    }
                }
            }

            assert_eq!(permitted_count, 1);
            assert_eq!(refused_count, 15);
        }

        /// Verifies tampered checked receipts fail verification while legacy receipts stay unchanged.
        #[test]
        fn tampered_checked_receipt_fails_verification() {
            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let checked = harness.admit().into_admitted().expect("admit");
            let contracts = harness.default_contracts();
            let req = CheckedDispatchRequest::with_default_budget(
                &checked,
                &harness.ir,
                &contracts,
                &harness.exec_ctx,
                TwoDayHarness::sample_metadata("tamper-receipt"),
            );
            let result = execute_checked(&req, &harness.provider).expect("exec");

            let mut bad_receipt = result.receipt.clone();
            bad_receipt.decision_digest = "0".repeat(64);
            assert!(verify_checked_execution_receipt(&bad_receipt, &result.rows).is_err());

            let mut bad_audience = result.receipt;
            bad_audience.audience = AUDIENCE_EXTERNAL.to_owned();
            assert!(verify_checked_execution_receipt(&bad_audience, &result.rows).is_err());
        }

        /// S05 disjointness evidence discharges disjointness obligations ONLY and can NEVER
        /// bypass missing RFC 10 population coverage (`ADR 0001`).
        #[test]
        fn s05_disjointness_evidence_cannot_bypass_missing_population_coverage() {
            let mut harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let required = BTreeSet::from(["views".to_owned()]);
            let matching_ev = vec![ObligationEvidence {
                obligation_id: "disjointness:views:day".to_owned(),
                cut_digest: CUT1_DIGEST.to_owned(),
                catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                verifier: VERIFIER_PROFILE_ID.to_owned(),
                evidence_digest: "a".repeat(64),
            }];

            // 1. Two-day query with matching S05 disjointness evidence + valid coverage -> Admitted!
            let ok_req = CheckedAdmissionRequest {
                ir: &harness.ir,
                operation: OperationKind::Query,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &harness.subject,
                catalog: &harness.catalog,
                catalog_pair: &harness.catalog_pair,
                field_types: &harness.field_types,
                manifest: &harness.manifest,
                claim_inputs: &harness.claim_inputs,
                trust_snapshot: &harness.trust_snapshot,
                authorization: &harness.authorization,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &matching_ev,
                required_disjointness_fields: &required,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &harness.solver_config,
            };
            assert!(
                admit_checked_query(&ok_req, &harness.verifier, &harness.store)
                    .as_admitted()
                    .is_some()
            );

            // 2. Three-day query with matching S05 disjointness evidence but ONLY two-day coverage ->
            // MUST still return RequiresEvidence with ZERO scans!
            harness.ir = parse_sql_to_ir(RFC10_THREE_DAY_KEN_SQL).expect("three-day SQL");
            let gap_req = CheckedAdmissionRequest {
                ir: &harness.ir,
                operation: OperationKind::Query,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &harness.subject,
                catalog: &harness.catalog,
                catalog_pair: &harness.catalog_pair,
                field_types: &harness.field_types,
                manifest: &harness.manifest,
                claim_inputs: &harness.claim_inputs,
                trust_snapshot: &harness.trust_snapshot,
                authorization: &harness.authorization,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &matching_ev,
                required_disjointness_fields: &required,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &harness.solver_config,
            };
            let gap_outcome = admit_checked_query(&gap_req, &harness.verifier, &harness.store);
            assert_eq!(
                gap_outcome.status(),
                CoverageDecisionStatus::RequiresEvidence
            );
            assert!(gap_outcome.as_admitted().is_none());
            assert_eq!(harness.provider.scan_count(), 0);
        }

        /// Swapping numeric or execution profile on `QueryIr` after admission refuses with zero scans.
        #[test]
        fn post_admission_numeric_or_execution_profile_swap_performs_zero_scans() {
            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let checked = harness.admit().into_admitted().expect("admit");
            let contracts = harness.default_contracts();

            let mut alt_num = harness.ir.clone();
            alt_num.numeric_profile = KEN_BINARY64_PROFILE_ID.to_owned();
            let req_num = CheckedDispatchRequest::with_default_budget(
                &checked,
                &alt_num,
                &contracts,
                &harness.exec_ctx,
                TwoDayHarness::sample_metadata("swap-num"),
            );
            let err_num = execute_checked(&req_num, &harness.provider).unwrap_err();
            assert_eq!(err_num.error_code(), "SUBJECT_MISMATCH");

            let mut alt_exec = harness.ir.clone();
            alt_exec.execution_profile = "ken.exec/v2".to_owned();
            let req_exec = CheckedDispatchRequest::with_default_budget(
                &checked,
                &alt_exec,
                &contracts,
                &harness.exec_ctx,
                TwoDayHarness::sample_metadata("swap-exec"),
            );
            let err_exec = execute_checked(&req_exec, &harness.provider).unwrap_err();
            assert_eq!(err_exec.error_code(), "SUBJECT_MISMATCH");
            assert_eq!(harness.provider.scan_count(), 0);
        }

        /// Live revocation freshness policy refuses offline admission when unconfirmed, zero scans.
        #[test]
        fn require_live_revocation_without_confirmation_refuses_zero_scans() {
            let mut harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            harness.trust_snapshot.freshness_policy = FreshnessPolicy::RequireLiveRevocation;
            harness.trust_snapshot.snapshot_digest = None;
            let new_td = trust_snapshot_digest_hex(&harness.trust_snapshot).unwrap();
            harness.trust_snapshot.snapshot_digest = Some(new_td.clone());
            harness.solver_config.trust_profile_digest = new_td.clone();

            // Re-sign witness under updated trust snapshot digest.
            let ci = harness.claim_inputs.get_mut("claim-two-day").unwrap();
            ci.witness.authority_ref.trust_snapshot_digest = Some(new_td.clone());
            ci.witness.witness_digest = None;
            let wd = witness_digest_hex(&ci.witness).unwrap();
            ci.witness.witness_digest = Some(wd.clone());
            let att = OfflineTrustVerifier::sign_attestation(
                &ci.witness,
                &new_td,
                AUDIENCE_INTERNAL,
                ACTIVE_KEY_ID,
                KEN_HMAC_SHA256_ALG,
                ACTIVE_SECRET_HEX,
            )
            .unwrap();
            ci.proof = WitnessProof::Attestation(att);
            harness.manifest.coverage_claims[0].witness_digest = Some(wd);
            harness.manifest.manifest_digest = None;
            let md = manifest_digest_hex(&harness.manifest).unwrap();
            harness.manifest.manifest_digest = Some(md);

            let outcome = harness.admit();
            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(outcome.as_admitted().is_none());
            assert_eq!(harness.provider.scan_count(), 0);
        }

        fn resign_checked_receipt(receipt: &mut CheckedExecutionReceipt) {
            let payload = json!({
                "acceptedWitnessDigests": receipt.accepted_witness_digests,
                "admissionPolicyDigest": receipt.admission_policy_digest,
                "admittedAt": receipt.admitted_at.to_canonical_string(),
                "audience": receipt.audience,
                "contextBindingDigest": receipt.context_binding_digest,
                "decisionDigest": receipt.decision_digest,
                "derivationDigest": receipt.derivation_receipt.derivation_digest,
                "dispatchedAt": receipt.dispatched_at.to_canonical_string(),
                "footprintDigest": receipt.footprint_digest,
                "manifestDigest": receipt.manifest_digest,
                "providerScanCount": receipt.provider_scan_count,
                "requestedObservations": receipt.requested_observations,
                "resultDigest": receipt.derivation_receipt.result_digest,
                "scopeDigest": receipt.scope_digest,
                "selectedAlternativeId": receipt.selected_alternative_id,
                "selectedSegmentIds": receipt.selected_segment_ids,
                "trustSnapshotDigest": receipt.trust_snapshot_digest,
                "version": receipt.version,
            });
            receipt.checked_receipt_digest =
                domain_digest_hex(CHECKED_EXECUTION_RECEIPT_DOMAIN, &payload)
                    .expect("compute checked receipt digest");
        }

        fn admit_single_prechecked_claim(
            harness: &TwoDayHarness,
            verification: ken_compiler::trust::WitnessVerificationOutcome,
        ) -> CheckedAdmissionOutcome {
            let verified_claims = vec![VerifiedSegmentClaim {
                claim_id: "claim-two-day".to_owned(),
                segment_id: "seg-ken-days-01-02".to_owned(),
                verification,
            }];
            let req = CheckedAdmissionWithClaimsRequest {
                ir: &harness.ir,
                operation: OperationKind::Query,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &harness.subject,
                catalog: &harness.catalog,
                catalog_pair: &harness.catalog_pair,
                field_types: &harness.field_types,
                manifest: &harness.manifest,
                verified_claims: &verified_claims,
                trust_snapshot: &harness.trust_snapshot,
                authorization: &harness.authorization,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &BTreeSet::new(),
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &harness.solver_config,
            };
            admit_checked_query_with_claims(&req, &harness.store)
        }

        fn expected_binding_for_segment(
            harness: &TwoDayHarness,
            temporal_axis: Option<TemporalAxis>,
            verifier_profile_id: &str,
        ) -> ExpectedWitnessBinding {
            let seg = &harness.manifest.segments[0];
            let content_digest = match &seg.content_ref {
                ContentRef::Local { content_digest, .. } => content_digest.clone(),
                ContentRef::ExternalUnresolved { .. } => panic!("expected local content ref"),
            };
            ExpectedWitnessBinding {
                subject: harness.subject.clone(),
                catalog_pair: harness.catalog_pair.clone(),
                layer: seg.layer,
                relation: seg.relation.clone(),
                claim_kind: seg.completeness_kind,
                temporal_axis,
                verifier_profile_id: verifier_profile_id.to_owned(),
                audience: AUDIENCE_INTERNAL.to_owned(),
                scope_binding: Some(harness.authorization.scope_binding().unwrap()),
                domain: Some(seg.domain.clone()),
                covered_content_digests: vec![content_digest],
                instantiated_requirement_digest: None,
                derivation_digest: None,
            }
        }

        fn assert_e1_verifier_profile_mismatch() {
            let mut harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let alt_verifier_profile = "ken.verifier/v2";
            harness.trust_snapshot.authorities[0]
                .scope
                .allowed_verifier_profiles
                .push(alt_verifier_profile.to_owned());
            harness.trust_snapshot.snapshot_digest = None;
            let new_td = trust_snapshot_digest_hex(&harness.trust_snapshot).unwrap();
            harness.trust_snapshot.snapshot_digest = Some(new_td.clone());
            harness
                .solver_config
                .trust_profile_digest
                .clone_from(&new_td);

            let mut witness = harness.claim_inputs["claim-two-day"].witness.clone();
            alt_verifier_profile.clone_into(&mut witness.authority_ref.verifier_profile_id);
            witness.authority_ref.trust_snapshot_digest = Some(new_td.clone());
            witness.witness_digest = None;
            let wd = witness_digest_hex(&witness).unwrap();
            witness.witness_digest = Some(wd.clone());
            let proof = WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    &witness,
                    &new_td,
                    AUDIENCE_INTERNAL,
                    ACTIVE_KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    ACTIVE_SECRET_HEX,
                )
                .unwrap(),
            );

            harness.manifest.coverage_claims[0].witness_digest = Some(wd);
            harness.manifest.manifest_digest = None;
            let md = manifest_digest_hex(&harness.manifest).unwrap();
            harness.manifest.manifest_digest = Some(md);

            let expected = expected_binding_for_segment(
                &harness,
                harness.manifest.segments[0].temporal_axis.clone(),
                alt_verifier_profile,
            );
            let verification = verify_coverage_witness(
                &VerificationRequest {
                    witness: &witness,
                    expected: &expected,
                    proof: &proof,
                    trust_snapshot: &harness.trust_snapshot,
                    evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &harness.verifier,
            );
            assert!(verification.as_established().is_some());

            let outcome = admit_single_prechecked_claim(&harness, verification);
            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                outcome.reason(),
                Some(CheckedRefusalReason::ContractBindingMismatch {
                    field: "verifierProfileId",
                    ..
                })
            ));
            assert_eq!(harness.provider.scan_count(), 0);
        }

        fn assert_e1_establishment_kind_mismatch() {
            let mut harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let claim_input = &harness.claim_inputs["claim-two-day"];
            let expected = expected_binding_for_segment(
                &harness,
                harness.manifest.segments[0].temporal_axis.clone(),
                VERIFIER_PROFILE_ID,
            );
            let verification = verify_coverage_witness(
                &VerificationRequest {
                    witness: &claim_input.witness,
                    expected: &expected,
                    proof: &claim_input.proof,
                    trust_snapshot: &harness.trust_snapshot,
                    evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                    live_revocation_verified: false,
                    limits: &EvidenceLimits::DEFAULT,
                },
                &harness.verifier,
            );
            assert!(verification.as_established().is_some());

            harness.manifest.coverage_claims[0].establishment_kind =
                EstablishmentKind::Reconstructed;
            harness.manifest.manifest_digest = None;
            let md = manifest_digest_hex(&harness.manifest).unwrap();
            harness.manifest.manifest_digest = Some(md);

            let outcome = admit_single_prechecked_claim(&harness, verification);
            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                outcome.reason(),
                Some(CheckedRefusalReason::ContractBindingMismatch {
                    field: "establishmentKind",
                    ..
                })
            ));
            assert_eq!(harness.provider.scan_count(), 0);
        }

        fn assert_e1_temporal_axis_mismatches() {
            // Segment has None, CheckedWitness has Some(EventTime).
            {
                let mut harness = TwoDayHarness::new(
                    AUDIENCE_INTERNAL,
                    AudienceGrant::Entitled,
                    DiagnosticDisclosurePolicy::FullInternal,
                );
                let claim_input = &harness.claim_inputs["claim-two-day"];
                let expected = expected_binding_for_segment(
                    &harness,
                    harness.manifest.segments[0].temporal_axis.clone(),
                    VERIFIER_PROFILE_ID,
                );
                let verification = verify_coverage_witness(
                    &VerificationRequest {
                        witness: &claim_input.witness,
                        expected: &expected,
                        proof: &claim_input.proof,
                        trust_snapshot: &harness.trust_snapshot,
                        evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                    &harness.verifier,
                );
                assert!(verification.as_established().is_some());

                harness.manifest.segments[0].temporal_axis = None;
                harness.manifest.manifest_digest = None;
                let md = manifest_digest_hex(&harness.manifest).unwrap();
                harness.manifest.manifest_digest = Some(md);

                let outcome = admit_single_prechecked_claim(&harness, verification);
                assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
                assert!(matches!(
                    outcome.reason(),
                    Some(CheckedRefusalReason::ContractBindingMismatch {
                        field: "temporalAxis",
                        ..
                    })
                ));
                assert_eq!(harness.provider.scan_count(), 0);
            }

            // Segment has Some(EventTime), CheckedWitness has None.
            {
                let mut harness = TwoDayHarness::new(
                    AUDIENCE_INTERNAL,
                    AudienceGrant::Entitled,
                    DiagnosticDisclosurePolicy::FullInternal,
                );
                let mut witness = harness.claim_inputs["claim-two-day"].witness.clone();
                witness.domain.temporal_role = None;
                witness.witness_digest = None;
                let wd = witness_digest_hex(&witness).unwrap();
                witness.witness_digest = Some(wd.clone());
                let proof = WitnessProof::Attestation(
                    OfflineTrustVerifier::sign_attestation(
                        &witness,
                        &harness.trust_snapshot_digest,
                        AUDIENCE_INTERNAL,
                        ACTIVE_KEY_ID,
                        KEN_HMAC_SHA256_ALG,
                        ACTIVE_SECRET_HEX,
                    )
                    .unwrap(),
                );

                harness.manifest.segments[0].domain.temporal_role = None;
                harness.manifest.coverage_claims[0].witness_digest = Some(wd);
                harness.manifest.manifest_digest = None;
                let md = manifest_digest_hex(&harness.manifest).unwrap();
                harness.manifest.manifest_digest = Some(md);

                let expected = expected_binding_for_segment(&harness, None, VERIFIER_PROFILE_ID);
                let verification = verify_coverage_witness(
                    &VerificationRequest {
                        witness: &witness,
                        expected: &expected,
                        proof: &proof,
                        trust_snapshot: &harness.trust_snapshot,
                        evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                    &harness.verifier,
                );
                assert!(verification.as_established().is_some());

                let outcome = admit_single_prechecked_claim(&harness, verification);
                assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
                assert!(matches!(
                    outcome.reason(),
                    Some(CheckedRefusalReason::ContractBindingMismatch {
                        field: "temporalAxis",
                        ..
                    })
                ));
                assert_eq!(harness.provider.scan_count(), 0);
            }
        }

        /// Baker Street `E-1`: pre-verified `CheckedWitness` bindings must be rejected with
        /// `ContractBindingMismatch` whenever `verifierProfileId`, `establishmentKind`, or
        /// exact `temporalAxis` / `temporalRole` disagrees with the manifest.
        #[test]
        fn e1_prechecked_claims_reject_verifier_profile_establishment_kind_and_temporal_axis_mismatch()
         {
            assert_e1_verifier_profile_mismatch();
            assert_e1_establishment_kind_mismatch();
            assert_e1_temporal_axis_mismatches();
        }

        /// Baker Street `E-2`: `disclosurePolicy` is bound into the checked execution context
        /// digest and revalidated fail-closed at dispatch with zero provider scans.
        #[test]
        fn e2_disclosure_policy_bound_into_context_digest_and_revalidated_at_dispatch() {
            let full_harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let redacted_harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );

            let full_ctx = full_harness.admit().into_admitted().expect("admit full");
            let redacted_ctx = redacted_harness
                .admit()
                .into_admitted()
                .expect("admit redacted");

            assert_ne!(
                full_ctx.binding_digest(),
                redacted_ctx.binding_digest(),
                "RedactedGeneric and FullInternal must produce distinct context binding digests"
            );

            // Escalating a RedactedGeneric context to FullInternal at dispatch fails closed (0 scans).
            let escalate_contracts = CheckedDispatchContracts {
                authorization: &full_harness.authorization,
                ..redacted_harness.default_contracts()
            };
            let escalate_req = CheckedDispatchRequest::with_default_budget(
                &redacted_ctx,
                &redacted_harness.ir,
                &escalate_contracts,
                &redacted_harness.exec_ctx,
                TwoDayHarness::sample_metadata("e2-escalate"),
            );
            let escalate_err = execute_checked(&escalate_req, &redacted_harness.provider)
                .expect_err("escalating disclosure policy at dispatch must fail");
            assert_eq!(escalate_err.error_code(), "ACCESS_DENIED");
            assert_eq!(redacted_harness.provider.scan_count(), 0);

            // Mismatching a FullInternal context with RedactedGeneric at dispatch fails closed (0 scans).
            let downgrade_contracts = CheckedDispatchContracts {
                authorization: &redacted_harness.authorization,
                ..full_harness.default_contracts()
            };
            let downgrade_req = CheckedDispatchRequest::with_default_budget(
                &full_ctx,
                &full_harness.ir,
                &downgrade_contracts,
                &full_harness.exec_ctx,
                TwoDayHarness::sample_metadata("e2-downgrade"),
            );
            let downgrade_err = execute_checked(&downgrade_req, &full_harness.provider)
                .expect_err("mismatched disclosure policy at dispatch must fail");
            assert_eq!(downgrade_err.error_code(), "ACCESS_DENIED");
            assert_eq!(full_harness.provider.scan_count(), 0);

            // Matching disclosure policy succeeds with exactly 1 provider scan.
            let ok_contracts = redacted_harness.default_contracts();
            let ok_req = CheckedDispatchRequest::with_default_budget(
                &redacted_ctx,
                &redacted_harness.ir,
                &ok_contracts,
                &redacted_harness.exec_ctx,
                TwoDayHarness::sample_metadata("e2-match"),
            );
            let ok_output = execute_checked(&ok_req, &redacted_harness.provider)
                .expect("matching disclosure policy must succeed");
            assert_eq!(redacted_harness.provider.scan_count(), 1);
            assert_eq!(extract_views_i64(&ok_output.rows), 330);
        }

        /// Baker Street `E-3`: `verify_checked_execution_receipt` rejects structurally invalid
        /// receipts even when their `checked_receipt_digest` is freshly self-signed.
        #[test]
        fn e3_verify_checked_execution_receipt_rejects_structurally_invalid_self_signed_receipts() {
            type ReceiptMutator = fn(&mut CheckedExecutionReceipt);

            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let checked = harness.admit().into_admitted().expect("admit");
            let contracts = harness.default_contracts();
            let req = CheckedDispatchRequest::with_default_budget(
                &checked,
                &harness.ir,
                &contracts,
                &harness.exec_ctx,
                TwoDayHarness::sample_metadata("e3-base"),
            );
            let result = execute_checked(&req, &harness.provider).expect("exec");

            // Sanity: re-signing the valid receipt preserves its exact digest and passes.
            let mut baseline = result.receipt.clone();
            resign_checked_receipt(&mut baseline);
            assert_eq!(
                baseline.checked_receipt_digest,
                result.receipt.checked_receipt_digest
            );
            verify_checked_execution_receipt(&baseline, &result.rows)
                .expect("valid receipt must pass");

            let cases: &[(&str, ReceiptMutator)] = &[
                ("provider_scan_count == 0", |r| r.provider_scan_count = 0),
                ("provider_scan_count > 1", |r| r.provider_scan_count = 2),
                ("empty accepted_witness_digests", |r| {
                    r.accepted_witness_digests.clear();
                }),
                ("empty selected_segment_ids", |r| {
                    r.selected_segment_ids.clear();
                }),
                ("empty requested_observations", |r| {
                    r.requested_observations.clear();
                }),
                ("empty selected_alternative_id", |r| {
                    r.selected_alternative_id.clear();
                }),
                ("empty audience", |r| r.audience.clear()),
                ("non-hex context_binding_digest", |r| {
                    r.context_binding_digest = "not-a-sha256".to_owned();
                }),
                ("uppercase footprint_digest", |r| {
                    r.footprint_digest = "A".repeat(64);
                }),
                ("short manifest_digest", |r| {
                    r.manifest_digest = "a".repeat(63);
                }),
                ("long decision_digest", |r| {
                    r.decision_digest = "b".repeat(65);
                }),
                ("invalid char trust_snapshot_digest", |r| {
                    r.trust_snapshot_digest = "g".repeat(64);
                }),
                ("uppercase admission_policy_digest", |r| {
                    r.admission_policy_digest = "F".repeat(64);
                }),
                ("empty scope_digest", |r| r.scope_digest = String::new()),
                ("invalid accepted_witness_digests entry", |r| {
                    r.accepted_witness_digests = vec!["Z".repeat(64)];
                }),
            ];

            for (label, mutate) in cases {
                let mut forged = result.receipt.clone();
                mutate(&mut forged);
                resign_checked_receipt(&mut forged);
                let err = verify_checked_execution_receipt(&forged, &result.rows).expect_err(
                    &format!("self-signed invalid receipt ({label}) must be rejected"),
                );
                assert!(
                    matches!(
                        err,
                        CheckedExecError::Exec(ExecError::ReceiptMismatch { .. })
                    ),
                    "{label}: expected ReceiptMismatch, got {err:?}"
                );
            }
        }

        /// Baker Street `E-4`: static operation or footprint-limit rejections (`Rejected`) must
        /// strictly prevail over `OpenDisjointnessObligations` (`RequiresEvidence`).
        #[test]
        fn e4_static_operation_rejection_prevails_over_open_disjointness_obligations() {
            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let required_disjointness = BTreeSet::from(["views".to_owned()]);

            // 1. Unsupported static operation (Join) + open disjointness obligation -> Rejected.
            let join_req = CheckedAdmissionRequest {
                ir: &harness.ir,
                operation: OperationKind::Join,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &harness.subject,
                catalog: &harness.catalog,
                catalog_pair: &harness.catalog_pair,
                field_types: &harness.field_types,
                manifest: &harness.manifest,
                claim_inputs: &harness.claim_inputs,
                trust_snapshot: &harness.trust_snapshot,
                authorization: &harness.authorization,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &required_disjointness,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &harness.solver_config,
            };
            let join_outcome = admit_checked_query(&join_req, &harness.verifier, &harness.store);
            assert_eq!(join_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                join_outcome.reason(),
                Some(CheckedRefusalReason::DomainError { .. })
            ));
            assert_eq!(harness.provider.scan_count(), 0);

            // 2. FootprintLimits violation + open disjointness obligation -> Rejected.
            let limit_req = CheckedAdmissionRequest {
                footprint_limits: FootprintLimits {
                    max_expr_nodes: 1,
                    ..FootprintLimits::DEFAULT
                },
                operation: OperationKind::Query,
                ..join_req
            };
            let limit_outcome = admit_checked_query(&limit_req, &harness.verifier, &harness.store);
            assert_eq!(limit_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                limit_outcome.reason(),
                Some(CheckedRefusalReason::DomainError { .. })
            ));
            assert_eq!(harness.provider.scan_count(), 0);

            // Control: valid Query + default limits + open disjointness -> RequiresEvidence.
            let open_req = CheckedAdmissionRequest {
                operation: OperationKind::Query,
                ..join_req
            };
            let open_outcome = admit_checked_query(&open_req, &harness.verifier, &harness.store);
            assert_eq!(
                open_outcome.status(),
                CoverageDecisionStatus::RequiresEvidence
            );
            assert!(matches!(
                open_outcome.reason(),
                Some(CheckedRefusalReason::OpenDisjointnessObligations { .. })
            ));
            assert_eq!(harness.provider.scan_count(), 0);
        }

        fn resign_derivation_and_checked_receipt(receipt: &mut CheckedExecutionReceipt) {
            let dr = &mut receipt.derivation_receipt;
            let dr_payload = json!({
                "authorizedScope": dr.authorized_scope,
                "catalogDigest": dr.catalog_digest,
                "cutDigest": dr.cut_digest,
                "executionProfile": dr.execution_profile,
                "lineageRefs": dr.lineage_refs,
                "numericProfileDigest": dr.numeric_profile_digest,
                "numericProfileId": dr.numeric_profile_id,
                "queryIrDigest": dr.query_ir_digest,
                "resultDigest": dr.result_digest,
                "version": DERIVATION_RECEIPT_VERSION,
            });
            dr.derivation_digest = domain_digest_hex(DERIVATION_RECEIPT_DOMAIN, &dr_payload)
                .expect("compute derivation digest");
            resign_checked_receipt(receipt);
        }

        type ReceiptCase = (&'static str, fn(&mut CheckedExecutionReceipt));

        fn eb1_self_signed_forged_cases() -> &'static [ReceiptCase] {
            &[
                ("empty derivation.query_ir_digest", |r| {
                    r.derivation_receipt.query_ir_digest.clear();
                }),
                ("non-hex derivation.query_ir_digest", |r| {
                    "not-hex".clone_into(&mut r.derivation_receipt.query_ir_digest);
                }),
                ("empty derivation.cut_digest", |r| {
                    r.derivation_receipt.cut_digest.clear();
                }),
                ("uppercase derivation.cut_digest", |r| {
                    r.derivation_receipt.cut_digest = "A".repeat(64);
                }),
                ("empty derivation.catalog_digest", |r| {
                    r.derivation_receipt.catalog_digest.clear();
                }),
                ("short derivation.catalog_digest", |r| {
                    r.derivation_receipt.catalog_digest = "a".repeat(63);
                }),
                ("unratified derivation.numeric_profile_id", |r| {
                    "unratified/v99".clone_into(&mut r.derivation_receipt.numeric_profile_id);
                }),
                ("bogus derivation.numeric_profile_digest", |r| {
                    "bogus".clone_into(&mut r.derivation_receipt.numeric_profile_digest);
                }),
                (
                    "valid-hex derivation.numeric_profile_digest mismatching profile",
                    |r| {
                        r.derivation_receipt.numeric_profile_digest =
                            profile_digest_hex(NumericProfile::Binary64FiniteV1).unwrap();
                    },
                ),
                ("empty derivation.execution_profile", |r| {
                    r.derivation_receipt.execution_profile.clear();
                }),
                ("blank derivation.execution_profile", |r| {
                    "   ".clone_into(&mut r.derivation_receipt.execution_profile);
                }),
                ("empty derivation.authorized_scope", |r| {
                    r.derivation_receipt.authorized_scope.clear();
                }),
                ("blank entry in derivation.authorized_scope", |r| {
                    r.derivation_receipt.authorized_scope = vec!["   ".to_owned()];
                }),
                ("duplicate entries in derivation.authorized_scope", |r| {
                    r.derivation_receipt.authorized_scope = vec![
                        "gh_profile_repo_daily".to_owned(),
                        "gh_profile_repo_daily".to_owned(),
                    ];
                }),
                ("unsorted derivation.authorized_scope", |r| {
                    r.derivation_receipt.authorized_scope =
                        vec!["z_rel".to_owned(), "a_rel".to_owned()];
                }),
                ("duplicate accepted_witness_digests", |r| {
                    let d = r.accepted_witness_digests[0].clone();
                    r.accepted_witness_digests = vec![d.clone(), d];
                }),
                ("unsorted accepted_witness_digests", |r| {
                    r.accepted_witness_digests = vec!["f".repeat(64), "0".repeat(64)];
                }),
                ("duplicate selected_segment_ids", |r| {
                    let s = r.selected_segment_ids[0].clone();
                    r.selected_segment_ids = vec![s.clone(), s];
                }),
                ("unsorted selected_segment_ids", |r| {
                    r.selected_segment_ids = vec!["seg-b".to_owned(), "seg-a".to_owned()];
                }),
                ("blank entry in selected_segment_ids", |r| {
                    r.selected_segment_ids = vec!["  ".to_owned()];
                }),
                ("duplicate requested_observations", |r| {
                    r.requested_observations =
                        vec![ObservationKind::Lineage, ObservationKind::Lineage];
                }),
                ("unsorted requested_observations", |r| {
                    r.requested_observations =
                        vec![ObservationKind::Values, ObservationKind::Lineage];
                }),
                ("blank selected_alternative_id", |r| {
                    "   ".clone_into(&mut r.selected_alternative_id);
                }),
                ("blank audience", |r| {
                    "   ".clone_into(&mut r.audience);
                }),
            ]
        }

        fn eb1_nul_forged_cases() -> &'static [ReceiptCase] {
            &[
                ("NUL in derivation.execution_profile", |r| {
                    "ken.exec/v1\0evil".clone_into(&mut r.derivation_receipt.execution_profile);
                }),
                ("NUL entry in derivation.authorized_scope", |r| {
                    r.derivation_receipt.authorized_scope =
                        vec!["gh_profile_repo_daily\0".to_owned()];
                }),
                ("NUL entry in selected_segment_ids", |r| {
                    r.selected_segment_ids = vec!["seg-a\0".to_owned()];
                }),
                ("NUL in selected_alternative_id", |r| {
                    "alt-1\0".clone_into(&mut r.selected_alternative_id);
                }),
                ("NUL in audience", |r| {
                    "audience:internal\0".clone_into(&mut r.audience);
                }),
            ]
        }

        /// Baker Street `EB-1`: `verify_checked_execution_receipt` rejects structurally
        /// malformed embedded `derivation_receipt` fields and non-canonical / NUL-containing
        /// checked-receipt lists even when both `derivation_digest` and `checked_receipt_digest`
        /// are freshly self-signed.
        #[test]
        fn eb1_verify_checked_execution_receipt_rejects_malformed_derivation_and_non_canonical_lists()
         {
            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let checked = harness.admit().into_admitted().expect("admit");
            let contracts = harness.default_contracts();
            let req = CheckedDispatchRequest::with_default_budget(
                &checked,
                &harness.ir,
                &contracts,
                &harness.exec_ctx,
                TwoDayHarness::sample_metadata("eb1-base"),
            );
            let result = execute_checked(&req, &harness.provider).expect("exec");

            // Sanity: re-signing both digests on the valid receipt preserves them identically.
            let mut baseline = result.receipt.clone();
            resign_derivation_and_checked_receipt(&mut baseline);
            assert_eq!(
                baseline.derivation_receipt.derivation_digest,
                result.receipt.derivation_receipt.derivation_digest
            );
            assert_eq!(
                baseline.checked_receipt_digest,
                result.receipt.checked_receipt_digest
            );
            verify_checked_execution_receipt(&baseline, &result.rows)
                .expect("valid re-signed receipt must pass");

            // Positive control: canonical multi-element sorted unique lists + Binary64 profile.
            let mut canonical_multi = result.receipt.clone();
            canonical_multi.derivation_receipt.numeric_profile_id =
                KEN_BINARY64_PROFILE_ID.to_owned();
            canonical_multi.derivation_receipt.numeric_profile_digest =
                profile_digest_hex(NumericProfile::Binary64FiniteV1).unwrap();
            canonical_multi.derivation_receipt.authorized_scope =
                vec!["alpha_rel".to_owned(), "gh_profile_repo_daily".to_owned()];
            canonical_multi.accepted_witness_digests = vec!["1".repeat(64), "2".repeat(64)];
            canonical_multi.selected_segment_ids = vec!["seg-a".to_owned(), "seg-b".to_owned()];
            canonical_multi.requested_observations =
                vec![ObservationKind::Lineage, ObservationKind::Values];
            resign_derivation_and_checked_receipt(&mut canonical_multi);
            verify_checked_execution_receipt(&canonical_multi, &result.rows)
                .expect("canonical multi-element receipt must pass");

            for (label, mutate) in eb1_self_signed_forged_cases() {
                let mut forged = result.receipt.clone();
                mutate(&mut forged);
                resign_derivation_and_checked_receipt(&mut forged);
                let err = verify_checked_execution_receipt(&forged, &result.rows).expect_err(
                    &format!("self-signed forged checked receipt ({label}) must be rejected"),
                );
                assert!(
                    matches!(
                        err,
                        CheckedExecError::Exec(ExecError::ReceiptMismatch { .. })
                    ),
                    "{label}: expected ReceiptMismatch, got {err:?}"
                );
            }

            for (label, mutate) in eb1_nul_forged_cases() {
                let mut forged = result.receipt.clone();
                mutate(&mut forged);
                let err = verify_checked_execution_receipt(&forged, &result.rows).expect_err(
                    &format!("NUL-containing receipt ({label}) must be rejected"),
                );
                assert!(
                    matches!(
                        err,
                        CheckedExecError::Exec(ExecError::ReceiptMismatch { .. })
                    ),
                    "{label}: expected ReceiptMismatch, got {err:?}"
                );
            }
        }

        fn verify_baseline_claim(harness: &TwoDayHarness) -> Vec<VerifiedSegmentClaim> {
            let claim_input = harness.claim_inputs.get("claim-two-day").unwrap();
            let expected = expected_binding_for_segment(
                harness,
                harness.manifest.segments[0].temporal_axis.clone(),
                VERIFIER_PROFILE_ID,
            );
            let verification = verify_manifest_witness(
                &ManifestVerificationRequest {
                    manifest: &harness.manifest,
                    claim_id: "claim-two-day",
                    witness_request: VerificationRequest {
                        witness: &claim_input.witness,
                        expected: &expected,
                        proof: &claim_input.proof,
                        trust_snapshot: &harness.trust_snapshot,
                        evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                        live_revocation_verified: false,
                        limits: &EvidenceLimits::DEFAULT,
                    },
                },
                &harness.verifier,
            );
            assert!(verification.as_established().is_some());
            vec![VerifiedSegmentClaim {
                claim_id: "claim-two-day".to_owned(),
                segment_id: "seg-ken-days-01-02".to_owned(),
                verification,
            }]
        }

        fn admit_with_open_disjointness(
            harness: &TwoDayHarness,
            required_disjointness: &BTreeSet<String>,
        ) -> CheckedAdmissionOutcome {
            let req = CheckedAdmissionRequest {
                ir: &harness.ir,
                operation: OperationKind::Query,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &harness.subject,
                catalog: &harness.catalog,
                catalog_pair: &harness.catalog_pair,
                field_types: &harness.field_types,
                manifest: &harness.manifest,
                claim_inputs: &harness.claim_inputs,
                trust_snapshot: &harness.trust_snapshot,
                authorization: &harness.authorization,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: required_disjointness,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &harness.solver_config,
            };
            admit_checked_query(&req, &harness.verifier, &harness.store)
        }

        fn admit_claims_with_open_disjointness(
            harness: &TwoDayHarness,
            verified_claims: &[VerifiedSegmentClaim],
            required_disjointness: &BTreeSet<String>,
        ) -> CheckedAdmissionOutcome {
            let req = CheckedAdmissionWithClaimsRequest {
                ir: &harness.ir,
                operation: OperationKind::Query,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &harness.subject,
                catalog: &harness.catalog,
                catalog_pair: &harness.catalog_pair,
                field_types: &harness.field_types,
                manifest: &harness.manifest,
                verified_claims,
                trust_snapshot: &harness.trust_snapshot,
                authorization: &harness.authorization,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: required_disjointness,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &harness.solver_config,
            };
            admit_checked_query_with_claims(&req, &harness.store)
        }

        fn assert_eb2_revoked_and_tampered_override_open_disjointness(
            required_disjointness: &BTreeSet<String>,
        ) {
            // Revoked issuer + open disjointness -> Rejected in both entrypoints (redacted).
            let mut revoked_h = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            let verified_claims = verify_baseline_claim(&revoked_h);
            revoked_h
                .trust_snapshot
                .revoked_issuers
                .push(ISSUER_ID.to_owned());
            revoked_h.trust_snapshot.snapshot_digest = None;
            let td = trust_snapshot_digest_hex(&revoked_h.trust_snapshot).unwrap();
            revoked_h.trust_snapshot.snapshot_digest = Some(td.clone());
            revoked_h.solver_config.trust_profile_digest = td;

            let q_out = admit_with_open_disjointness(&revoked_h, required_disjointness);
            assert_eq!(q_out.status(), CoverageDecisionStatus::Rejected);
            let c_out = admit_claims_with_open_disjointness(
                &revoked_h,
                &verified_claims,
                required_disjointness,
            );
            assert_eq!(c_out.status(), CoverageDecisionStatus::Rejected);
            for outcome in [&q_out, &c_out] {
                let diag = outcome.consumer_diagnostic();
                assert!(diag.redacted);
                assert_eq!(diag.code, "UNAVAILABLE");
                assert!(!diag.message.contains(ISSUER_ID));
                assert!(!diag.message.contains("views"));
            }
            assert_eq!(revoked_h.provider.scan_count(), 0);

            // Tampered attestation + open disjointness -> Rejected.
            let mut tampered_h = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let ci = tampered_h.claim_inputs.get_mut("claim-two-day").unwrap();
            if let WitnessProof::Attestation(att) = &mut ci.proof {
                att.signature = "0".repeat(64);
            } else {
                panic!("expected attestation proof");
            }
            assert_eq!(
                admit_with_open_disjointness(&tampered_h, required_disjointness).status(),
                CoverageDecisionStatus::Rejected
            );
            assert_eq!(tampered_h.provider.scan_count(), 0);
        }

        fn assert_eb2_manifest_errors_override_open_disjointness(
            required_disjointness: &BTreeSet<String>,
        ) {
            // Manifest subject mismatch + open disjointness -> Rejected in both entrypoints.
            let mut subject_h = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let verified_claims = verify_baseline_claim(&subject_h);
            CUT2_DIGEST.clone_into(&mut subject_h.manifest.subject.native_cut_digest);
            subject_h.manifest.manifest_digest = None;
            let md = manifest_digest_hex(&subject_h.manifest).unwrap();
            subject_h.manifest.manifest_digest = Some(md);

            assert_eq!(
                admit_with_open_disjointness(&subject_h, required_disjointness).status(),
                CoverageDecisionStatus::Rejected
            );
            assert_eq!(
                admit_claims_with_open_disjointness(
                    &subject_h,
                    &verified_claims,
                    required_disjointness,
                )
                .status(),
                CoverageDecisionStatus::Rejected
            );
            assert_eq!(subject_h.provider.scan_count(), 0);

            // Malformed CoverageManifest (tampered digest) + open disjointness -> Rejected in both.
            let mut malformed_h = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let malformed_claims = verify_baseline_claim(&malformed_h);
            malformed_h.manifest.manifest_digest = Some("0".repeat(64));

            assert_eq!(
                admit_with_open_disjointness(&malformed_h, required_disjointness).status(),
                CoverageDecisionStatus::Rejected
            );
            assert_eq!(
                admit_claims_with_open_disjointness(
                    &malformed_h,
                    &malformed_claims,
                    required_disjointness,
                )
                .status(),
                CoverageDecisionStatus::Rejected
            );
            assert_eq!(malformed_h.provider.scan_count(), 0);
        }

        /// Baker Street `EB-2`: RFC 10 `Rejected` verdicts from coverage/trust/manifest
        /// verification must strictly prevail over open S05 disjointness obligations
        /// (`RequiresEvidence`) across both `admit_checked_query` and
        /// `admit_checked_query_with_claims`, while preserving `RedactedGeneric` disclosure.
        #[test]
        fn eb2_coverage_and_trust_rejections_prevail_over_open_disjointness_obligations() {
            let required_disjointness = BTreeSet::from(["views".to_owned()]);
            assert_eb2_revoked_and_tampered_override_open_disjointness(&required_disjointness);
            assert_eb2_manifest_errors_override_open_disjointness(&required_disjointness);

            // Control: valid coverage + open disjointness still returns RequiresEvidence
            // (OpenDisjointnessObligations) in BOTH entrypoints and redacts cleanly.
            let harness = TwoDayHarness::new(
                AUDIENCE_INTERNAL,
                AudienceGrant::Entitled,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            let verified_claims = verify_baseline_claim(&harness);
            for outcome in [
                admit_with_open_disjointness(&harness, &required_disjointness),
                admit_claims_with_open_disjointness(
                    &harness,
                    &verified_claims,
                    &required_disjointness,
                ),
            ] {
                assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
                assert!(matches!(
                    outcome.reason(),
                    Some(CheckedRefusalReason::OpenDisjointnessObligations { .. })
                ));
                let diag = outcome.consumer_diagnostic();
                assert!(diag.redacted);
                assert_eq!(diag.code, "UNAVAILABLE");
                assert!(!diag.message.contains("views"));
            }
            assert_eq!(harness.provider.scan_count(), 0);
        }
    }
}
