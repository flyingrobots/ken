//! Contract tests for `F08` — Separate value, lineage, delta and branch requirements (`EF07`).
//!
//! Structured into `ken_f08_contract::golden` and `ken_f08_contract::boundary` so
//! `cargo test --test ken_f08_contract`, `cargo test ken_f08_contract::golden`, and
//! `cargo test ken_f08_contract::boundary` execute the exact acceptance probes for
//! `flyingrobots/ken#90`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f08_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_canon::ExactInt;
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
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
    use ken_compiler::operations::{
        DEFAULT_DELTA_EXPLANATION_VERSION, DEFAULT_SOURCE_REHEARSAL_VERSION,
        DEFAULT_WHY_EXPLANATION_VERSION, DeltaComparisonSpec, DeltaSubjectSlot, NativeAssertionRef,
        OperationAdmissionOutcome, OperationAdmissionRequest, OperationEvidenceBundle,
        OperationFootprintVariant, OperationRefusalReason, SourceHistoryInventory,
        SourceHistoryRole, SourceRehearsalSpec, SourceRetractionTarget, SourceRoleCoverageState,
        SourceRoleEntry, SubjectEvidenceInput, WhySelector, admit_operation,
        derive_operation_footprint, evaluate_operation_matrix,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
        TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AudienceGrant, CheckedAdmissionRequest, CheckedAuthorization, CheckedRefusalReason,
        DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, FieldMeta, Layer, MeasureLaw,
        ObligationEvidence, QueryIr, RelationMeta, SemanticType, TemporalRole, admit_checked_query,
        parse_sql_to_ir,
    };
    use ken_delta::{
        CheckedDeltaError, DeltaCoverageRequest, EXPLAIN_DELTA_VERSION, TransitionKind,
        admit_explain_delta, explain_checked_silver_delta, explain_silver_delta,
    };
    use ken_exec::{
        CheckedDispatchContracts, CheckedDispatchRequest, CheckedExecutionReceipt,
        DerivationReceipt, ExecContext, ExecutionMetadata, InMemoryCutProvider, Row,
        ScanSpyProvider, Value, emit_derivation_receipt, execute_checked,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, NumericProfile,
        profile_digest_hex,
    };
    use ken_workbench::{
        REDACTED_EVIDENCE, WorkbenchOperationError, build_checked_explain_delta_view,
        build_explain_delta_view, evaluate_workbench_operation_matrix,
        guard_workbench_source_replay_token, guard_workbench_value_context_not_used_for_replay,
        inspect_lineage,
    };
    use serde_json::Value as JsonValue;

    const CUT1_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CUT2_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const BASE_CATALOG_DIGEST: &str =
        "3333333333333333333333333333333333333333333333333333333333333333";
    const ALT_BASE_CATALOG_DIGEST: &str =
        "3434343434343434343434343434343434343434343434343434343434343434";
    const COMPANION_CATALOG_DIGEST: &str =
        "4444444444444444444444444444444444444444444444444444444444444444";
    const ADMISSION_POLICY_DIGEST: &str =
        "6666666666666666666666666666666666666666666666666666666666666666";
    const SCENARIO_DIGEST: &str =
        "9191919191919191919191919191919191919191919191919191919191919191";
    const ALT_SCENARIO_DIGEST: &str =
        "9292929292929292929292929292929292929292929292929292929292929292";

    const PROVIDER_KIND: &str = "parley-vous";
    const NAMESPACE: &str = "flyingrobots/ken";
    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const ISSUER_ID: &str = "ken.trusted-attester/v1";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const AUDIENCE_INTERNAL: &str = "audience:internal-analytics";
    const POPULATION_SCOPE: &str = "repo=flyingrobots/ken;layer=silver";
    const ACTIVE_KEY_ID: &str = "key-f08-active-2026";
    const ACTIVE_SECRET_HEX: &str =
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

    struct F08Env {
        fixture: JsonValue,
        catalog: BTreeMap<String, RelationMeta>,
        catalog_pair: PinnedCatalogPair,
        ir: QueryIr,
        snap: TrustSnapshot,
        trust_digest: String,
        verifier: OfflineTrustVerifier,
        config: CoverageSolverConfig,
        eval_time: UtcTimestamp,
        dispatch_time: UtcTimestamp,
        field_types: BTreeMap<(String, String), SemanticType>,
        disjoint: BTreeSet<String>,
        grain_fields: Vec<String>,
    }

    impl F08Env {
        fn new() -> Self {
            let fixture = load_ef07_fixture();
            let catalog = gh_profile_catalog();
            let catalog_pair =
                PinnedCatalogPair::new(BASE_CATALOG_DIGEST, COMPANION_CATALOG_DIGEST)
                    .expect("catalog pair");
            let ir = parse_sql_to_ir(fixture["query"]["sql"].as_str().expect("query sql"))
                .expect("parse SQL");
            let (snap, trust_digest, verifier) = build_trust_snapshot_and_verifier();
            let config = CoverageSolverConfig {
                admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
                trust_profile_digest: trust_digest.clone(),
                proof_budget: ProofBudget::DEFAULT,
                evidence_limits: EvidenceLimits::DEFAULT,
            };
            Self {
                fixture,
                catalog,
                catalog_pair,
                ir,
                snap,
                trust_digest,
                verifier,
                config,
                eval_time: UtcTimestamp::parse(EVAL_TIME).expect("eval time"),
                dispatch_time: UtcTimestamp::parse(DISPATCH_TIME).expect("dispatch time"),
                field_types: BTreeMap::new(),
                disjoint: BTreeSet::new(),
                grain_fields: vec!["day".to_owned(), "repo".to_owned()],
            }
        }

        fn op_request<'a>(
            &'a self,
            variant: &'a OperationFootprintVariant,
            evidence: OperationEvidenceBundle<'a>,
            authorization: &'a CheckedAuthorization,
        ) -> OperationAdmissionRequest<'a> {
            OperationAdmissionRequest {
                ir: &self.ir,
                variant,
                catalog: &self.catalog,
                catalog_pair: &self.catalog_pair,
                field_types: &self.field_types,
                evidence,
                trust_snapshot: &self.snap,
                authorization,
                evaluation_time: self.eval_time,
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &self.disjoint,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &self.config,
            }
        }

        fn delta_request<'a>(
            &'a self,
            before_subject: &'a EvidenceSubject,
            after_subject: &'a EvidenceSubject,
            before_evidence: Option<SubjectEvidenceInput<'a>>,
            after_evidence: Option<SubjectEvidenceInput<'a>>,
            observed_values_equal: Option<bool>,
            authorization: &'a CheckedAuthorization,
        ) -> DeltaCoverageRequest<'a> {
            DeltaCoverageRequest {
                ir: &self.ir,
                before_subject,
                after_subject,
                grain_fields: &self.grain_fields,
                selector: None,
                catalog: &self.catalog,
                catalog_pair: &self.catalog_pair,
                field_types: &self.field_types,
                before_evidence,
                after_evidence,
                observed_values_equal,
                trust_snapshot: &self.snap,
                authorization,
                evaluation_time: self.eval_time,
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &self.disjoint,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &self.config,
            }
        }

        fn per_grain_delta_ir() -> QueryIr {
            parse_sql_to_ir(
                "SELECT day, repo, views FROM gh_profile_repo_daily WHERE repo = 'flyingrobots/ken' AND day >= '2026-01-01' AND day < '2026-01-03'",
            )
            .expect("parse per-grain delta SQL")
        }

        fn execute_checked_per_grain(
            &self,
            ir: &QueryIr,
            subject: &EvidenceSubject,
            bundle: &ManifestBundle,
            auth: &CheckedAuthorization,
            rows: Vec<Row>,
        ) -> (CheckedExecutionReceipt, Vec<Row>) {
            let obs = [
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::Lineage,
            ];
            let admitted = admit_checked_query(
                &CheckedAdmissionRequest {
                    ir,
                    operation: OperationKind::Query,
                    requested_observations: &obs,
                    subject,
                    catalog: &self.catalog,
                    catalog_pair: &self.catalog_pair,
                    field_types: &self.field_types,
                    manifest: &bundle.manifest,
                    claim_inputs: &bundle.inputs,
                    trust_snapshot: &self.snap,
                    authorization: auth,
                    evaluation_time: self.eval_time,
                    live_revocation_verified: false,
                    disjointness_evidence: &[],
                    required_disjointness_fields: &self.disjoint,
                    footprint_limits: FootprintLimits::DEFAULT,
                    domain_budget: DomainBudget::DEFAULT,
                    solver_config: &self.config,
                },
                &self.verifier,
                &bundle.store,
            );
            let ctx = admitted.as_admitted().expect("side checked query admitted");
            let mut mem = InMemoryCutProvider::new();
            mem.insert(&subject.native_cut_digest, "gh_profile_repo_daily", rows);
            let exec_ctx = ExecContext::with_scopes(["gh_profile_repo_daily"]);
            let contracts = CheckedDispatchContracts {
                provider_kind: PROVIDER_KIND,
                namespace: NAMESPACE,
                active_cut_digest: &subject.native_cut_digest,
                resolver_version: RESOLVER_VERSION,
                catalog_pair: &self.catalog_pair,
                trust_snapshot_digest: &self.trust_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                authorization: auth,
                dispatch_time: self.dispatch_time,
            };
            let res = execute_checked(
                &CheckedDispatchRequest::with_default_budget(
                    ctx,
                    ir,
                    &contracts,
                    &exec_ctx,
                    ExecutionMetadata {
                        invocation_id: "inv-f08-delta-side".to_owned(),
                        physical_plan_id: "plan-f08-delta-side".to_owned(),
                        elapsed_ms: 0,
                        cache_hit: false,
                    },
                ),
                &mem,
            )
            .expect("side checked execution succeeds");
            (res.receipt, res.rows)
        }
    }

    struct ManifestBundle {
        manifest: CoverageManifest,
        inputs: BTreeMap<String, ClaimVerificationInput>,
        store: CutBoundSegmentStore,
    }

    impl ManifestBundle {
        fn as_single<'a>(
            &'a self,
            source_history: Option<&'a SourceHistoryInventory>,
        ) -> OperationEvidenceBundle<'a> {
            OperationEvidenceBundle::SingleSubject {
                manifest: &self.manifest,
                claim_inputs: &self.inputs,
                content_adapter: &self.store,
                source_history,
            }
        }

        fn as_subject_input(&self) -> SubjectEvidenceInput<'_> {
            SubjectEvidenceInput {
                manifest: &self.manifest,
                claim_inputs: &self.inputs,
                content_adapter: &self.store,
            }
        }
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn load_ef07_fixture() -> JsonValue {
        let path = repo_root().join("fixtures/evidence/ef07_operation_matrix.json");
        let raw = fs::read_to_string(&path).expect("read ef07_operation_matrix.json");
        serde_json::from_str(&raw).expect("parse ef07_operation_matrix.json")
    }

    fn gh_profile_catalog() -> BTreeMap<String, RelationMeta> {
        let path = repo_root().join("fixtures/gh-profile/catalog_v2.json");
        let raw = fs::read_to_string(&path).expect("read catalog_v2.json");
        let doc: JsonValue = serde_json::from_str(&raw).expect("parse catalog_v2.json");
        let mut out = BTreeMap::new();
        for rel in doc["relations"].as_array().expect("relations array") {
            let name = rel["name"].as_str().expect("relation name").to_owned();
            let grain: Vec<String> = rel["grain"]
                .as_array()
                .expect("grain array")
                .iter()
                .map(|g| g.as_str().expect("grain str").to_owned())
                .collect();
            let mut fields = BTreeMap::new();
            for field in rel["fields"].as_array().expect("fields array") {
                let field_id = field["id"].as_str().expect("field id").to_owned();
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
                let additive_across: BTreeSet<String> = st["additiveAcross"]
                    .as_array()
                    .expect("additiveAcross")
                    .iter()
                    .map(|v| v.as_str().expect("dim str").to_owned())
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

    fn subject_for_cut(cut_digest: &str) -> EvidenceSubject {
        let scope = ScopeBinding::new(AUDIENCE_INTERNAL, POPULATION_SCOPE).expect("scope binding");
        EvidenceSubject {
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            native_cut_digest: cut_digest.to_owned(),
            resolver_version: RESOLVER_VERSION.to_owned(),
            catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
            evidence_catalog_digest: Some(COMPANION_CATALOG_DIGEST.to_owned()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: profile_digest_hex(NumericProfile::ExactV1)
                .expect("exact profile digest"),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        }
    }

    fn full_authorization(disclosure: DiagnosticDisclosurePolicy) -> CheckedAuthorization {
        CheckedAuthorization {
            audience: AUDIENCE_INTERNAL.to_owned(),
            population_scope: POPULATION_SCOPE.to_owned(),
            grant: AudienceGrant::Entitled,
            authorized_relations: BTreeSet::from(["gh_profile_repo_daily".to_owned()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::PerGrainExplanation,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: disclosure,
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
            allowed_audiences: vec![AUDIENCE_INTERNAL.to_owned()],
            allowed_layers: vec![Layer::Silver, Layer::Bronze],
            allowed_relations: vec!["gh_profile_repo_daily".to_owned()],
            allowed_claim_kinds: vec![
                CompletenessKind::CompleteRange,
                CompletenessKind::CompleteRelation,
                CompletenessKind::ResolutionHistory,
            ],
            allowed_scope_digests: Vec::new(),
        };

        let mut snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "trust-f08-v1".to_owned(),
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
            revoked_issuers: Vec::new(),
            revoked_key_ids: Vec::new(),
            snapshot_digest: None,
        };
        let digest = trust_snapshot_digest_hex(&snapshot).expect("snapshot digest");
        snapshot.snapshot_digest = Some(digest.clone());
        (snapshot, digest, verifier)
    }

    fn required_fields_silver() -> Vec<TypedFieldRef> {
        vec![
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
        ]
    }

    fn day_interval_domain(upper_exclusive: &str) -> PopulationDomain {
        PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "repo".to_owned(),
                value: CanonicalValue::String("flyingrobots/ken".to_owned()),
            }],
            key_sets: Vec::new(),
            intervals: vec![FieldInterval {
                field_id: "day".to_owned(),
                lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
                upper_exclusive: Some(CanonicalValue::String(upper_exclusive.to_owned())),
            }],
            null_constraints: Vec::new(),
            temporal_role: Some(TemporalRole::EventTime),
            unrestricted: false,
        }
    }

    fn unrestricted_domain() -> PopulationDomain {
        PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        }
    }

    fn build_segment_rows(json_rows: &[JsonValue]) -> Vec<SegmentRow> {
        json_rows
            .iter()
            .map(|r| {
                let mut values = BTreeMap::new();
                values.insert(
                    "day".to_owned(),
                    CanonicalValue::String(r["day"].as_str().expect("day").to_owned()),
                );
                values.insert(
                    "repo".to_owned(),
                    CanonicalValue::String(r["repo"].as_str().expect("repo").to_owned()),
                );
                values.insert(
                    "views".to_owned(),
                    CanonicalValue::ExactInt(
                        ExactInt::parse(&r["views"].as_i64().expect("views").to_string())
                            .expect("exact int"),
                    ),
                );
                SegmentRow { values }
            })
            .collect()
    }

    fn build_exec_rows(json_rows: &[JsonValue]) -> Vec<Row> {
        let tracker = ExactTracker::new(ExactBudget::default());
        json_rows
            .iter()
            .map(|r| {
                let mut fields = BTreeMap::new();
                fields.insert(
                    "day".to_owned(),
                    Value::String(r["day"].as_str().expect("day").to_owned()),
                );
                fields.insert(
                    "repo".to_owned(),
                    Value::String(r["repo"].as_str().expect("repo").to_owned()),
                );
                fields.insert(
                    "views".to_owned(),
                    Value::ExactInt(
                        ExactBigInt::from_i128(
                            i128::from(r["views"].as_i64().expect("views")),
                            &tracker,
                        )
                        .expect("exact bigint"),
                    ),
                );
                let evidence_refs: Vec<String> = r["evidenceRefs"]
                    .as_array()
                    .expect("evidenceRefs")
                    .iter()
                    .map(|v| v.as_str().expect("ev str").to_owned())
                    .collect();
                Row::with_evidence(fields, evidence_refs)
            })
            .collect()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture helper registering one attested segment + witness"
    )]
    fn push_attested_segment(
        subject: &EvidenceSubject,
        trust_digest: &str,
        tag: &str,
        layer: Layer,
        claim_kind: CompletenessKind,
        domain: PopulationDomain,
        temporal_axis: Option<TemporalAxis>,
        rows: Vec<SegmentRow>,
        explicit_content_digest: Option<String>,
        store: &mut CutBoundSegmentStore,
        segments: &mut Vec<SegmentDescriptor>,
        claims: &mut Vec<CoverageClaim>,
        inputs: &mut BTreeMap<String, ClaimVerificationInput>,
    ) {
        let seg_id = format!("seg-{tag}-{}", &subject.native_cut_digest[..8]);
        let (content_digest, byte_length) = if let Some(digest) = explicit_content_digest {
            store
                .register_verified_segment(&seg_id, digest.clone(), rows)
                .expect("register verified segment");
            (digest, 1_u64)
        } else {
            store
                .register_segment_rows(&seg_id, rows)
                .expect("register segment")
        };
        let mut witness = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: format!("wit-{tag}-{}", &subject.native_cut_digest[..8]),
            subject: subject.clone(),
            layer,
            relation: "gh_profile_repo_daily".to_owned(),
            claim_kind,
            domain: domain.clone(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![content_digest.clone()],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Attested,
                issuer_id: ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: Some(trust_digest.to_owned()),
                valid_from: Some(VALID_FROM.to_owned()),
                valid_until: Some(VALID_UNTIL.to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let wit_digest = witness_digest_hex(&witness).expect("witness digest");
        witness.witness_digest = Some(wit_digest.clone());
        let att = OfflineTrustVerifier::sign_attestation(
            &witness,
            trust_digest,
            AUDIENCE_INTERNAL,
            ACTIVE_KEY_ID,
            KEN_HMAC_SHA256_ALG,
            ACTIVE_SECRET_HEX,
        )
        .expect("sign witness");
        segments.push(SegmentDescriptor {
            segment_id: seg_id.clone(),
            layer,
            relation: "gh_profile_repo_daily".to_owned(),
            grain: vec!["day".to_owned(), "repo".to_owned()],
            fields: required_fields_silver(),
            domain,
            temporal_axis,
            completeness_kind: claim_kind,
            content_ref: ContentRef::Local {
                content_digest,
                byte_length,
            },
        });
        let claim_id = format!("claim-{tag}-{}", &subject.native_cut_digest[..8]);
        claims.push(CoverageClaim {
            claim_id: claim_id.clone(),
            segment_id: seg_id,
            witness_digest: Some(wit_digest),
            establishment_kind: EstablishmentKind::Attested,
        });
        inputs.insert(
            claim_id,
            ClaimVerificationInput {
                witness,
                proof: WitnessProof::Attestation(att),
            },
        );
    }

    fn make_manifest_bundle(
        subject: &EvidenceSubject,
        trust_digest: &str,
        silver_domain: PopulationDomain,
        include_bronze_history: bool,
        silver_rows: &[SegmentRow],
    ) -> ManifestBundle {
        make_manifest_bundle_with_bronze_digest(
            subject,
            trust_digest,
            silver_domain,
            include_bronze_history,
            None,
            silver_rows,
        )
    }

    fn make_manifest_bundle_for_inventory(
        subject: &EvidenceSubject,
        trust_digest: &str,
        silver_domain: PopulationDomain,
        inventory: &SourceHistoryInventory,
        silver_rows: &[SegmentRow],
    ) -> ManifestBundle {
        let digest = inventory
            .canonical_digest_hex()
            .expect("canonical inventory digest");
        make_manifest_bundle_with_bronze_digest(
            subject,
            trust_digest,
            silver_domain,
            true,
            Some(digest),
            silver_rows,
        )
    }

    fn make_manifest_bundle_with_bronze_digest(
        subject: &EvidenceSubject,
        trust_digest: &str,
        silver_domain: PopulationDomain,
        include_bronze_history: bool,
        bronze_content_digest: Option<String>,
        silver_rows: &[SegmentRow],
    ) -> ManifestBundle {
        let mut store =
            CutBoundSegmentStore::new(PROVIDER_KIND, NAMESPACE, &subject.native_cut_digest)
                .expect("cut store");
        let mut segments = Vec::new();
        let mut claims = Vec::new();
        let mut inputs = BTreeMap::new();

        push_attested_segment(
            subject,
            trust_digest,
            "silver",
            Layer::Silver,
            CompletenessKind::CompleteRange,
            silver_domain,
            Some(TemporalAxis {
                field_id: "day".to_owned(),
                temporal_role: TemporalRole::EventTime,
            }),
            silver_rows.to_vec(),
            None,
            &mut store,
            &mut segments,
            &mut claims,
            &mut inputs,
        );
        if include_bronze_history {
            push_attested_segment(
                subject,
                trust_digest,
                "bronze-hist",
                Layer::Bronze,
                CompletenessKind::ResolutionHistory,
                unrestricted_domain(),
                None,
                silver_rows.to_vec(),
                bronze_content_digest,
                &mut store,
                &mut segments,
                &mut claims,
                &mut inputs,
            );
        }

        let mut manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments,
            coverage_claims: claims,
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            manifest_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        manifest.manifest_digest = Some(manifest_digest_hex(&manifest).expect("manifest digest"));
        ManifestBundle {
            manifest,
            inputs,
            store,
        }
    }

    fn load_why_selector(fixture: &JsonValue) -> WhySelector {
        let sel = &fixture["bronzeHistoryFixture"]["whySelector"];
        let mut grain_keys = BTreeMap::new();
        for (k, v) in sel["grainKeys"].as_object().expect("grainKeys object") {
            grain_keys.insert(
                k.clone(),
                CanonicalValue::String(v.as_str().expect("str").to_owned()),
            );
        }
        WhySelector {
            relation: sel["relation"].as_str().expect("relation").to_owned(),
            fact_ids: sel["factIds"]
                .as_array()
                .expect("factIds")
                .iter()
                .map(|v| v.as_str().expect("factId").to_owned())
                .collect(),
            grain_keys,
            explanation_version: sel["explanationVersion"]
                .as_str()
                .expect("explanationVersion")
                .to_owned(),
        }
    }

    fn load_rehearsal_spec(fixture: &JsonValue, subject: &EvidenceSubject) -> SourceRehearsalSpec {
        let sc = &fixture["bronzeHistoryFixture"]["rehearsalScenario"];
        let targets = sc["targets"]
            .as_array()
            .expect("targets")
            .iter()
            .map(|t| SourceRetractionTarget {
                fact_id: t["factId"].as_str().expect("factId").to_owned(),
                run: t["run"].as_str().expect("run").to_owned(),
                seq: t["seq"].as_u64().expect("seq"),
            })
            .collect();
        let competing_fact_ids = sc["competingFactIds"]
            .as_array()
            .expect("competingFactIds")
            .iter()
            .map(|v| v.as_str().expect("competing fact").to_owned())
            .collect();
        SourceRehearsalSpec {
            baseline_subject: subject.clone(),
            scenario_id: sc["scenarioId"].as_str().expect("scenarioId").to_owned(),
            scenario_digest: sc["scenarioDigest"]
                .as_str()
                .expect("scenarioDigest")
                .to_owned(),
            explanation_version: sc["explanationVersion"]
                .as_str()
                .expect("explanationVersion")
                .to_owned(),
            targets,
            competing_fact_ids,
        }
    }

    fn load_full_source_history(fixture: &JsonValue, cut_digest: &str) -> SourceHistoryInventory {
        let entries = fixture["bronzeHistoryFixture"]["sourceRoles"]
            .as_array()
            .expect("sourceRoles")
            .iter()
            .map(|e| {
                let role = match e["role"].as_str().expect("role") {
                    "winning" => SourceHistoryRole::Winning,
                    "considered" => SourceHistoryRole::Considered,
                    "excluded" => SourceHistoryRole::Excluded,
                    "retracted" => SourceHistoryRole::Retracted,
                    "tombstoned" => SourceHistoryRole::Tombstoned,
                    other => panic!("unexpected role {other}"),
                };
                let state = match e["state"].as_str().expect("state") {
                    "complete" => SourceRoleCoverageState::Complete,
                    "missing" => SourceRoleCoverageState::Missing,
                    "redacted" => SourceRoleCoverageState::Redacted,
                    other => panic!("unexpected state {other}"),
                };
                let assertion_ids = e["assertionIds"]
                    .as_array()
                    .expect("assertionIds")
                    .iter()
                    .map(|a| NativeAssertionRef {
                        run: a["run"].as_str().expect("run").to_owned(),
                        seq: a["seq"].as_u64().expect("seq"),
                    })
                    .collect();
                SourceRoleEntry {
                    fact_id: e["factId"].as_str().expect("factId").to_owned(),
                    role,
                    state,
                    assertion_ids,
                }
            })
            .collect();
        SourceHistoryInventory {
            relation: "gh_profile_repo_daily".to_owned(),
            cut_digest: cut_digest.to_owned(),
            entries,
        }
    }

    fn emit_v1_receipt(ir: &QueryIr, cut_digest: &str, rows: &[Row]) -> DerivationReceipt {
        let exec_ctx = ExecContext::with_scopes(["gh_profile_repo_daily"]);
        let plan = ken_compiler::AdmittedPlan {
            query_ir_digest: ken_compiler::query_ir_digest_hex(ir).expect("ir digest"),
            cut_digest: cut_digest.to_owned(),
            catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
            obligations: Vec::new(),
        };
        emit_derivation_receipt(
            &plan,
            ir,
            &exec_ctx,
            rows,
            ExecutionMetadata {
                invocation_id: "inv-f08".to_owned(),
                physical_plan_id: "plan-f08".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("emit receipt")
    }

    fn heap_permutations<T: Clone>(items: &mut [T], k: usize, out: &mut Vec<Vec<T>>) {
        if k == 1 {
            out.push(items.to_vec());
            return;
        }
        heap_permutations(items, k - 1, out);
        for i in 0..(k - 1) {
            if k.is_multiple_of(2) {
                items.swap(i, k - 1);
            } else {
                items.swap(0, k - 1);
            }
            heap_permutations(items, k - 1, out);
        }
    }

    mod golden {
        use super::*;

        /// Oracle: `#90` acceptance (`ken_f08_contract::golden`) and `RFC 10` EF07.
        /// The exact same Silver-only input establishes a 330-view total and independently
        /// requests evidence for `WHY`, per-grain `EXPLAIN DELTA` (missing earlier population),
        /// and counterfactual source retraction — while flagging any value-only token reuse.
        #[test]
        fn silver_only_establishes_total_and_requests_evidence_for_why_delta_and_retraction() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let silver_json = env.fixture["silverOnlyFixture"]["rows"]
                .as_array()
                .expect("silver rows");
            let silver_rows = build_segment_rows(silver_json);
            let b1 = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &silver_rows,
            );
            let b2 = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &silver_rows,
            );

            let v_query = OperationFootprintVariant::ValueQuery {
                subject: s1.clone(),
                requested_observations: vec![ObservationKind::Values],
            };
            let v_why = OperationFootprintVariant::Why {
                subject: s1.clone(),
                selector: load_why_selector(&env.fixture),
                include_values: true,
            };
            let v_delta = OperationFootprintVariant::ExplainDelta {
                spec: Box::new(DeltaComparisonSpec {
                    before_subject: s1.clone(),
                    after_subject: s2,
                    explanation_version: DEFAULT_DELTA_EXPLANATION_VERSION.to_owned(),
                    grain_fields: env.grain_fields.clone(),
                    selector: None,
                    require_lineage: true,
                }),
            };
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, &s1),
            };

            let requests = vec![
                env.op_request(&v_query, b1.as_single(None), &auth),
                env.op_request(&v_why, b1.as_single(None), &auth),
                env.op_request(
                    &v_delta,
                    OperationEvidenceBundle::OrderedPair {
                        before: None,
                        after: Some(b2.as_subject_input()),
                        observed_values_equal: Some(true),
                    },
                    &auth,
                ),
                env.op_request(&v_rehearsal, b1.as_single(None), &auth),
            ];
            let wb = evaluate_workbench_operation_matrix(&requests, &env.verifier);

            // 1. Value query established and executes to 330 views with 1 scan.
            assert_eq!(
                wb.view.badge_for(OperationKind::Query).unwrap().status,
                CoverageDecisionStatus::Established
            );
            let q_tok = wb
                .matrix
                .entry_for(OperationKind::Query)
                .unwrap()
                .outcome
                .as_admitted()
                .unwrap();
            let checked_ctx = q_tok.checked_context().expect("checked query context");
            assert_checked_total_330(&env, checked_ctx, &auth, silver_json);

            // 2-4. WHY, Delta, and SourceRehearsal independently request evidence.
            for (op, expected_code) in [
                (OperationKind::Why, "MISSING_RESOLUTION_HISTORY"),
                (OperationKind::ExplainDelta, "MISSING_BEFORE_POPULATION"),
                (OperationKind::SourceRehearsal, "MISSING_RESOLUTION_HISTORY"),
            ] {
                assert_eq!(
                    wb.view.badge_for(op).unwrap().status,
                    CoverageDecisionStatus::RequiresEvidence
                );
                let out = &wb.matrix.entry_for(op).unwrap().outcome;
                assert!(out.as_admitted().is_none());
                assert_eq!(out.reason().unwrap().code(), expected_code);
            }

            // 5. Value-only token is explicitly flagged when offered for source replay.
            assert!(matches!(
                guard_workbench_source_replay_token(q_tok, SCENARIO_DIGEST),
                Err(WorkbenchOperationError::ValueOnlyTokenRejectedForReplay { .. })
            ));
            assert!(matches!(
                guard_workbench_value_context_not_used_for_replay(
                    checked_ctx,
                    OperationKind::SourceRehearsal
                ),
                WorkbenchOperationError::ValueOnlyTokenRejectedForReplay { .. }
            ));
        }

        fn assert_checked_total_330(
            env: &F08Env,
            checked_ctx: &ken_compiler::CheckedExecutionContext,
            auth: &CheckedAuthorization,
            silver_json: &[JsonValue],
        ) {
            let mut mem = InMemoryCutProvider::new();
            mem.insert(
                CUT1_DIGEST,
                "gh_profile_repo_daily",
                build_exec_rows(silver_json),
            );
            let spy = ScanSpyProvider::new(mem);
            let exec_ctx = ExecContext::with_scopes(["gh_profile_repo_daily"]);
            let contracts = CheckedDispatchContracts {
                provider_kind: PROVIDER_KIND,
                namespace: NAMESPACE,
                active_cut_digest: CUT1_DIGEST,
                resolver_version: RESOLVER_VERSION,
                catalog_pair: &env.catalog_pair,
                trust_snapshot_digest: &env.trust_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                authorization: auth,
                dispatch_time: env.dispatch_time,
            };
            let exec_res = execute_checked(
                &CheckedDispatchRequest::with_default_budget(
                    checked_ctx,
                    &env.ir,
                    &contracts,
                    &exec_ctx,
                    ExecutionMetadata {
                        invocation_id: "inv-f08-golden".to_owned(),
                        physical_plan_id: "plan-f08".to_owned(),
                        elapsed_ms: 1,
                        cache_hit: false,
                    },
                ),
                &spy,
            )
            .expect("value query executes");
            assert_eq!(spy.scan_count(), 1);
            let tracker = ExactTracker::new(ExactBudget::default());
            assert_eq!(
                exec_res.rows[0].fields.get("views"),
                Some(&Value::ExactInt(
                    ExactBigInt::from_i128(330, &tracker).unwrap()
                ))
            );
        }

        /// Oracle: RFC 10 EF07 & `#90` Approach.
        /// Verified Bronze `ResolutionHistory` with complete 5-role testimony establishes
        /// `WHY` and `SourceRehearsal` with strictly distinct tokens from `ValueQuery`.
        #[test]
        fn verified_bronze_history_establishes_why_and_rehearsal_with_distinct_tokens() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let inventory = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let full = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inventory,
                &silver_rows,
            );

            let v_query = OperationFootprintVariant::ValueQuery {
                subject: s1.clone(),
                requested_observations: vec![ObservationKind::Values],
            };
            let v_why = OperationFootprintVariant::Why {
                subject: s1.clone(),
                selector: load_why_selector(&env.fixture),
                include_values: true,
            };
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, &s1),
            };
            let reqs = vec![
                env.op_request(&v_query, full.as_single(Some(&inventory)), &auth),
                env.op_request(&v_why, full.as_single(Some(&inventory)), &auth),
                env.op_request(&v_rehearsal, full.as_single(Some(&inventory)), &auth),
            ];
            let wb = evaluate_workbench_operation_matrix(&reqs, &env.verifier);
            assert!(wb.view.has_distinct_admitted_tokens());
            wb.matrix
                .verify_distinct_admitted_tokens()
                .expect("distinct admitted tokens");

            let q_tok = wb
                .matrix
                .entry_for(OperationKind::Query)
                .unwrap()
                .outcome
                .as_admitted()
                .unwrap();
            let w_tok = wb
                .matrix
                .entry_for(OperationKind::Why)
                .unwrap()
                .outcome
                .as_admitted()
                .unwrap();
            let r_tok = wb
                .matrix
                .entry_for(OperationKind::SourceRehearsal)
                .unwrap()
                .outcome
                .as_admitted()
                .unwrap();
            assert_ne!(q_tok.binding_digest(), w_tok.binding_digest());
            assert_ne!(q_tok.binding_digest(), r_tok.binding_digest());
            assert_ne!(w_tok.binding_digest(), r_tok.binding_digest());
            assert_eq!(
                w_tok.explanation_version(),
                Some(DEFAULT_WHY_EXPLANATION_VERSION)
            );
            assert_eq!(
                r_tok.explanation_version(),
                Some(DEFAULT_SOURCE_REHEARSAL_VERSION)
            );
            assert_eq!(r_tok.scenario_digest(), Some(SCENARIO_DIGEST));
            assert!(w_tok.checked_context().is_none());
            assert!(r_tok.checked_context().is_none());
            guard_workbench_source_replay_token(r_tok, SCENARIO_DIGEST)
                .expect("matching rehearsal token passes");
            assert!(guard_workbench_source_replay_token(r_tok, ALT_SCENARIO_DIGEST).is_err());
        }
    }

    mod boundary {
        use super::*;

        /// Oracle: `#90` acceptance (`ken_f08_contract::boundary`) and RFC 10 §3 / E19.
        /// Equal aggregate totals (330 == 330) with different lineage still require verified
        /// coverage on both sides: omitting either side or leaving a gap on `before` refuses.
        #[test]
        fn equal_totals_refuse_missing_or_incomplete_side_for_per_grain_delta() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let eq = &env.fixture["equalTotalsDifferentLineage"];
            let b_seg = build_segment_rows(eq["beforeRows"].as_array().unwrap());
            let a_seg = build_segment_rows(eq["afterRows"].as_array().unwrap());
            let before = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &b_seg,
            );
            let after = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &a_seg,
            );
            let partial_before = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-02"),
                false,
                &b_seg[..1],
            );

            let miss_before = admit_explain_delta(
                &env.delta_request(
                    &s1,
                    &s2,
                    None,
                    Some(after.as_subject_input()),
                    Some(true),
                    &auth,
                ),
                &env.verifier,
            );
            assert!(matches!(
                miss_before,
                OperationAdmissionOutcome::RequiresEvidence {
                    operation: OperationKind::ExplainDelta,
                    reason: OperationRefusalReason::MissingDeltaPopulation {
                        slot: DeltaSubjectSlot::Before,
                        aggregate_totals_equal: true,
                        ..
                    },
                    ..
                }
            ));

            let miss_after = admit_explain_delta(
                &env.delta_request(
                    &s1,
                    &s2,
                    Some(before.as_subject_input()),
                    None,
                    Some(true),
                    &auth,
                ),
                &env.verifier,
            );
            assert!(matches!(
                miss_after,
                OperationAdmissionOutcome::RequiresEvidence {
                    operation: OperationKind::ExplainDelta,
                    reason: OperationRefusalReason::MissingDeltaPopulation {
                        slot: DeltaSubjectSlot::After,
                        aggregate_totals_equal: true,
                        ..
                    },
                    ..
                }
            ));

            let gap_before = admit_explain_delta(
                &env.delta_request(
                    &s1,
                    &s2,
                    Some(partial_before.as_subject_input()),
                    Some(after.as_subject_input()),
                    Some(true),
                    &auth,
                ),
                &env.verifier,
            );
            assert!(matches!(
                gap_before,
                OperationAdmissionOutcome::RequiresEvidence {
                    operation: OperationKind::ExplainDelta,
                    reason: OperationRefusalReason::DeltaSideRequiresEvidence {
                        slot: DeltaSubjectSlot::Before,
                        ..
                    },
                    ..
                }
            ));
        }

        /// Oracle: `#90` acceptance (`ken_f08_contract::boundary`) and E19.
        /// Supplying verified coverage on both sides with equal totals (330 == 330) establishes
        /// per-grain delta, surfaces `ChangedEvidenceOnly`, redacts unauthorized refs in
        /// workbench view, and refuses swapped `[after, before]` receipt reuse.
        #[test]
        fn both_sides_verified_surface_changed_evidence_only_and_reject_swapped_order() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let eq = &env.fixture["equalTotalsDifferentLineage"];
            let b_json = eq["beforeRows"].as_array().unwrap();
            let a_json = eq["afterRows"].as_array().unwrap();
            let before = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &build_segment_rows(b_json),
            );
            let after = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &build_segment_rows(a_json),
            );

            let per_grain_ir = F08Env::per_grain_delta_ir();
            let mut delta_req = env.delta_request(
                &s1,
                &s2,
                Some(before.as_subject_input()),
                Some(after.as_subject_input()),
                Some(true),
                &auth,
            );
            delta_req.ir = &per_grain_ir;
            let admitted = admit_explain_delta(&delta_req, &env.verifier);
            let delta_tok = admitted.as_admitted().expect("both sides admitted");
            assert_eq!(delta_tok.operation(), OperationKind::ExplainDelta);
            assert_eq!(delta_tok.explanation_version(), Some(EXPLAIN_DELTA_VERSION));
            assert_eq!(delta_tok.decision_digests().len(), 2);

            let (r1, b_rows) = env.execute_checked_per_grain(
                &per_grain_ir,
                &s1,
                &before,
                &auth,
                build_exec_rows(b_json),
            );
            let (r2, a_rows) = env.execute_checked_per_grain(
                &per_grain_ir,
                &s2,
                &after,
                &auth,
                build_exec_rows(a_json),
            );

            let checked = explain_checked_silver_delta(
                delta_tok,
                &r1,
                &b_rows,
                &r2,
                &a_rows,
                &["day", "repo"],
            )
            .expect("checked delta succeeds");
            assert!(!checked.report.is_zero_delta);
            assert_eq!(checked.report.transitions.len(), 1);
            assert_eq!(
                checked.report.transitions[0].grain_key,
                eq["expectedTransitionGrain"].as_str().unwrap()
            );
            assert_eq!(
                checked.report.transitions[0].kind,
                TransitionKind::ChangedEvidenceOnly
            );

            let auth_ev = BTreeSet::from(["ev-gh-003".to_owned(), "ev-gh-004-v1".to_owned()]);
            let wb_view = build_checked_explain_delta_view(
                delta_tok,
                &r1,
                &b_rows,
                &r2,
                &a_rows,
                &["day", "repo"],
                &auth_ev,
            )
            .expect("workbench delta view");
            assert_eq!(
                wb_view.view.transitions[0].before_evidence,
                vec!["ev-gh-004-v1".to_owned()]
            );
            assert_eq!(
                wb_view.view.transitions[0].after_evidence,
                vec![REDACTED_EVIDENCE.to_owned()]
            );

            let swapped = explain_checked_silver_delta(
                delta_tok,
                &r2,
                &a_rows,
                &r1,
                &b_rows,
                &["day", "repo"],
            );
            assert!(matches!(
                swapped,
                Err(CheckedDeltaError::SubjectBindingMismatch { .. })
            ));
        }

        /// Oracle: `#90` Test plan (Fuzz & Stress).
        /// All 5! = 120 role permutations produce identical canonical digests and `Established`
        /// verdicts for both `WHY` and `SourceRehearsal`.
        #[test]
        fn all_120_source_role_permutations_yield_identical_digest_and_verdict() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let base = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let full = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &base,
                &silver_rows,
            );
            let base_digest = base.canonical_digest_hex().expect("base digest");
            let v_why = OperationFootprintVariant::Why {
                subject: s1.clone(),
                selector: load_why_selector(&env.fixture),
                include_values: true,
            };
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, &s1),
            };

            let mut target_entries: Vec<SourceRoleEntry> = base
                .entries
                .iter()
                .filter(|e| e.fact_id == "fact:ken:2026-01-02")
                .cloned()
                .collect();
            let other_entries: Vec<SourceRoleEntry> = base
                .entries
                .iter()
                .filter(|e| e.fact_id != "fact:ken:2026-01-02")
                .cloned()
                .collect();
            let mut perms = Vec::new();
            let k = target_entries.len();
            heap_permutations(&mut target_entries, k, &mut perms);
            assert_eq!(perms.len(), 120);

            for (idx, p) in perms.iter().enumerate() {
                let mut entries = p.clone();
                entries.extend(other_entries.iter().cloned());
                let perm = SourceHistoryInventory {
                    relation: base.relation.clone(),
                    cut_digest: base.cut_digest.clone(),
                    entries,
                };
                assert_eq!(perm.canonical_digest_hex().unwrap(), base_digest);
                if idx % 20 == 0 {
                    for variant in [&v_why, &v_rehearsal] {
                        let out = admit_operation(
                            &env.op_request(variant, full.as_single(Some(&perm)), &auth),
                            &env.verifier,
                        );
                        assert_eq!(out.status(), CoverageDecisionStatus::Established);
                    }
                }
            }
        }

        /// Oracle: `#90` Test plan (Fuzz & Stress) & RFC 10 EF07.
        /// Independently omitting winning, considered, excluded, retracted, or tombstoned roles,
        /// or redacting any role refuses cleanly without treating redacted evidence as absent or
        /// leaking private details.
        #[test]
        fn omitting_or_redacting_any_role_refuses_without_private_leaks() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let redacted_auth = full_authorization(DiagnosticDisclosurePolicy::RedactedGeneric);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let base = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let v_why = OperationFootprintVariant::Why {
                subject: s1.clone(),
                selector: load_why_selector(&env.fixture),
                include_values: true,
            };
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, &s1),
            };

            for omitted_role in SourceHistoryRole::ALL {
                let filtered = SourceHistoryInventory {
                    relation: base.relation.clone(),
                    cut_digest: base.cut_digest.clone(),
                    entries: base
                        .entries
                        .iter()
                        .filter(|e| !(e.fact_id == "fact:ken:2026-01-02" && e.role == omitted_role))
                        .cloned()
                        .collect(),
                };
                let filtered_bundle = make_manifest_bundle_for_inventory(
                    &s1,
                    &env.trust_digest,
                    day_interval_domain("2026-01-03"),
                    &filtered,
                    &silver_rows,
                );
                for variant in [&v_why, &v_rehearsal] {
                    let out = admit_operation(
                        &env.op_request(variant, filtered_bundle.as_single(Some(&filtered)), &auth),
                        &env.verifier,
                    );
                    assert!(matches!(
                        out,
                        OperationAdmissionOutcome::RequiresEvidence {
                            reason: OperationRefusalReason::MissingSourceHistoryRole { role, .. },
                            ..
                        } if role == omitted_role
                    ));
                }

                let mut entries = base.entries.clone();
                for e in &mut entries {
                    if e.fact_id == "fact:ken:2026-01-02" && e.role == omitted_role {
                        e.state = SourceRoleCoverageState::Redacted;
                        e.assertion_ids.clear();
                    }
                }
                let redacted_inv = SourceHistoryInventory {
                    relation: base.relation.clone(),
                    cut_digest: base.cut_digest.clone(),
                    entries,
                };
                let redacted_bundle = make_manifest_bundle_for_inventory(
                    &s1,
                    &env.trust_digest,
                    day_interval_domain("2026-01-03"),
                    &redacted_inv,
                    &silver_rows,
                );
                for variant in [&v_why, &v_rehearsal] {
                    let out = admit_operation(
                        &env.op_request(
                            variant,
                            redacted_bundle.as_single(Some(&redacted_inv)),
                            &redacted_auth,
                        ),
                        &env.verifier,
                    );
                    assert!(matches!(
                        out,
                        OperationAdmissionOutcome::RequiresEvidence {
                            reason: OperationRefusalReason::RedactedEvidenceUnavailable { role, .. },
                            ..
                        } if role == omitted_role
                    ));
                    let diag = out.consumer_diagnostic();
                    assert!(diag.redacted);
                    assert_eq!(diag.code, "UNAVAILABLE");
                    for forbidden in [
                        "fact:ken:2026-01-02",
                        "gh_profile_repo_daily",
                        "flyingrobots/ken",
                        "run-a",
                        CUT1_DIGEST,
                    ] {
                        assert!(!diag.message.contains(forbidden));
                    }
                }
            }
        }

        /// Oracle: `#90` Approach & RFC 13 §2.
        /// Omitting a competing fact or the targeted assertion refuses `SourceRehearsal`.
        #[test]
        fn omitting_competing_fact_or_retraction_target_refuses_source_rehearsal() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let base = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, &s1),
            };

            let missing_competing = SourceHistoryInventory {
                relation: base.relation.clone(),
                cut_digest: base.cut_digest.clone(),
                entries: base
                    .entries
                    .iter()
                    .filter(|e| e.fact_id != "fact:ken:2026-01-02-tombstoned")
                    .cloned()
                    .collect(),
            };
            let missing_competing_bundle = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &missing_competing,
                &silver_rows,
            );
            assert!(matches!(
                admit_operation(
                    &env.op_request(
                        &v_rehearsal,
                        missing_competing_bundle.as_single(Some(&missing_competing)),
                        &auth
                    ),
                    &env.verifier,
                ),
                OperationAdmissionOutcome::RequiresEvidence {
                    operation: OperationKind::SourceRehearsal,
                    reason: OperationRefusalReason::MissingSourceHistoryRole { ref fact_id, .. },
                    ..
                } if fact_id == "fact:ken:2026-01-02-tombstoned"
            ));

            let mut missing_target_entries = base.entries.clone();
            for e in &mut missing_target_entries {
                if e.fact_id == "fact:ken:2026-01-02" {
                    e.assertion_ids
                        .retain(|a| !(a.run == "run-a" && a.seq == 2));
                }
            }
            let missing_target = SourceHistoryInventory {
                relation: base.relation.clone(),
                cut_digest: base.cut_digest.clone(),
                entries: missing_target_entries,
            };
            let missing_target_bundle = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &missing_target,
                &silver_rows,
            );
            assert!(matches!(
                admit_operation(
                    &env.op_request(
                        &v_rehearsal,
                        missing_target_bundle.as_single(Some(&missing_target)),
                        &auth
                    ),
                    &env.verifier,
                ),
                OperationAdmissionOutcome::RequiresEvidence {
                    operation: OperationKind::SourceRehearsal,
                    reason: OperationRefusalReason::MissingRetractionTarget { seq: 2, .. },
                    ..
                }
            ));
        }

        /// Oracle: `#90` Approach & Contracts touched.
        /// Changing ordered subjects, selector, or explanation version changes canonical digests;
        /// incompatible delta contracts reject statically.
        #[test]
        fn binding_sensitivity_and_incompatible_delta_contract_rejection() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);

            let sel_a = load_why_selector(&env.fixture);
            let mut sel_b = sel_a.clone();
            sel_b.explanation_version = "ken.why/v2".to_owned();
            let mut sel_c = sel_a.clone();
            sel_c.fact_ids = vec!["fact:ken:2026-01-01".to_owned()];

            let fp_why = |selector| {
                derive_operation_footprint(
                    &env.ir,
                    &OperationFootprintVariant::Why {
                        subject: s1.clone(),
                        selector,
                        include_values: true,
                    },
                    &env.catalog,
                    &env.field_types,
                    FootprintLimits::DEFAULT,
                    DomainBudget::DEFAULT,
                )
                .unwrap()
            };
            assert_ne!(
                fp_why(sel_a.clone()).footprint_digest,
                fp_why(sel_b).footprint_digest
            );
            assert_ne!(
                fp_why(sel_a).footprint_digest,
                fp_why(sel_c).footprint_digest
            );

            let fp_delta = |before: EvidenceSubject, after: EvidenceSubject| {
                derive_operation_footprint(
                    &env.ir,
                    &OperationFootprintVariant::ExplainDelta {
                        spec: Box::new(DeltaComparisonSpec {
                            before_subject: before,
                            after_subject: after,
                            explanation_version: DEFAULT_DELTA_EXPLANATION_VERSION.to_owned(),
                            grain_fields: env.grain_fields.clone(),
                            selector: None,
                            require_lineage: true,
                        }),
                    },
                    &env.catalog,
                    &env.field_types,
                    FootprintLimits::DEFAULT,
                    DomainBudget::DEFAULT,
                )
                .unwrap()
            };
            let dab = fp_delta(s1.clone(), s2.clone());
            let dba = fp_delta(s2, s1.clone());
            assert_ne!(dab.footprint_digest, dba.footprint_digest);
            assert_ne!(dab.operation_binding_digest, dba.operation_binding_digest);

            let mut bad_after = subject_for_cut(CUT2_DIGEST);
            bad_after.catalog_digest = ALT_BASE_CATALOG_DIGEST.to_owned();
            let incompat = admit_explain_delta(
                &env.delta_request(&s1, &bad_after, None, None, None, &auth),
                &env.verifier,
            );
            assert!(matches!(
                incompat,
                OperationAdmissionOutcome::Rejected {
                    operation: OperationKind::ExplainDelta,
                    reason: OperationRefusalReason::IncompatibleDeltaContract {
                        field: "catalogDigest",
                        ..
                    },
                    ..
                }
            ));
        }

        /// Oracle: `#90` Safe intermediate state & Risk gate.
        /// Existing v1 lineage and delta outputs remain readable without an elevated claim,
        /// while passing a `ValueQuery` token to `explain_checked_silver_delta` fails closed.
        #[test]
        fn v1_outputs_remain_readable_and_value_token_fails_checked_delta() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let eq = &env.fixture["equalTotalsDifferentLineage"];
            let b_rows = build_exec_rows(eq["beforeRows"].as_array().unwrap());
            let a_rows = build_exec_rows(eq["afterRows"].as_array().unwrap());
            let r1 = emit_v1_receipt(&env.ir, CUT1_DIGEST, &b_rows);
            let r2 = emit_v1_receipt(&env.ir, CUT2_DIGEST, &a_rows);
            assert_eq!(
                explain_silver_delta(&r1, &b_rows, &r2, &a_rows, &["day", "repo"])
                    .unwrap()
                    .transitions
                    .len(),
                1
            );
            assert_eq!(
                build_explain_delta_view(
                    &r1,
                    &b_rows,
                    &r2,
                    &a_rows,
                    &["day", "repo"],
                    &BTreeSet::from(["ev-gh-004-v1".to_owned()]),
                )
                .unwrap()
                .transitions
                .len(),
                1
            );
            assert!(
                inspect_lineage(
                    CUT1_DIGEST,
                    0,
                    &b_rows[0],
                    &BTreeSet::from(["ev-gh-003".to_owned()]),
                    true,
                )
                .unwrap()
                .all_authorized
            );

            let s2 = subject_for_cut(CUT2_DIGEST);
            let b1 = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &build_segment_rows(eq["beforeRows"].as_array().unwrap()),
            );
            let b2 = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &build_segment_rows(eq["afterRows"].as_array().unwrap()),
            );
            let per_grain_ir = F08Env::per_grain_delta_ir();
            let (before_checked_receipt, checked_before_rows) =
                env.execute_checked_per_grain(&per_grain_ir, &s1, &b1, &auth, b_rows);
            let (after_checked_receipt, checked_after_rows) =
                env.execute_checked_per_grain(&per_grain_ir, &s2, &b2, &auth, a_rows);
            let v_q = OperationFootprintVariant::ValueQuery {
                subject: s1,
                requested_observations: vec![ObservationKind::Values],
            };
            let matrix = evaluate_operation_matrix(
                &[env.op_request(&v_q, b1.as_single(None), &auth)],
                &env.verifier,
            );
            let q_tok = matrix
                .entry_for(OperationKind::Query)
                .unwrap()
                .outcome
                .as_admitted()
                .unwrap();
            assert!(matches!(
                explain_checked_silver_delta(
                    q_tok,
                    &before_checked_receipt,
                    &checked_before_rows,
                    &after_checked_receipt,
                    &checked_after_rows,
                    &["day", "repo"]
                ),
                Err(CheckedDeltaError::OperationTokenMismatch {
                    expected: OperationKind::ExplainDelta,
                    observed: OperationKind::Query,
                })
            ));
        }

        /// Oracle: ADR 0001 & RFC 10 EF07 / EF10.
        /// Value-only and lineage-bearing queries produce distinct tokens, and a values-only
        /// audience establishes `ValueQuery([Values])` while refusing `Why`, `ExplainDelta`,
        /// and `SourceRehearsal` with redacted generic diagnostics.
        #[test]
        fn observation_entitlement_isolation_and_distinct_value_vs_lineage_tokens() {
            let env = F08Env::new();
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let inv = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let full = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inv,
                &silver_rows,
            );

            let full_auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let v_val = OperationFootprintVariant::ValueQuery {
                subject: s1.clone(),
                requested_observations: vec![ObservationKind::Values],
            };
            let v_lin = OperationFootprintVariant::ValueQuery {
                subject: s1.clone(),
                requested_observations: vec![ObservationKind::Values, ObservationKind::Lineage],
            };
            let t_val = admit_operation(
                &env.op_request(&v_val, full.as_single(Some(&inv)), &full_auth),
                &env.verifier,
            );
            let t_lin = admit_operation(
                &env.op_request(&v_lin, full.as_single(Some(&inv)), &full_auth),
                &env.verifier,
            );
            assert_ne!(
                t_val.as_admitted().unwrap().binding_digest(),
                t_lin.as_admitted().unwrap().binding_digest()
            );

            let values_only_auth = CheckedAuthorization {
                audience: AUDIENCE_INTERNAL.to_owned(),
                population_scope: POPULATION_SCOPE.to_owned(),
                grant: AudienceGrant::Entitled,
                authorized_relations: BTreeSet::from(["gh_profile_repo_daily".to_owned()]),
                permitted_observations: BTreeSet::from([ObservationKind::Values]),
                disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
            };
            let v_why = OperationFootprintVariant::Why {
                subject: s1.clone(),
                selector: load_why_selector(&env.fixture),
                include_values: true,
            };
            let v_delta = OperationFootprintVariant::ExplainDelta {
                spec: Box::new(DeltaComparisonSpec {
                    before_subject: s1.clone(),
                    after_subject: s2,
                    explanation_version: DEFAULT_DELTA_EXPLANATION_VERSION.to_owned(),
                    grain_fields: env.grain_fields.clone(),
                    selector: None,
                    require_lineage: true,
                }),
            };
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, &s1),
            };
            let wb = evaluate_workbench_operation_matrix(
                &[
                    env.op_request(&v_val, full.as_single(Some(&inv)), &values_only_auth),
                    env.op_request(&v_why, full.as_single(Some(&inv)), &values_only_auth),
                    env.op_request(
                        &v_delta,
                        OperationEvidenceBundle::OrderedPair {
                            before: None,
                            after: None,
                            observed_values_equal: None,
                        },
                        &values_only_auth,
                    ),
                    env.op_request(&v_rehearsal, full.as_single(Some(&inv)), &values_only_auth),
                ],
                &env.verifier,
            );
            assert_eq!(
                wb.view.badge_for(OperationKind::Query).unwrap().status,
                CoverageDecisionStatus::Established
            );
            for op in [
                OperationKind::Why,
                OperationKind::ExplainDelta,
                OperationKind::SourceRehearsal,
            ] {
                let b = wb.view.badge_for(op).unwrap();
                assert_eq!(b.status, CoverageDecisionStatus::Rejected);
                assert!(b.diagnostic.redacted);
                assert_eq!(b.diagnostic.code, "UNAVAILABLE");
                assert!(!b.diagnostic.message.contains(AUDIENCE_INTERNAL));
            }
        }

        /// Oracle: RFC 13 §2 & `#90` Approach.
        /// Reordered retraction targets and competing facts produce identical canonical
        /// `SourceRehearsal` footprints and operation binding digests.
        #[test]
        fn reordered_rehearsal_targets_and_competing_facts_canonicalize_identically() {
            let env = F08Env::new();
            let s1 = subject_for_cut(CUT1_DIGEST);
            let t1 = SourceRetractionTarget {
                fact_id: "fact:a".to_owned(),
                run: "run-a".to_owned(),
                seq: 2,
            };
            let t2 = SourceRetractionTarget {
                fact_id: "fact:b".to_owned(),
                run: "run-a".to_owned(),
                seq: 10,
            };
            let make_fp = |targets, competing| {
                derive_operation_footprint(
                    &env.ir,
                    &OperationFootprintVariant::SourceRehearsal {
                        spec: SourceRehearsalSpec {
                            baseline_subject: s1.clone(),
                            scenario_id: "multi-target".to_owned(),
                            scenario_digest: SCENARIO_DIGEST.to_owned(),
                            explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
                            targets,
                            competing_fact_ids: competing,
                        },
                    },
                    &env.catalog,
                    &env.field_types,
                    FootprintLimits::DEFAULT,
                    DomainBudget::DEFAULT,
                )
                .unwrap()
            };
            let fp1 = make_fp(
                vec![t2.clone(), t1.clone()],
                vec!["fact:z".to_owned(), "fact:c".to_owned()],
            );
            let fp2 = make_fp(vec![t1, t2], vec!["fact:c".to_owned(), "fact:z".to_owned()]);
            assert_eq!(fp1.footprint_digest, fp2.footprint_digest);
            assert_eq!(fp1.operation_binding_digest, fp2.operation_binding_digest);
        }

        /// Oracle: F-5 — forged or unbound `SourceHistoryInventory` not covered by a verified
        /// Bronze `ResolutionHistory` witness must be hard-`Rejected` (never `Admitted` or
        /// `RequiresEvidence`).
        #[test]
        fn forged_or_unbound_source_history_inventory_is_hard_rejected() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let redacted_auth = full_authorization(DiagnosticDisclosurePolicy::RedactedGeneric);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            // Bronze witness commits to silver_rows digest, NOT to the caller-supplied inventory.
            let unbound = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                true,
                &silver_rows,
            );
            let forged_inv = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let v_why = OperationFootprintVariant::Why {
                subject: s1.clone(),
                selector: load_why_selector(&env.fixture),
                include_values: true,
            };
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, &s1),
            };

            for variant in [&v_why, &v_rehearsal] {
                let out = admit_operation(
                    &env.op_request(variant, unbound.as_single(Some(&forged_inv)), &auth),
                    &env.verifier,
                );
                assert!(
                    matches!(
                        out,
                        OperationAdmissionOutcome::Rejected {
                            reason: OperationRefusalReason::CheckedAdmissionRefused {
                                reason: CheckedRefusalReason::ContractBindingMismatch {
                                    field: "sourceHistoryDigest",
                                    ..
                                }
                            },
                            ..
                        }
                    ),
                    "unbound inventory must hard-reject, got: {out:?}"
                );

                let redacted_out = admit_operation(
                    &env.op_request(
                        variant,
                        unbound.as_single(Some(&forged_inv)),
                        &redacted_auth,
                    ),
                    &env.verifier,
                );
                assert_eq!(redacted_out.status(), CoverageDecisionStatus::Rejected);
                let diag = redacted_out.consumer_diagnostic();
                assert!(diag.redacted);
                assert_eq!(diag.code, "UNAVAILABLE");
            }

            // Also verify tampering a legitimately attested incomplete inventory in memory
            // (flipping Missing -> Complete) hard-rejects rather than admitting.
            let mut incomplete_inv = forged_inv.clone();
            for entry in &mut incomplete_inv.entries {
                if entry.fact_id == "fact:ken:2026-01-02"
                    && entry.role == SourceHistoryRole::Retracted
                {
                    entry.state = SourceRoleCoverageState::Missing;
                }
            }
            let incomplete_bound = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &incomplete_inv,
                &silver_rows,
            );
            for variant in [&v_why, &v_rehearsal] {
                let out = admit_operation(
                    &env.op_request(
                        variant,
                        incomplete_bound.as_single(Some(&forged_inv)),
                        &auth,
                    ),
                    &env.verifier,
                );
                assert!(matches!(
                    out,
                    OperationAdmissionOutcome::Rejected {
                        reason: OperationRefusalReason::CheckedAdmissionRefused {
                            reason: CheckedRefusalReason::ContractBindingMismatch {
                                field: "sourceHistoryDigest",
                                ..
                            }
                        },
                        ..
                    }
                ));
            }
        }

        /// Oracle: F-6 — `admit_explain_delta_operation` must preserve `Rejected` over
        /// `RequiresEvidence` across `[before, after]`, including when `before` is `None` or
        /// incomplete while `after` carries a tampered/rejected witness.
        #[test]
        fn explain_delta_preserves_rejected_precedence_over_missing_or_incomplete_before() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let eq = &env.fixture["equalTotalsDifferentLineage"];
            let b_seg = build_segment_rows(eq["beforeRows"].as_array().unwrap());
            let a_seg = build_segment_rows(eq["afterRows"].as_array().unwrap());

            let partial_before = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-02"),
                false,
                &b_seg[..1],
            );
            let mut tampered_after = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &a_seg,
            );
            for input in tampered_after.inputs.values_mut() {
                input.witness.covered_content_digests = vec!["f".repeat(64)];
            }
            let mut tampered_before = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &b_seg,
            );
            for input in tampered_before.inputs.values_mut() {
                input.witness.covered_content_digests = vec!["e".repeat(64)];
            }

            let cases = [
                (
                    None,
                    Some(tampered_after.as_subject_input()),
                    DeltaSubjectSlot::After,
                    "after-side rejection must dominate missing before population",
                ),
                (
                    Some(partial_before.as_subject_input()),
                    Some(tampered_after.as_subject_input()),
                    DeltaSubjectSlot::After,
                    "after-side rejection must dominate before-side gap",
                ),
                (
                    Some(tampered_before.as_subject_input()),
                    None,
                    DeltaSubjectSlot::Before,
                    "before-side rejection must dominate missing after population",
                ),
            ];
            for (before, after, expected_slot, msg) in cases {
                let out = admit_explain_delta(
                    &env.delta_request(&s1, &s2, before, after, Some(true), &auth),
                    &env.verifier,
                );
                assert!(
                    matches!(
                        out,
                        OperationAdmissionOutcome::Rejected {
                            operation: OperationKind::ExplainDelta,
                            reason: OperationRefusalReason::DeltaSideRejected { slot, .. },
                            ..
                        } if slot == expected_slot
                    ),
                    "{msg}, got: {out:?}"
                );
            }
        }

        /// Oracle: F-7 — `Why`, `ExplainDelta`, and `SourceRehearsal` must reject
        /// `numericProfileId` and `executionProfile` mismatches with `ContractBindingMismatch`.
        #[test]
        fn why_delta_and_rehearsal_reject_profile_mismatches() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let inv = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let b1 = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inv,
                &silver_rows,
            );
            let b2 = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &silver_rows,
            );

            for (field, mutate) in [
                (
                    "numericProfileId",
                    (|s: &mut EvidenceSubject| {
                        s.numeric_profile_id = ken_numeric::KEN_BINARY64_PROFILE_ID.to_owned();
                    }) as fn(&mut EvidenceSubject),
                ),
                (
                    "executionProfile",
                    (|s: &mut EvidenceSubject| {
                        s.execution_profile = "ken.exec/v999".to_owned();
                    }) as fn(&mut EvidenceSubject),
                ),
            ] {
                let mut bad_s1 = s1.clone();
                let mut bad_s2 = s2.clone();
                mutate(&mut bad_s1);
                mutate(&mut bad_s2);
                let v_why = OperationFootprintVariant::Why {
                    subject: bad_s1.clone(),
                    selector: load_why_selector(&env.fixture),
                    include_values: true,
                };
                let v_delta = OperationFootprintVariant::ExplainDelta {
                    spec: Box::new(DeltaComparisonSpec {
                        before_subject: bad_s1.clone(),
                        after_subject: bad_s2,
                        explanation_version: DEFAULT_DELTA_EXPLANATION_VERSION.to_owned(),
                        grain_fields: env.grain_fields.clone(),
                        selector: None,
                        require_lineage: true,
                    }),
                };
                let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                    spec: load_rehearsal_spec(&env.fixture, &bad_s1),
                };
                for (variant, evidence) in [
                    (&v_why, b1.as_single(Some(&inv))),
                    (
                        &v_delta,
                        OperationEvidenceBundle::OrderedPair {
                            before: Some(b1.as_subject_input()),
                            after: Some(b2.as_subject_input()),
                            observed_values_equal: None,
                        },
                    ),
                    (&v_rehearsal, b1.as_single(Some(&inv))),
                ] {
                    let out =
                        admit_operation(&env.op_request(variant, evidence, &auth), &env.verifier);
                    assert!(
                        matches!(
                            out,
                            OperationAdmissionOutcome::Rejected {
                                reason: OperationRefusalReason::CheckedAdmissionRefused {
                                    reason: CheckedRefusalReason::ContractBindingMismatch {
                                        field: observed,
                                        ..
                                    }
                                },
                                ..
                            } if observed == field
                        ),
                        "{field} mismatch must reject with ContractBindingMismatch, got: {out:?}"
                    );
                }
            }
        }

        /// Oracle: F-7 — `Why`, `ExplainDelta`, and `SourceRehearsal` must reject illegal
        /// `SUM(ratio)` queries with `StaticTypeCheckFailed` even when
        /// `required_disjointness_fields` is empty.
        #[test]
        fn why_delta_and_rehearsal_reject_illegal_ratio_sum() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let inv = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let b1 = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inv,
                &silver_rows,
            );
            let b2 = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &silver_rows,
            );

            let mut ratio_catalog = env.catalog.clone();
            ratio_catalog
                .get_mut("gh_profile_repo_daily")
                .unwrap()
                .fields
                .insert(
                    "view_ratio".to_owned(),
                    FieldMeta {
                        field_id: "view_ratio".to_owned(),
                        quantity_kind: "ratio".to_owned(),
                        unit: "1".to_owned(),
                        currency: None,
                        temporal_role: None,
                        law: MeasureLaw::Ratio,
                        additive_across: BTreeSet::new(),
                    },
                );
            let bad_ir =
                parse_sql_to_ir("SELECT SUM(view_ratio) FROM gh_profile_repo_daily").unwrap();
            let v_why = OperationFootprintVariant::Why {
                subject: s1.clone(),
                selector: load_why_selector(&env.fixture),
                include_values: true,
            };
            let v_delta = OperationFootprintVariant::ExplainDelta {
                spec: Box::new(DeltaComparisonSpec {
                    before_subject: s1.clone(),
                    after_subject: s2,
                    explanation_version: DEFAULT_DELTA_EXPLANATION_VERSION.to_owned(),
                    grain_fields: env.grain_fields.clone(),
                    selector: None,
                    require_lineage: true,
                }),
            };
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, &s1),
            };
            for (variant, evidence) in [
                (&v_why, b1.as_single(Some(&inv))),
                (
                    &v_delta,
                    OperationEvidenceBundle::OrderedPair {
                        before: Some(b1.as_subject_input()),
                        after: Some(b2.as_subject_input()),
                        observed_values_equal: None,
                    },
                ),
                (&v_rehearsal, b1.as_single(Some(&inv))),
            ] {
                let mut req = env.op_request(variant, evidence, &auth);
                req.ir = &bad_ir;
                req.catalog = &ratio_catalog;
                let out = admit_operation(&req, &env.verifier);
                assert!(
                    matches!(
                        out,
                        OperationAdmissionOutcome::Rejected {
                            reason: OperationRefusalReason::CheckedAdmissionRefused {
                                reason: CheckedRefusalReason::StaticTypeCheckFailed { .. }
                            },
                            ..
                        }
                    ),
                    "SUM over MeasureLaw::Ratio must reject with StaticTypeCheckFailed, got: {out:?}"
                );
            }
        }

        /// Oracle: F-8 — workbench checked delta view must fail closed when `from_rows`/`to_rows`
        /// are tampered or `result_digest`/`derivation_digest` is forged.
        #[test]
        fn workbench_checked_delta_view_rejects_tampered_rows_and_forged_digests() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let eq = &env.fixture["equalTotalsDifferentLineage"];
            let b_json = eq["beforeRows"].as_array().unwrap();
            let a_json = eq["afterRows"].as_array().unwrap();
            let before = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &build_segment_rows(b_json),
            );
            let after = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &build_segment_rows(a_json),
            );
            let per_grain_ir = F08Env::per_grain_delta_ir();
            let mut delta_req = env.delta_request(
                &s1,
                &s2,
                Some(before.as_subject_input()),
                Some(after.as_subject_input()),
                Some(true),
                &auth,
            );
            delta_req.ir = &per_grain_ir;
            let admitted = admit_explain_delta(&delta_req, &env.verifier);
            let delta_tok = admitted.as_admitted().expect("delta admitted");

            let (r1, b_rows) = env.execute_checked_per_grain(
                &per_grain_ir,
                &s1,
                &before,
                &auth,
                build_exec_rows(b_json),
            );
            let (r2, a_rows) = env.execute_checked_per_grain(
                &per_grain_ir,
                &s2,
                &after,
                &auth,
                build_exec_rows(a_json),
            );
            let auth_ev = BTreeSet::from(["ev-gh-003".to_owned(), "ev-gh-004-v1".to_owned()]);

            let mut tampered_b_rows = b_rows.clone();
            let tracker = ExactTracker::new(ExactBudget::default());
            tampered_b_rows[0].fields.insert(
                "views".to_owned(),
                Value::ExactInt(ExactBigInt::from_i128(999_999, &tracker).unwrap()),
            );
            assert!(matches!(
                build_checked_explain_delta_view(
                    delta_tok,
                    &r1,
                    &tampered_b_rows,
                    &r2,
                    &a_rows,
                    &["day", "repo"],
                    &auth_ev,
                ),
                Err(WorkbenchOperationError::CheckedDelta(
                    CheckedDeltaError::ReceiptIntegrityMismatch {
                        slot: DeltaSubjectSlot::Before,
                        ..
                    }
                ))
            ));

            let mut forged_r2 = r2.clone();
            forged_r2.derivation_receipt.derivation_digest = "a".repeat(64);
            assert!(matches!(
                build_checked_explain_delta_view(
                    delta_tok,
                    &r1,
                    &b_rows,
                    &forged_r2,
                    &a_rows,
                    &["day", "repo"],
                    &auth_ev,
                ),
                Err(WorkbenchOperationError::CheckedDelta(
                    CheckedDeltaError::ReceiptIntegrityMismatch {
                        slot: DeltaSubjectSlot::After,
                        ..
                    }
                ))
            ));
        }

        fn env_with_snapshot_mutation(mutate: impl FnOnce(&mut TrustSnapshot)) -> F08Env {
            let mut env = F08Env::new();
            env.snap.snapshot_digest = None;
            mutate(&mut env.snap);
            let digest = trust_snapshot_digest_hex(&env.snap).expect("updated snapshot digest");
            env.snap.snapshot_digest = Some(digest.clone());
            env.trust_digest.clone_from(&digest);
            env.config.trust_profile_digest = digest;
            env
        }

        fn tamper_bundle_witnesses(bundle: &mut ManifestBundle, hex_fill: &str) {
            for input in bundle.inputs.values_mut() {
                input.witness.covered_content_digests = vec![hex_fill.repeat(64)];
            }
        }

        fn assert_redacted_generic(outcome: &OperationAdmissionOutcome) {
            let diag = outcome.consumer_diagnostic();
            assert!(diag.redacted, "expected redacted diagnostic, got: {diag:?}");
            assert_eq!(diag.code, "UNAVAILABLE");
            for forbidden in [
                "fact:ken:2026-01-02",
                "gh_profile_repo_daily",
                "flyingrobots/ken",
                AUDIENCE_INTERNAL,
                CUT1_DIGEST,
                CUT2_DIGEST,
            ] {
                assert!(
                    !diag.message.contains(forbidden),
                    "redacted diagnostic leaked {forbidden:?}: {}",
                    diag.message
                );
            }
        }

        fn operation_variants_for(
            env: &F08Env,
            s1: &EvidenceSubject,
            s2: &EvidenceSubject,
        ) -> (
            OperationFootprintVariant,
            OperationFootprintVariant,
            OperationFootprintVariant,
        ) {
            let v_why = OperationFootprintVariant::Why {
                subject: s1.clone(),
                selector: load_why_selector(&env.fixture),
                include_values: true,
            };
            let v_rehearsal = OperationFootprintVariant::SourceRehearsal {
                spec: load_rehearsal_spec(&env.fixture, s1),
            };
            let v_delta = OperationFootprintVariant::ExplainDelta {
                spec: Box::new(DeltaComparisonSpec {
                    before_subject: s1.clone(),
                    after_subject: s2.clone(),
                    explanation_version: DEFAULT_DELTA_EXPLANATION_VERSION.to_owned(),
                    grain_fields: env.grain_fields.clone(),
                    selector: None,
                    require_lineage: true,
                }),
            };
            (v_why, v_rehearsal, v_delta)
        }

        fn assert_rejected_both_disclosures(
            label: &str,
            env: &F08Env,
            variant: &OperationFootprintVariant,
            evidence: OperationEvidenceBundle<'_>,
        ) {
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let redacted_auth = full_authorization(DiagnosticDisclosurePolicy::RedactedGeneric);
            let out = admit_operation(&env.op_request(variant, evidence, &auth), &env.verifier);
            assert_eq!(
                out.status(),
                CoverageDecisionStatus::Rejected,
                "{label}: expected Rejected, got: {out:?}"
            );
            assert!(out.as_admitted().is_none());

            let redacted_out = admit_operation(
                &env.op_request(variant, evidence, &redacted_auth),
                &env.verifier,
            );
            assert_eq!(redacted_out.status(), CoverageDecisionStatus::Rejected);
            assert!(redacted_out.as_admitted().is_none());
            assert_redacted_generic(&redacted_out);
        }

        fn assert_tampered_and_forged_reject_under_env(mode: &str, env: &F08Env) {
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let inv = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let mismatched_cut_inv = load_full_source_history(&env.fixture, CUT2_DIGEST);
            let (v_why, v_rehearsal, v_delta) = operation_variants_for(env, &s1, &s2);

            let valid_b1 = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inv,
                &silver_rows,
            );
            let mut tampered_b1 = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inv,
                &silver_rows,
            );
            tamper_bundle_witnesses(&mut tampered_b1, "e");
            let unbound_b1 = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                true,
                &silver_rows,
            );

            for (case, variant, evidence) in [
                (
                    "Why + tampered witness",
                    &v_why,
                    tampered_b1.as_single(Some(&inv)),
                ),
                (
                    "SourceRehearsal + tampered witness",
                    &v_rehearsal,
                    tampered_b1.as_single(Some(&inv)),
                ),
                (
                    "Why + forged/unbound inventory",
                    &v_why,
                    unbound_b1.as_single(Some(&inv)),
                ),
                (
                    "SourceRehearsal + forged/unbound inventory",
                    &v_rehearsal,
                    unbound_b1.as_single(Some(&inv)),
                ),
                (
                    "Why + mismatched-cut inventory",
                    &v_why,
                    valid_b1.as_single(Some(&mismatched_cut_inv)),
                ),
                (
                    "SourceRehearsal + mismatched-cut inventory",
                    &v_rehearsal,
                    valid_b1.as_single(Some(&mismatched_cut_inv)),
                ),
            ] {
                assert_rejected_both_disclosures(
                    &format!("{mode} / {case}"),
                    env,
                    variant,
                    evidence,
                );
            }

            assert_delta_tampered_reject_under_env(
                mode,
                env,
                &v_delta,
                &valid_b1,
                &tampered_b1,
                &s2,
                &silver_rows,
            );
        }

        fn assert_delta_tampered_reject_under_env(
            mode: &str,
            env: &F08Env,
            v_delta: &OperationFootprintVariant,
            valid_b1: &ManifestBundle,
            tampered_b1: &ManifestBundle,
            s2: &EvidenceSubject,
            silver_rows: &[SegmentRow],
        ) {
            let valid_b2 = make_manifest_bundle(
                s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                silver_rows,
            );
            let mut tampered_b2 = make_manifest_bundle(
                s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                silver_rows,
            );
            tamper_bundle_witnesses(&mut tampered_b2, "f");

            for (case, before, after) in [
                (
                    "ExplainDelta + tampered before",
                    Some(tampered_b1.as_subject_input()),
                    Some(valid_b2.as_subject_input()),
                ),
                (
                    "ExplainDelta + tampered after (missing before)",
                    None,
                    Some(tampered_b2.as_subject_input()),
                ),
                (
                    "ExplainDelta + tampered after (valid before)",
                    Some(valid_b1.as_subject_input()),
                    Some(tampered_b2.as_subject_input()),
                ),
            ] {
                assert_rejected_both_disclosures(
                    &format!("{mode} / {case}"),
                    env,
                    v_delta,
                    OperationEvidenceBundle::OrderedPair {
                        before,
                        after,
                        observed_values_equal: Some(true),
                    },
                );
            }
        }

        fn assert_revoked_rejects_under_env(mode: &str, env: &F08Env) {
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let inv = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let (v_why, v_rehearsal, v_delta) = operation_variants_for(env, &s1, &s2);
            let rev_b1 = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inv,
                &silver_rows,
            );
            let rev_b2 = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &silver_rows,
            );
            for (case, variant, evidence) in [
                ("Why", &v_why, rev_b1.as_single(Some(&inv))),
                (
                    "SourceRehearsal",
                    &v_rehearsal,
                    rev_b1.as_single(Some(&inv)),
                ),
                (
                    "ExplainDelta revoked before",
                    &v_delta,
                    OperationEvidenceBundle::OrderedPair {
                        before: Some(rev_b1.as_subject_input()),
                        after: None,
                        observed_values_equal: None,
                    },
                ),
                (
                    "ExplainDelta revoked after",
                    &v_delta,
                    OperationEvidenceBundle::OrderedPair {
                        before: None,
                        after: Some(rev_b2.as_subject_input()),
                        observed_values_equal: None,
                    },
                ),
            ] {
                assert_rejected_both_disclosures(
                    &format!("{mode} / {case}"),
                    env,
                    variant,
                    evidence,
                );
            }
        }

        fn assert_valid_coverage_deferred_requires_evidence(
            label: &str,
            env: &F08Env,
            expected_code: &str,
        ) {
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let redacted_auth = full_authorization(DiagnosticDisclosurePolicy::RedactedGeneric);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let inv = load_full_source_history(&env.fixture, CUT1_DIGEST);
            let (v_why, v_rehearsal, v_delta) = operation_variants_for(env, &s1, &s2);
            let b1 = make_manifest_bundle_for_inventory(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inv,
                &silver_rows,
            );
            let b2 = make_manifest_bundle(
                &s2,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &silver_rows,
            );

            for (op_name, variant, evidence) in [
                ("Why", &v_why, b1.as_single(Some(&inv))),
                ("SourceRehearsal", &v_rehearsal, b1.as_single(Some(&inv))),
                (
                    "ExplainDelta",
                    &v_delta,
                    OperationEvidenceBundle::OrderedPair {
                        before: Some(b1.as_subject_input()),
                        after: Some(b2.as_subject_input()),
                        observed_values_equal: Some(true),
                    },
                ),
            ] {
                let out = admit_operation(&env.op_request(variant, evidence, &auth), &env.verifier);
                assert_eq!(
                    out.status(),
                    CoverageDecisionStatus::RequiresEvidence,
                    "{label} / {op_name}: expected RequiresEvidence, got: {out:?}"
                );
                assert!(out.as_admitted().is_none());
                assert_eq!(
                    out.reason().expect("refusal reason").code(),
                    expected_code,
                    "{label} / {op_name}: unexpected refusal code: {out:?}"
                );

                let redacted_out = admit_operation(
                    &env.op_request(variant, evidence, &redacted_auth),
                    &env.verifier,
                );
                assert_eq!(
                    redacted_out.status(),
                    CoverageDecisionStatus::RequiresEvidence
                );
                assert!(redacted_out.as_admitted().is_none());
                assert_redacted_generic(&redacted_out);
            }
        }

        /// Oracle: FB-3 — open S05 disjointness obligations (`RequiresEvidence`) must never
        /// mask hard `Rejected` outcomes (revoked witness, tampered witness, or forged/unbound
        /// `SourceHistoryInventory`) across `Why`, `SourceRehearsal`, and `ExplainDelta`.
        #[test]
        fn open_disjointness_does_not_mask_revoked_tampered_or_forged_rejections() {
            let disjoint = BTreeSet::from(["views".to_owned()]);
            let mut env = F08Env::new();
            env.disjoint = disjoint.clone();
            assert_tampered_and_forged_reject_under_env("open disjointness", &env);

            let mut revoked_env = env_with_snapshot_mutation(|snap| {
                snap.revoked_issuers.push(ISSUER_ID.to_owned());
            });
            revoked_env.disjoint = disjoint;
            assert_revoked_rejects_under_env("open disjointness + revoked", &revoked_env);
        }

        /// Oracle: FB-3 — unverified `FreshnessPolicy::RequireLiveRevocation` and expired trust
        /// snapshot windows (`RequiresEvidence`) must never mask hard `Rejected` outcomes
        /// (revoked witness, tampered witness, forged/unbound or mismatched
        /// `SourceHistoryInventory`) across `Why`, `SourceRehearsal`, and `ExplainDelta`.
        #[test]
        fn unverified_live_revocation_or_expired_snapshot_does_not_mask_rejections() {
            let live_rev_env = env_with_snapshot_mutation(|snap| {
                snap.freshness_policy = FreshnessPolicy::RequireLiveRevocation;
            });
            let mut expired_env = F08Env::new();
            expired_env.eval_time = UtcTimestamp::parse("2027-01-01T00:00:00Z").unwrap();

            assert_tampered_and_forged_reject_under_env(
                "unverified RequireLiveRevocation",
                &live_rev_env,
            );
            assert_tampered_and_forged_reject_under_env("expired trust snapshot", &expired_env);

            let live_rev_revoked_env = env_with_snapshot_mutation(|snap| {
                snap.freshness_policy = FreshnessPolicy::RequireLiveRevocation;
                snap.revoked_issuers.push(ISSUER_ID.to_owned());
            });
            let mut expired_revoked_env = env_with_snapshot_mutation(|snap| {
                snap.revoked_issuers.push(ISSUER_ID.to_owned());
            });
            expired_revoked_env.eval_time = UtcTimestamp::parse("2027-01-01T00:00:00Z").unwrap();

            assert_revoked_rejects_under_env(
                "unverified RequireLiveRevocation + revoked",
                &live_rev_revoked_env,
            );
            assert_revoked_rejects_under_env(
                "expired trust snapshot + revoked",
                &expired_revoked_env,
            );
        }

        /// Oracle: FB-3 control — open disjointness obligations, unverified
        /// `RequireLiveRevocation`, or expired trust snapshot combined with valid coverage
        /// still returns `RequiresEvidence` across `Why`, `SourceRehearsal`, and `ExplainDelta`,
        /// never mints an `OperationAdmissionToken`, and preserves `RedactedGeneric`.
        #[test]
        fn deferred_precheck_requires_evidence_still_refuses_valid_coverage_without_minting_token()
        {
            let mut disjoint_env = F08Env::new();
            disjoint_env.disjoint = BTreeSet::from(["views".to_owned()]);
            let live_rev_env = env_with_snapshot_mutation(|snap| {
                snap.freshness_policy = FreshnessPolicy::RequireLiveRevocation;
            });
            let mut expired_env = F08Env::new();
            expired_env.eval_time = UtcTimestamp::parse("2027-01-01T00:00:00Z").unwrap();

            assert_valid_coverage_deferred_requires_evidence(
                "open disjointness",
                &disjoint_env,
                "OPEN_DISJOINTNESS_OBLIGATIONS",
            );
            assert_valid_coverage_deferred_requires_evidence(
                "unverified RequireLiveRevocation",
                &live_rev_env,
                "VALIDITY_WINDOW_EXPIRED",
            );
            assert_valid_coverage_deferred_requires_evidence(
                "expired trust snapshot",
                &expired_env,
                "VALIDITY_WINDOW_EXPIRED",
            );

            // Also verify ExplainDelta still refuses when `before` discharges disjointness
            // (`disjointness:views:day`) but `after` leaves it open, and admits when both
            // sides discharge it.
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let s2 = subject_for_cut(CUT2_DIGEST);
            let silver_rows = build_segment_rows(
                disjoint_env.fixture["silverOnlyFixture"]["rows"]
                    .as_array()
                    .unwrap(),
            );
            let inv = load_full_source_history(&disjoint_env.fixture, CUT1_DIGEST);
            let (_, _, v_delta) = operation_variants_for(&disjoint_env, &s1, &s2);
            let b1 = make_manifest_bundle_for_inventory(
                &s1,
                &disjoint_env.trust_digest,
                day_interval_domain("2026-01-03"),
                &inv,
                &silver_rows,
            );
            let b2 = make_manifest_bundle(
                &s2,
                &disjoint_env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &silver_rows,
            );
            let before_only_ev = [ObligationEvidence {
                obligation_id: "disjointness:views:day".to_owned(),
                cut_digest: CUT1_DIGEST.to_owned(),
                catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                verifier: "verifier-disjoint".to_owned(),
                evidence_digest: "d".repeat(64),
            }];
            let both_ev = [
                before_only_ev[0].clone(),
                ObligationEvidence {
                    obligation_id: "disjointness:views:day".to_owned(),
                    cut_digest: CUT2_DIGEST.to_owned(),
                    catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                    verifier: "verifier-disjoint".to_owned(),
                    evidence_digest: "e".repeat(64),
                },
            ];
            let mut req = disjoint_env.op_request(
                &v_delta,
                OperationEvidenceBundle::OrderedPair {
                    before: Some(b1.as_subject_input()),
                    after: Some(b2.as_subject_input()),
                    observed_values_equal: Some(true),
                },
                &auth,
            );
            req.disjointness_evidence = &before_only_ev;
            let after_open_out = admit_operation(&req, &disjoint_env.verifier);
            assert_eq!(
                after_open_out.status(),
                CoverageDecisionStatus::RequiresEvidence
            );
            assert!(after_open_out.as_admitted().is_none());
            assert_eq!(
                after_open_out.reason().expect("reason").code(),
                "OPEN_DISJOINTNESS_OBLIGATIONS"
            );

            req.disjointness_evidence = &both_ev;
            let both_discharged_out = admit_operation(&req, &disjoint_env.verifier);
            assert_eq!(
                both_discharged_out.status(),
                CoverageDecisionStatus::Established
            );
            assert!(both_discharged_out.as_admitted().is_some());
        }

        /// Oracle: CR-22 — repeated identical admitted requests for the SAME `OperationKind`
        /// legitimately share their deterministic token binding digest, while sharing a digest
        /// across DISTINCT operations or omitting a token on an `Established` badge returns `false`.
        #[test]
        fn cr22_repeated_identical_operation_matrix_allows_same_op_token_and_rejects_cross_op() {
            let env = F08Env::new();
            let auth = full_authorization(DiagnosticDisclosurePolicy::FullInternal);
            let s1 = subject_for_cut(CUT1_DIGEST);
            let silver_rows =
                build_segment_rows(env.fixture["silverOnlyFixture"]["rows"].as_array().unwrap());
            let b1 = make_manifest_bundle(
                &s1,
                &env.trust_digest,
                day_interval_domain("2026-01-03"),
                false,
                &silver_rows,
            );
            let v_q1 = OperationFootprintVariant::ValueQuery {
                subject: s1.clone(),
                requested_observations: vec![ObservationKind::Values],
            };
            let v_q2 = OperationFootprintVariant::ValueQuery {
                subject: s1,
                requested_observations: vec![ObservationKind::Values],
            };
            let reqs = vec![
                env.op_request(&v_q1, b1.as_single(None), &auth),
                env.op_request(&v_q2, b1.as_single(None), &auth),
            ];
            let wb = evaluate_workbench_operation_matrix(&reqs, &env.verifier);
            assert_eq!(wb.view.badges.len(), 2);
            assert_eq!(
                wb.view.badges[0].token_binding_digest,
                wb.view.badges[1].token_binding_digest
            );
            wb.matrix
                .verify_distinct_admitted_tokens()
                .expect("same-operation repeated token is valid in matrix");
            assert!(
                wb.view.has_distinct_admitted_tokens(),
                "CR-22: repeated identical Query requests must pass has_distinct_admitted_tokens"
            );

            // Cross-operation token sharing must still return false.
            let mut cross_op = wb.view.clone();
            cross_op.badges[1].operation = OperationKind::Why;
            assert!(!cross_op.has_distinct_admitted_tokens());

            // Missing token digest on an Established badge must still return false.
            let mut missing_tok = wb.view;
            missing_tok.badges[0].token_binding_digest = None;
            assert!(!missing_tok.has_distinct_admitted_tokens());
        }
    }
}
