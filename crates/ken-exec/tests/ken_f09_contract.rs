//! Contract tests for `F09` — Admit a values-only exact sufficient-statistics plan (`EF05`).
//!
//! Structured into `ken_f09_contract::golden` and `ken_f09_contract::boundary` so
//! `cargo test --test ken_f09_contract`, `cargo test ken_f09_contract::golden`, and
//! `cargo test ken_f09_contract::boundary` execute the exact acceptance probes for
//! `flyingrobots/ken#91`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f09_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_canon::{ExactInt, ExactRational, domain_digest_hex};
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageRejectionKind, CoverageSolverConfig, CutBoundSegmentStore,
        ProofBudget, solve_coverage,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageDecisionStatus,
        CoverageManifest, CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind,
        EvidenceLimits, EvidenceSubject, FieldEquality, FieldInterval, OBSERVED_VALUES_DOMAIN,
        ObservationKind, OperationKind, OrderSemantics, PlanStrategy, PopulationDomain,
        SegmentDescriptor, TemporalAxis, TypedFieldRef, WitnessCheckResult, manifest_digest_hex,
        observed_values_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::{FootprintLimits, FootprintRequest};
    use ken_compiler::sufficient_stats::{
        CohortDisjointness, CohortGroupStats, CohortMeasureStat, ExactPartialSum,
        SUFFICIENT_STATS_ALT_ID, SUFFICIENT_STATS_COHORT_DOMAIN, SUFFICIENT_STATS_REWRITE_RULE_ID,
        SufficientStatsCohort, SufficientStatsRefusal, SufficientStatsRewriteOutcome,
        SufficientStatsRewritePolicy, analyze_sufficient_stats_rewrite,
        canonical_sufficient_stats_cohort_digest_hex, derive_query_output_schema,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
        TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AudienceGrant, CheckedAdmissionOutcome, CheckedAdmissionRequest, CheckedAuthorization,
        CheckedExecutionContext, CheckedRefusalReason, DEFAULT_EXECUTION_PROFILE,
        DiagnosticDisclosurePolicy, Expr, FieldMeta, GroupKey, Layer, MeasureLaw, QueryIr,
        QueryNode, RelationMeta, SemanticType, TemporalRole, admit_checked_query_with_rewrite,
        parse_sql_to_ir, parse_sql_to_ir_with_profile,
    };
    use ken_exec::{
        CHECKED_SUFFICIENT_STATS_RECEIPT_DOMAIN, CHECKED_SUFFICIENT_STATS_RECEIPT_VERSION,
        CheckedDispatchContracts, CheckedDispatchRequest, CheckedExecError,
        CheckedSufficientStatsDispatchRequest, CheckedSufficientStatsReceipt,
        CheckedSufficientStatsResult, CutBoundSufficientStatsStore, ExecContext, ExecError,
        ExecutionMetadata, InMemoryCutProvider, ObservationEquivalenceClaim, Row, ScanSpyProvider,
        SufficientStatsExecBudget, SufficientStatsProvider, SufficientStatsSpyProvider, Value,
        build_observed_values, canonical_result_digest_hex, compare_observed_values,
        compare_receipts_values_and_derivation, compare_rows_values_and_derivation,
        execute_checked, execute_checked_sufficient_stats, execute_query,
        verify_checked_sufficient_stats_receipt,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID,
        NumericProfile, profile_digest_hex,
    };
    use serde_json::Value as JsonValue;

    const CUT_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const ALT_CUT_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const BASE_CATALOG_DIGEST: &str =
        "3333333333333333333333333333333333333333333333333333333333333333";
    const COMPANION_CATALOG_DIGEST: &str =
        "4444444444444444444444444444444444444444444444444444444444444444";
    const ADMISSION_POLICY_DIGEST: &str =
        "6666666666666666666666666666666666666666666666666666666666666666";

    const PROVIDER_KIND: &str = "parley-vous";
    const NAMESPACE: &str = "flyingrobots/ken";
    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const ISSUER_ID: &str = "ken.trusted-attester/v1";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const AUDIENCE_INTERNAL: &str = "audience:internal-analytics";
    const POPULATION_SCOPE: &str = "relation=ab_trials;layer=silver";
    const ACTIVE_KEY_ID: &str = "key-f09-active-2026";
    const ACTIVE_SECRET_HEX: &str =
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

    struct Harness {
        catalog: BTreeMap<String, RelationMeta>,
        field_types: BTreeMap<(String, String), SemanticType>,
        pair: PinnedCatalogPair,
        subject: EvidenceSubject,
        trust_snapshot: TrustSnapshot,
        trust_digest: String,
        verifier: OfflineTrustVerifier,
        row_store: CutBoundSegmentStore,
        solver_config: CoverageSolverConfig,
        auth: CheckedAuthorization,
    }

    impl Harness {
        fn exact(permitted: BTreeSet<ObservationKind>) -> Self {
            Self::for_profile(NumericProfile::ExactV1, permitted)
        }

        fn for_profile(profile: NumericProfile, permitted: BTreeSet<ObservationKind>) -> Self {
            let (trust_snapshot, trust_digest, verifier) = build_trust_and_verifier();
            let solver_config = CoverageSolverConfig {
                admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
                trust_profile_digest: trust_digest.clone(),
                proof_budget: ProofBudget::DEFAULT,
                evidence_limits: EvidenceLimits::DEFAULT,
            };
            Self {
                catalog: trials_catalog(),
                field_types: trials_field_types(),
                pair: catalog_pair(),
                subject: subject_for_profile(profile, CUT_DIGEST),
                trust_snapshot,
                trust_digest,
                verifier,
                row_store: CutBoundSegmentStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap(),
                solver_config,
                auth: authorization(permitted),
            }
        }

        fn admit(
            &self,
            ir: &QueryIr,
            observations: &[ObservationKind],
            segments: Vec<(SegmentDescriptor, String)>,
            policy: SufficientStatsRewritePolicy,
        ) -> CheckedAdmissionOutcome {
            let (manifest, claim_inputs) =
                build_manifest_and_claims(&self.subject, segments, &self.trust_digest);
            let req = CheckedAdmissionRequest {
                ir,
                operation: OperationKind::Query,
                requested_observations: observations,
                subject: &self.subject,
                catalog: &self.catalog,
                catalog_pair: &self.pair,
                field_types: &self.field_types,
                manifest: &manifest,
                claim_inputs: &claim_inputs,
                trust_snapshot: &self.trust_snapshot,
                authorization: &self.auth,
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).unwrap(),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &BTreeSet::new(),
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &self.solver_config,
            };
            admit_checked_query_with_rewrite(&req, policy, &self.verifier, &self.row_store)
        }

        fn contracts(&self) -> CheckedDispatchContracts<'_> {
            CheckedDispatchContracts {
                provider_kind: PROVIDER_KIND,
                namespace: NAMESPACE,
                active_cut_digest: CUT_DIGEST,
                resolver_version: RESOLVER_VERSION,
                catalog_pair: &self.pair,
                trust_snapshot_digest: &self.trust_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                authorization: &self.auth,
                dispatch_time: UtcTimestamp::parse(DISPATCH_TIME).unwrap(),
            }
        }

        fn exec_cohorts(
            &self,
            checked: &CheckedExecutionContext,
            ir: &QueryIr,
            provider: &dyn SufficientStatsProvider,
        ) -> Result<CheckedSufficientStatsResult, CheckedExecError> {
            let exec_ctx = ExecContext::with_scopes(["ab_trials"]);
            let contracts = self.contracts();
            execute_checked_sufficient_stats(
                &CheckedSufficientStatsDispatchRequest {
                    checked,
                    ir,
                    contracts: &contracts,
                    exec_ctx: &exec_ctx,
                    budget: SufficientStatsExecBudget::default(),
                    metadata: default_metadata(),
                },
                provider,
            )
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

    fn load_f09_fixture() -> JsonValue {
        let path = repo_root().join("fixtures/evidence/ef05_sufficient_statistics_cases.json");
        let raw = fs::read_to_string(&path).expect("read ef05_sufficient_statistics_cases.json");
        serde_json::from_str(&raw).expect("parse ef05_sufficient_statistics_cases.json")
    }

    fn field_meta(
        id: &str,
        qk: &str,
        unit: &str,
        temporal_role: Option<TemporalRole>,
        law: MeasureLaw,
        additive_across: &[&str],
    ) -> (String, FieldMeta) {
        (
            id.to_owned(),
            FieldMeta {
                field_id: id.to_owned(),
                quantity_kind: qk.to_owned(),
                unit: unit.to_owned(),
                currency: None,
                temporal_role,
                law,
                additive_across: additive_across.iter().copied().map(str::to_owned).collect(),
            },
        )
    }

    fn trials_catalog() -> BTreeMap<String, RelationMeta> {
        let fields = BTreeMap::from([
            field_meta(
                "cohort",
                "CohortId",
                "id",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
            field_meta(
                "trial_id",
                "TrialId",
                "id",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
            field_meta(
                "grp",
                "GroupBucket",
                "id",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
            field_meta(
                "day",
                "CalendarDay",
                "day",
                Some(TemporalRole::EventTime),
                MeasureLaw::NonAdditive,
                &[],
            ),
            field_meta(
                "success",
                "SuccessCount",
                "count",
                None,
                MeasureLaw::Sum,
                &["cohort", "trial_id", "grp", "day"],
            ),
            field_meta(
                "finalized_rate",
                "SuccessRate",
                "ratio",
                None,
                MeasureLaw::Ratio,
                &[],
            ),
            field_meta(
                "unique_subjects",
                "UniqueSubjectCount",
                "count",
                None,
                MeasureLaw::NonAdditive,
                &[],
            ),
        ]);
        BTreeMap::from([(
            "ab_trials".to_owned(),
            RelationMeta {
                name: "ab_trials".to_owned(),
                grain: vec!["cohort".to_owned(), "trial_id".to_owned()],
                fields,
            },
        )])
    }

    fn trials_field_types() -> BTreeMap<(String, String), SemanticType> {
        BTreeMap::from([
            (
                ("ab_trials".to_owned(), "cohort".to_owned()),
                SemanticType::String,
            ),
            (
                ("ab_trials".to_owned(), "trial_id".to_owned()),
                SemanticType::String,
            ),
            (
                ("ab_trials".to_owned(), "grp".to_owned()),
                SemanticType::String,
            ),
            (
                ("ab_trials".to_owned(), "day".to_owned()),
                SemanticType::String,
            ),
            (
                ("ab_trials".to_owned(), "success".to_owned()),
                SemanticType::ExactInt,
            ),
            (
                ("ab_trials".to_owned(), "finalized_rate".to_owned()),
                SemanticType::ExactRational,
            ),
            (
                ("ab_trials".to_owned(), "unique_subjects".to_owned()),
                SemanticType::ExactInt,
            ),
        ])
    }

    fn trials_typed_fields() -> Vec<TypedFieldRef> {
        vec![
            TypedFieldRef {
                field_id: "cohort".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("id".to_owned()),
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
                field_id: "grp".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("id".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "success".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "trial_id".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("id".to_owned()),
                currency: None,
                temporal_role: None,
            },
        ]
    }

    fn catalog_pair() -> PinnedCatalogPair {
        PinnedCatalogPair::new(BASE_CATALOG_DIGEST, COMPANION_CATALOG_DIGEST).expect("catalog pair")
    }

    fn subject_for_profile(profile: NumericProfile, cut_digest: &str) -> EvidenceSubject {
        let pair = catalog_pair();
        let scope = ScopeBinding::new(AUDIENCE_INTERNAL, POPULATION_SCOPE).expect("scope");
        EvidenceSubject {
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            native_cut_digest: cut_digest.to_owned(),
            resolver_version: RESOLVER_VERSION.to_owned(),
            catalog_digest: pair.base_catalog_digest().to_owned(),
            evidence_catalog_digest: Some(pair.evidence_catalog_digest().to_owned()),
            numeric_profile_id: profile.id().to_owned(),
            numeric_profile_digest: profile_digest_hex(profile).expect("profile digest"),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        }
    }

    fn authorization(permitted: BTreeSet<ObservationKind>) -> CheckedAuthorization {
        CheckedAuthorization {
            audience: AUDIENCE_INTERNAL.to_owned(),
            population_scope: POPULATION_SCOPE.to_owned(),
            grant: AudienceGrant::Entitled,
            authorized_relations: BTreeSet::from(["ab_trials".to_owned()]),
            permitted_observations: permitted,
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        }
    }

    fn build_trust_and_verifier() -> (TrustSnapshot, String, OfflineTrustVerifier) {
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
            allowed_layers: vec![Layer::Silver, Layer::Gold],
            allowed_relations: vec!["ab_trials".to_owned()],
            allowed_claim_kinds: vec![
                CompletenessKind::CompleteRange,
                CompletenessKind::CompleteRelation,
                CompletenessKind::CompleteKeySet,
                CompletenessKind::EmptyCompleteRange,
                CompletenessKind::SufficientStatistics,
            ],
            allowed_scope_digests: Vec::new(),
        };

        let mut snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "trust-f09-2026".to_owned(),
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
        let digest = trust_snapshot_digest_hex(&snapshot).expect("trust digest");
        snapshot.snapshot_digest = Some(digest.clone());
        (snapshot, digest, verifier)
    }

    fn sign_witness_for_segment(
        trust_snapshot_digest: &str,
        subject: &EvidenceSubject,
        seg: &SegmentDescriptor,
        content_digest: &str,
        idx: usize,
    ) -> (CoverageWitness, String, ClaimVerificationInput) {
        let mut witness = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: format!("wit-f09-{idx:03}"),
            subject: subject.clone(),
            layer: seg.layer,
            relation: seg.relation.clone(),
            claim_kind: seg.completeness_kind,
            domain: seg.domain.clone(),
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
            AUDIENCE_INTERNAL,
            ACTIVE_KEY_ID,
            KEN_HMAC_SHA256_ALG,
            ACTIVE_SECRET_HEX,
        )
        .expect("sign attestation");
        let input = ClaimVerificationInput {
            witness: witness.clone(),
            proof: WitnessProof::Attestation(att),
        };
        (witness, w_digest, input)
    }

    fn build_manifest_and_claims(
        subject: &EvidenceSubject,
        segments: Vec<(SegmentDescriptor, String)>,
        trust_snapshot_digest: &str,
    ) -> (CoverageManifest, BTreeMap<String, ClaimVerificationInput>) {
        let mut seg_descriptors = Vec::new();
        let mut claims = Vec::new();
        let mut inputs = BTreeMap::new();
        for (idx, (seg, content_digest)) in segments.into_iter().enumerate() {
            let claim_id = format!("claim-{idx:03}");
            let (_, w_digest, input) = sign_witness_for_segment(
                trust_snapshot_digest,
                subject,
                &seg,
                &content_digest,
                idx,
            );
            claims.push(CoverageClaim {
                claim_id: claim_id.clone(),
                segment_id: seg.segment_id.clone(),
                witness_digest: Some(w_digest),
                establishment_kind: EstablishmentKind::Attested,
            });
            inputs.insert(claim_id, input);
            seg_descriptors.push(seg);
        }
        let mut manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments: seg_descriptors,
            coverage_claims: claims,
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        manifest.manifest_digest = Some(manifest_digest_hex(&manifest).expect("manifest digest"));
        (manifest, inputs)
    }

    fn cohort_eq_domain(cohort_val: &str) -> PopulationDomain {
        PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "cohort".to_owned(),
                value: CanonicalValue::String(cohort_val.to_owned()),
            }],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: false,
        }
    }

    fn day_interval_domain(lo: &str, hi: &str) -> PopulationDomain {
        PopulationDomain {
            equalities: vec![],
            key_sets: vec![],
            intervals: vec![FieldInterval {
                field_id: "day".to_owned(),
                lower_inclusive: Some(CanonicalValue::String(lo.to_owned())),
                upper_exclusive: Some(CanonicalValue::String(hi.to_owned())),
            }],
            null_constraints: vec![],
            temporal_role: Some(TemporalRole::EventTime),
            unrestricted: false,
        }
    }

    fn unrestricted_domain() -> PopulationDomain {
        PopulationDomain {
            equalities: vec![],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: true,
        }
    }

    fn make_segment(
        segment_id: &str,
        domain: PopulationDomain,
        temporal_axis: Option<TemporalAxis>,
        kind: CompletenessKind,
        digest: &str,
        byte_length: u64,
    ) -> (SegmentDescriptor, String) {
        (
            SegmentDescriptor {
                segment_id: segment_id.to_owned(),
                layer: Layer::Silver,
                relation: "ab_trials".to_owned(),
                grain: vec!["cohort".to_owned(), "trial_id".to_owned()],
                fields: trials_typed_fields(),
                domain,
                temporal_axis,
                completeness_kind: kind,
                content_ref: ContentRef::Local {
                    content_digest: digest.to_owned(),
                    byte_length,
                },
            },
            digest.to_owned(),
        )
    }

    fn register_cohort_seg(
        store: &mut CutBoundSufficientStatsStore,
        cohort: SufficientStatsCohort,
    ) -> (SegmentDescriptor, String) {
        let seg_id = cohort.segment_id.clone();
        let domain = cohort.domain.clone();
        let (digest, byte_len) = store.register_cohort(cohort).expect("register cohort");
        make_segment(
            &seg_id,
            domain,
            None,
            CompletenessKind::SufficientStatistics,
            &digest,
            byte_len,
        )
    }

    fn make_ungrouped_cohort(
        segment_id: &str,
        domain: PopulationDomain,
        partial_sum: Option<&str>,
        non_null_count: Option<&str>,
        row_count: &str,
        cohort_evidence_ref: &str,
    ) -> SufficientStatsCohort {
        let stat = CohortMeasureStat::ExactSumAndCount {
            partial_sum: partial_sum.map(|s| ExactPartialSum::ExactInt {
                value: ExactInt::parse(s).expect("exact int"),
            }),
            non_null_count: non_null_count.map(|s| ExactInt::parse(s).expect("count")),
            unit: "count".to_owned(),
            currency: None,
        };
        SufficientStatsCohort {
            format: SUFFICIENT_STATS_COHORT_DOMAIN.to_owned(),
            segment_id: segment_id.to_owned(),
            relation: "ab_trials".to_owned(),
            layer: Layer::Silver,
            domain,
            disjointness: CohortDisjointness::ProvenDisjointDomain,
            groups: vec![CohortGroupStats {
                group_keys: BTreeMap::new(),
                row_count: ExactInt::parse(row_count).expect("row count"),
                field_stats: BTreeMap::from([("success".to_owned(), stat)]),
            }],
            cohort_evidence_refs: vec![cohort_evidence_ref.to_owned()],
        }
    }

    fn make_group_stat(
        grp: &str,
        row_count: &str,
        partial_sum: Option<&str>,
        non_null_count: &str,
    ) -> CohortGroupStats {
        CohortGroupStats {
            group_keys: BTreeMap::from([(
                "grp".to_owned(),
                CanonicalValue::String(grp.to_owned()),
            )]),
            row_count: ExactInt::parse(row_count).unwrap(),
            field_stats: BTreeMap::from([(
                "success".to_owned(),
                CohortMeasureStat::ExactSumAndCount {
                    partial_sum: partial_sum.map(|s| ExactPartialSum::ExactInt {
                        value: ExactInt::parse(s).unwrap(),
                    }),
                    non_null_count: Some(ExactInt::parse(non_null_count).unwrap()),
                    unit: "count".to_owned(),
                    currency: None,
                },
            )]),
        }
    }

    fn fixture_raw_rows(fixture: &JsonValue, evidence_prefix: Option<&str>) -> Vec<Row> {
        let tracker = ExactTracker::new(ExactBudget::default());
        let mut rows = Vec::new();
        for cohort in fixture["golden"]["cohorts"].as_array().expect("cohorts") {
            for r in cohort["rawRows"].as_array().expect("rawRows") {
                let mut fields = BTreeMap::new();
                fields.insert(
                    "cohort".to_owned(),
                    Value::String(r["cohort"].as_str().expect("cohort").to_owned()),
                );
                fields.insert(
                    "trial_id".to_owned(),
                    Value::String(r["trial_id"].as_str().expect("trial_id").to_owned()),
                );
                fields.insert(
                    "success".to_owned(),
                    Value::ExactInt(
                        ExactBigInt::from_i128(
                            i128::from(r["success"].as_i64().expect("success")),
                            &tracker,
                        )
                        .expect("int"),
                    ),
                );
                let ev = match evidence_prefix {
                    Some(pfx) => format!("{pfx}-{}", r["evidenceRef"].as_str().expect("ev")),
                    None => r["evidenceRef"].as_str().expect("ev").to_owned(),
                };
                rows.push(Row::with_evidence(fields, vec![ev]));
            }
        }
        rows
    }

    fn run_direct_rows(ir: &QueryIr, query_ir_digest: &str, rows: Vec<Row>) -> Vec<Row> {
        let mut provider = InMemoryCutProvider::new();
        provider.insert(CUT_DIGEST, "ab_trials", rows);
        let plan = ken_compiler::AdmittedPlan {
            query_ir_digest: query_ir_digest.to_owned(),
            cut_digest: CUT_DIGEST.to_owned(),
            catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
            obligations: vec![],
        };
        let exec_ctx = ExecContext::with_scopes(["ab_trials"]);
        execute_query(&plan, ir, &provider, &exec_ctx).expect("direct exec")
    }

    fn default_metadata() -> ExecutionMetadata {
        ExecutionMetadata {
            invocation_id: "inv-f09-test".to_owned(),
            physical_plan_id: "phys-f09".to_owned(),
            elapsed_ms: 1,
            cache_hit: false,
        }
    }

    mod golden {
        use super::*;

        #[test]
        fn ef05_rewrite_emits_sufficient_stats_alternative_ahead_of_full_scan_fallback() {
            // Oracle: ADR 0001 / RFC 10 §4 — named rewrite prepends SufficientStatistics while
            // always retaining the complete-scan fallback alternative.
            let fixture = load_f09_fixture();
            let ir = parse_sql_to_ir(fixture["golden"]["sql"].as_str().unwrap()).unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));

            let mut fp_req =
                FootprintRequest::query(&h.subject, &h.catalog, vec![ObservationKind::Values]);
            fp_req.field_types.clone_from(&h.field_types);
            let rewrite = analyze_sufficient_stats_rewrite(
                &ir,
                &fp_req,
                &DomainBudget::DEFAULT,
                SufficientStatsRewritePolicy::Enabled,
            )
            .unwrap();
            assert!(matches!(
                rewrite.rewrite,
                SufficientStatsRewriteOutcome::Eligible(_)
            ));
            assert_eq!(
                rewrite.footprint.alternatives[0].alternative_id,
                SUFFICIENT_STATS_ALT_ID
            );
            assert_eq!(
                rewrite.footprint.alternatives[0].strategy,
                PlanStrategy::SufficientStatistics
            );
            assert!(
                rewrite
                    .footprint
                    .alternatives
                    .iter()
                    .any(|a| a.strategy == PlanStrategy::FullScan)
            );
        }

        #[test]
        fn ef05_disjoint_cohorts_one_two_and_nine_ten_yield_exact_five_sixths_matching_row_eval() {
            // Oracle: RFC 10 §4 / EF05 — cohorts (1,2) and (9,10) combine to 10/12 = 5/6 (not 7/10),
            // matching direct row evaluation on ken.observed-values/v1 while v1 digests stay distinct.
            let fixture = load_f09_fixture();
            let ir = parse_sql_to_ir(fixture["golden"]["sql"].as_str().unwrap()).unwrap();
            let h = Harness::exact(BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
            ]));

            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let segs = vec![
                register_cohort_seg(
                    &mut store,
                    make_ungrouped_cohort(
                        "seg-cohort-1",
                        cohort_eq_domain("c1"),
                        Some("1"),
                        Some("2"),
                        "2",
                        "ev-cohort-summary-1",
                    ),
                ),
                register_cohort_seg(
                    &mut store,
                    make_ungrouped_cohort(
                        "seg-cohort-2",
                        cohort_eq_domain("c2"),
                        Some("9"),
                        Some("10"),
                        "10",
                        "ev-cohort-summary-2",
                    ),
                ),
            ];
            let checked = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .expect("disjoint cohorts must admit");
            assert_eq!(
                checked.selected_strategy(),
                PlanStrategy::SufficientStatistics
            );

            let spy = SufficientStatsSpyProvider::new(&store);
            let res = h.exec_cohorts(&checked, &ir, &spy).expect("cohort exec");
            assert_eq!(spy.fetch_count(), 2);
            assert_eq!(
                res.receipt.version,
                CHECKED_SUFFICIENT_STATS_RECEIPT_VERSION
            );
            assert_eq!(
                res.receipt.rewrite_rule_id,
                SUFFICIENT_STATS_REWRITE_RULE_ID
            );
            assert!(res.receipt.values_only_claim);
            verify_checked_sufficient_stats_receipt(&res.receipt, &res.rows, &res.observed_values)
                .expect("verify receipt");

            let Value::ExactRational(ref avg) = res.rows[0].fields["avg_success"] else {
                panic!("expected ExactRational avg_success");
            };
            assert_eq!(format!("{}/{}", avg.num_string(), avg.den_string()), "5/6");
            assert_ne!(format!("{}/{}", avg.num_string(), avg.den_string()), "7/10");

            let direct_rows = run_direct_rows(
                &ir,
                checked.query_ir_digest(),
                fixture_raw_rows(&fixture, None),
            );
            let schema = derive_query_output_schema(&ir, &h.catalog, &h.field_types).unwrap();
            let direct_obs = build_observed_values(
                &direct_rows,
                &schema,
                OrderSemantics::UnorderedBag,
                EXACT_PROFILE_ID,
                DEFAULT_EXECUTION_PROFILE,
            )
            .unwrap();
            assert_eq!(direct_obs.format, OBSERVED_VALUES_DOMAIN);

            let obs_cmp = compare_observed_values(&res.observed_values, &direct_obs).unwrap();
            assert!(obs_cmp.values_equal);
            assert_eq!(
                obs_cmp.left_observed_values_digest,
                observed_values_digest_hex(&direct_obs).unwrap()
            );

            let full_cmp = compare_rows_values_and_derivation(
                &res.rows,
                &direct_rows,
                &schema,
                OrderSemantics::UnorderedBag,
                EXACT_PROFILE_ID,
                DEFAULT_EXECUTION_PROFILE,
            )
            .unwrap();
            assert!(full_cmp.values_comparison.values_equal);
            assert!(!full_cmp.result_digests_equal);
            assert_eq!(
                full_cmp.claim_summary,
                ObservationEquivalenceClaim::ValuesOnlyEqualDistinctEvidence
            );
        }

        #[test]
        fn ef05_varying_evidence_refs_preserves_observed_values_while_separating_receipts() {
            // Oracle: EF05 / #91 known failure mode — equal values under distinct evidence refs
            // keep ken.observed-values/v1 identical while v1 result & receipt digests diverge.
            let fixture = load_f09_fixture();
            let ir = parse_sql_to_ir(fixture["golden"]["sql"].as_str().unwrap()).unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let ir_digest = ken_compiler::query_ir_digest_hex(&ir).unwrap();

            let direct_rows = run_direct_rows(&ir, &ir_digest, fixture_raw_rows(&fixture, None));
            let alt_rows =
                run_direct_rows(&ir, &ir_digest, fixture_raw_rows(&fixture, Some("repub")));
            let plan = ken_compiler::AdmittedPlan {
                query_ir_digest: ir_digest,
                cut_digest: CUT_DIGEST.to_owned(),
                catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                obligations: vec![],
            };
            let exec_ctx = ExecContext::with_scopes(["ab_trials"]);
            let r1 = ken_exec::emit_derivation_receipt(
                &plan,
                &ir,
                &exec_ctx,
                &direct_rows,
                default_metadata(),
            )
            .unwrap();
            let r2 = ken_exec::emit_derivation_receipt(
                &plan,
                &ir,
                &exec_ctx,
                &alt_rows,
                default_metadata(),
            )
            .unwrap();
            let schema = derive_query_output_schema(&ir, &h.catalog, &h.field_types).unwrap();
            let cmp = compare_receipts_values_and_derivation(
                &direct_rows,
                &r1,
                &alt_rows,
                &r2,
                &schema,
                OrderSemantics::UnorderedBag,
            )
            .unwrap();
            assert!(cmp.values_comparison.values_equal);
            assert!(!cmp.result_digests_equal);
            assert_eq!(cmp.derivation_receipts_equal, Some(false));
            assert_eq!(
                cmp.claim_summary,
                ObservationEquivalenceClaim::ValuesOnlyEqualDistinctEvidence
            );
        }

        #[test]
        fn ef05_preserves_empty_vs_all_null_groups_in_grouped_cohorts() {
            // Oracle: RFC 10 §4 — empty groups (row_count=0) are omitted while all-NULL groups
            // (row_count>0, non_null_count=0) are emitted with NULL AVG/SUM and positive COUNT(*).
            let sql = "SELECT grp, AVG(success) AS avg_s, SUM(success) AS sum_s, COUNT(success) AS cnt_s, COUNT(*) AS cnt_all FROM ab_trials WHERE cohort IN ('c1', 'c2') GROUP BY grp ORDER BY grp ASC";
            let ir = parse_sql_to_ir(sql).unwrap();
            let h = Harness::exact(BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowOrder,
            ]));

            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let c1 = SufficientStatsCohort {
                format: SUFFICIENT_STATS_COHORT_DOMAIN.to_owned(),
                segment_id: "seg-c1".to_owned(),
                relation: "ab_trials".to_owned(),
                layer: Layer::Silver,
                domain: cohort_eq_domain("c1"),
                disjointness: CohortDisjointness::ProvenDisjointDomain,
                groups: vec![
                    make_group_stat("empty_grp", "0", None, "0"),
                    make_group_stat("all_null_grp", "1", None, "0"),
                    make_group_stat("mixed_grp", "2", Some("2"), "1"),
                ],
                cohort_evidence_refs: vec!["ev-c1".to_owned()],
            };
            let c2 = SufficientStatsCohort {
                format: SUFFICIENT_STATS_COHORT_DOMAIN.to_owned(),
                segment_id: "seg-c2".to_owned(),
                relation: "ab_trials".to_owned(),
                layer: Layer::Silver,
                domain: cohort_eq_domain("c2"),
                disjointness: CohortDisjointness::ProvenDisjointDomain,
                groups: vec![
                    make_group_stat("all_null_grp", "1", None, "0"),
                    make_group_stat("mixed_grp", "2", Some("3"), "2"),
                ],
                cohort_evidence_refs: vec!["ev-c2".to_owned()],
            };
            let segs = vec![
                register_cohort_seg(&mut store, c1),
                register_cohort_seg(&mut store, c2),
            ];
            let checked = h
                .admit(
                    &ir,
                    &[ObservationKind::Values, ObservationKind::RowOrder],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            let res = h.exec_cohorts(&checked, &ir, &store).unwrap();

            let tracker = ExactTracker::new(ExactBudget::default());
            let mk_row = |cohort: &str, tid: &str, grp: &str, s: Option<i128>| {
                let mut f = BTreeMap::new();
                f.insert("cohort".to_owned(), Value::String(cohort.to_owned()));
                f.insert("trial_id".to_owned(), Value::String(tid.to_owned()));
                f.insert("grp".to_owned(), Value::String(grp.to_owned()));
                f.insert(
                    "success".to_owned(),
                    match s {
                        Some(v) => Value::ExactInt(ExactBigInt::from_i128(v, &tracker).unwrap()),
                        None => Value::Null,
                    },
                );
                Row::with_evidence(f, vec![format!("raw-{tid}")])
            };
            let direct_rows = run_direct_rows(
                &ir,
                checked.query_ir_digest(),
                vec![
                    mk_row("c1", "t1", "all_null_grp", None),
                    mk_row("c2", "t2", "all_null_grp", None),
                    mk_row("c1", "t3", "mixed_grp", Some(2)),
                    mk_row("c1", "t4", "mixed_grp", None),
                    mk_row("c2", "t5", "mixed_grp", Some(1)),
                    mk_row("c2", "t6", "mixed_grp", Some(2)),
                ],
            );

            assert_eq!(res.rows.len(), 2, "empty_grp must be omitted");
            assert_eq!(
                res.rows[0].fields["grp"],
                Value::String("all_null_grp".to_owned())
            );
            assert_eq!(res.rows[0].fields["avg_s"], Value::Null);
            let Value::ExactRational(ref r) = res.rows[1].fields["avg_s"] else {
                panic!("expected ExactRational");
            };
            assert_eq!(format!("{}/{}", r.num_string(), r.den_string()), "5/3");

            let schema = derive_query_output_schema(&ir, &h.catalog, &h.field_types).unwrap();
            let cmp = compare_rows_values_and_derivation(
                &res.rows,
                &direct_rows,
                &schema,
                OrderSemantics::Ordered,
                EXACT_PROFILE_ID,
                DEFAULT_EXECUTION_PROFILE,
            )
            .unwrap();
            assert!(cmp.values_comparison.values_equal);
        }

        #[test]
        fn ef05_disabling_rewrite_and_overlapping_cohorts_preserve_full_scan_fallback() {
            // Oracle: #91 Safe intermediate state & Risks — disabling the rewrite OR invalid
            // overlapping cohorts preserve admitted complete-scan fallback execution yielding 5/6.
            let fixture = load_f09_fixture();
            let ir = parse_sql_to_ir(fixture["golden"]["sql"].as_str().unwrap()).unwrap();
            let mut h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let (full_d, full_len) = h
                .row_store
                .register_segment_rows("seg-full-scan", vec![])
                .unwrap();

            // 1. Rewrite disabled -> admits FullScan and computes 5/6 via single provider scan.
            let full_seg = make_segment(
                "seg-full-scan",
                unrestricted_domain(),
                None,
                CompletenessKind::CompleteRelation,
                &full_d,
                full_len,
            );
            let checked = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    vec![full_seg.clone()],
                    SufficientStatsRewritePolicy::Disabled,
                )
                .into_admitted()
                .expect("disabled rewrite must admit full scan");
            assert_ne!(
                checked.selected_strategy(),
                PlanStrategy::SufficientStatistics
            );
            assert!(checked.sufficient_stats_plan().is_none());

            let mut mem = InMemoryCutProvider::new();
            mem.insert(CUT_DIGEST, "ab_trials", fixture_raw_rows(&fixture, None));
            let spy = ScanSpyProvider::new(mem);
            let contracts = h.contracts();
            let exec_ctx = ExecContext::with_scopes(["ab_trials"]);
            let res = execute_checked(
                &CheckedDispatchRequest::with_default_budget(
                    &checked,
                    &ir,
                    &contracts,
                    &exec_ctx,
                    default_metadata(),
                ),
                &spy,
            )
            .unwrap();
            assert_eq!(spy.scan_count(), 1);
            let Value::ExactRational(ref avg) = res.rows[0].fields["avg_success"] else {
                panic!("expected ExactRational");
            };
            assert_eq!(format!("{}/{}", avg.num_string(), avg.den_string()), "5/6");

            // 2. Rewrite enabled with overlapping cohorts + verified full scan -> falls back cleanly.
            let dup_d = "e".repeat(64);
            let fallback_segs = vec![
                make_segment(
                    "seg-dup-a",
                    cohort_eq_domain("c1"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &dup_d,
                    64,
                ),
                make_segment(
                    "seg-dup-b",
                    cohort_eq_domain("c1"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &dup_d,
                    64,
                ),
                full_seg,
            ];
            let fallback_ctx = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    fallback_segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .expect("overlapping cohorts must fall back to verified full scan");
            assert_ne!(
                fallback_ctx.selected_strategy(),
                PlanStrategy::SufficientStatistics
            );
        }

        #[test]
        fn ef05_ungrouped_empty_and_all_null_cohorts_yield_null_avg_and_distinct_counts() {
            // Oracle: RFC 10 §4 — zero denominator gives NULL while COUNT(*) distinguishes
            // empty input (0) from all-NULL input (3).
            let sql = "SELECT AVG(success) AS avg_s, SUM(success) AS sum_s, COUNT(success) AS cnt_s, COUNT(*) AS cnt_all FROM ab_trials WHERE cohort IN ('c1', 'c2')";
            let ir = parse_sql_to_ir(sql).unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let tracker = ExactTracker::new(ExactBudget::default());

            let mut empty_store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let zero_digest = "f".repeat(64);
            let empty_segs = vec![
                make_segment(
                    "seg-c1",
                    cohort_eq_domain("c1"),
                    None,
                    CompletenessKind::EmptyCompleteRange,
                    &zero_digest,
                    0,
                ),
                register_cohort_seg(
                    &mut empty_store,
                    make_ungrouped_cohort(
                        "seg-c2",
                        cohort_eq_domain("c2"),
                        None,
                        Some("0"),
                        "0",
                        "ev-0",
                    ),
                ),
            ];
            let empty_ctx = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    empty_segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            let empty_res = h.exec_cohorts(&empty_ctx, &ir, &empty_store).unwrap();
            assert_eq!(empty_res.rows[0].fields["avg_s"], Value::Null);
            assert_eq!(
                empty_res.rows[0].fields["cnt_all"],
                Value::ExactInt(ExactBigInt::from_i128(0, &tracker).unwrap())
            );

            let mut null_store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let null_segs = vec![
                register_cohort_seg(
                    &mut null_store,
                    make_ungrouped_cohort(
                        "seg-c1",
                        cohort_eq_domain("c1"),
                        None,
                        Some("0"),
                        "1",
                        "ev-n1",
                    ),
                ),
                register_cohort_seg(
                    &mut null_store,
                    make_ungrouped_cohort(
                        "seg-c2",
                        cohort_eq_domain("c2"),
                        None,
                        Some("0"),
                        "2",
                        "ev-n2",
                    ),
                ),
            ];
            let null_ctx = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    null_segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            let null_res = h.exec_cohorts(&null_ctx, &ir, &null_store).unwrap();
            assert_eq!(null_res.rows[0].fields["avg_s"], Value::Null);
            assert_eq!(
                null_res.rows[0].fields["cnt_all"],
                Value::ExactInt(ExactBigInt::from_i128(3, &tracker).unwrap())
            );

            let cmp =
                compare_observed_values(&empty_res.observed_values, &null_res.observed_values)
                    .unwrap();
            assert!(!cmp.values_equal);
            assert!(cmp.first_difference.is_some());
        }

        fn build_fuzz_trial(
            rng: &mut u64,
            trial: usize,
            grouped: bool,
            tracker: &ExactTracker,
        ) -> (
            Vec<Row>,
            CutBoundSufficientStatsStore,
            Vec<(SegmentDescriptor, String)>,
        ) {
            let mut next = || {
                *rng ^= *rng << 13;
                *rng ^= *rng >> 7;
                *rng ^= *rng << 17;
                *rng
            };
            let row_target = match trial {
                0 | 1 => 0,
                2 | 3 => 6,
                _ => usize::try_from(next() % 18).unwrap(),
            };
            let mut raw_rows = Vec::new();
            let mut cohort_groups: [BTreeMap<String, (i128, i128, i128)>; 3] =
                [BTreeMap::new(), BTreeMap::new(), BTreeMap::new()];
            for r_idx in 0..row_target {
                let c_idx = usize::try_from(next() % 3).unwrap();
                let grp_name = if grouped {
                    format!("g{}", next() % 4)
                } else {
                    String::new()
                };
                let is_null = trial == 2 || trial == 3 || (next() % 4 == 0);
                let val_opt: Option<i128> = if is_null {
                    None
                } else {
                    Some(match next() % 6 {
                        0 => 0,
                        1 => 1,
                        2 => -7,
                        3 => 42,
                        4 => 9_007_199_254_740_993,
                        _ => -9_007_199_254_740_995,
                    })
                };
                let mut f = BTreeMap::new();
                f.insert("cohort".to_owned(), Value::String(format!("c{c_idx}")));
                f.insert("trial_id".to_owned(), Value::String(format!("t{r_idx}")));
                f.insert("grp".to_owned(), Value::String(grp_name.clone()));
                f.insert(
                    "success".to_owned(),
                    match val_opt {
                        Some(v) => Value::ExactInt(ExactBigInt::from_i128(v, tracker).unwrap()),
                        None => Value::Null,
                    },
                );
                raw_rows.push(Row::with_evidence(f, vec![format!("ev-t{trial}-r{r_idx}")]));
                let entry = cohort_groups[c_idx].entry(grp_name).or_insert((0, 0, 0));
                entry.0 += 1;
                if let Some(v) = val_opt {
                    entry.1 += 1;
                    entry.2 += v;
                }
            }
            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let mut segs = Vec::new();
            for (c_idx, grp_map) in cohort_groups.iter().enumerate() {
                let mut groups_vec = Vec::new();
                if grouped && c_idx == 0 {
                    groups_vec.push(make_group_stat("phantom_empty", "0", None, "0"));
                }
                for (g_name, &(rc, nnc, psum)) in grp_map {
                    let gkeys = if grouped {
                        BTreeMap::from([("grp".to_owned(), CanonicalValue::String(g_name.clone()))])
                    } else {
                        BTreeMap::new()
                    };
                    let stat = CohortMeasureStat::ExactSumAndCount {
                        partial_sum: if nnc > 0 {
                            Some(ExactPartialSum::ExactInt {
                                value: ExactInt::parse(&psum.to_string()).unwrap(),
                            })
                        } else {
                            None
                        },
                        non_null_count: Some(ExactInt::parse(&nnc.to_string()).unwrap()),
                        unit: "count".to_owned(),
                        currency: None,
                    };
                    groups_vec.push(CohortGroupStats {
                        group_keys: gkeys,
                        row_count: ExactInt::parse(&rc.to_string()).unwrap(),
                        field_stats: BTreeMap::from([("success".to_owned(), stat)]),
                    });
                }
                let cohort = SufficientStatsCohort {
                    format: SUFFICIENT_STATS_COHORT_DOMAIN.to_owned(),
                    segment_id: format!("seg-c{c_idx}"),
                    relation: "ab_trials".to_owned(),
                    layer: Layer::Silver,
                    domain: cohort_eq_domain(&format!("c{c_idx}")),
                    disjointness: CohortDisjointness::ProvenDisjointDomain,
                    groups: groups_vec,
                    cohort_evidence_refs: vec![format!("ev-cohort-c{c_idx}")],
                };
                segs.push(register_cohort_seg(&mut store, cohort));
            }
            (raw_rows, store, segs)
        }

        #[test]
        fn ef05_fuzz_partitioned_exact_bags_with_nulls_empty_groups_and_repeated_rows_match_direct_exec()
         {
            // Oracle: #91 Test plan (Fuzz & stress) — partition finite exact bags with nulls,
            // empty groups, and repeated rows across deterministic seeded trials.
            let seed: u64 = 0x5EED_F090_EF05_2026;
            let mut rng = seed;
            let h = Harness::exact(BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowOrder,
            ]));
            let tracker = ExactTracker::new(ExactBudget::default());

            let grouped_ir = parse_sql_to_ir("SELECT grp, AVG(success) AS avg_s, SUM(success) AS sum_s, COUNT(success) AS cnt_s, COUNT(*) AS cnt_all FROM ab_trials WHERE cohort IN ('c0', 'c1', 'c2') GROUP BY grp ORDER BY grp ASC").unwrap();
            let ungrouped_ir = parse_sql_to_ir("SELECT AVG(success) AS avg_s, SUM(success) AS sum_s, COUNT(success) AS cnt_s, COUNT(*) AS cnt_all FROM ab_trials WHERE cohort IN ('c0', 'c1', 'c2')").unwrap();
            let grouped_schema =
                derive_query_output_schema(&grouped_ir, &h.catalog, &h.field_types).unwrap();
            let ungrouped_schema =
                derive_query_output_schema(&ungrouped_ir, &h.catalog, &h.field_types).unwrap();

            let (mut non_empty, mut empty_bags, mut all_null) = (0usize, 0usize, 0usize);
            for trial in 0..40usize {
                let grouped = trial % 2 == 0;
                let ir = if grouped { &grouped_ir } else { &ungrouped_ir };
                let schema = if grouped {
                    &grouped_schema
                } else {
                    &ungrouped_schema
                };
                let (raw_rows, store, segs) = build_fuzz_trial(&mut rng, trial, grouped, &tracker);
                if raw_rows.is_empty() {
                    empty_bags += 1;
                } else if trial == 2 || trial == 3 {
                    all_null += 1;
                } else {
                    non_empty += 1;
                }
                let checked = h
                    .admit(
                        ir,
                        &[ObservationKind::Values],
                        segs,
                        SufficientStatsRewritePolicy::Enabled,
                    )
                    .into_admitted()
                    .unwrap_or_else(|| panic!("seed={seed:#x} trial={trial}: must admit"));
                let cohort_res = h
                    .exec_cohorts(&checked, ir, &store)
                    .unwrap_or_else(|e| panic!("seed={seed:#x} trial={trial}: {e}"));
                let direct_rows = run_direct_rows(ir, checked.query_ir_digest(), raw_rows);
                let order_sem = if grouped {
                    OrderSemantics::Ordered
                } else {
                    OrderSemantics::UnorderedBag
                };
                let cmp = compare_rows_values_and_derivation(
                    &cohort_res.rows,
                    &direct_rows,
                    schema,
                    order_sem,
                    EXACT_PROFILE_ID,
                    DEFAULT_EXECUTION_PROFILE,
                )
                .unwrap();
                assert!(
                    cmp.values_comparison.values_equal,
                    "seed={seed:#x} trial={trial} grouped={grouped}: mismatch {:?}",
                    cmp.values_comparison.first_difference
                );
            }
            assert!(non_empty > 0 && empty_bags >= 2 && all_null >= 2);
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn ef05_refuses_finalized_means_at_rewrite_and_execution_boundaries() {
            // Oracle: RFC 10 §4 / EF05 — finalized rates/means cannot use the shortcut (rejects 7/10).
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));

            let ratio_ir = parse_sql_to_ir(
                "SELECT AVG(finalized_rate) AS bad_avg FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let mut fp_req =
                FootprintRequest::query(&h.subject, &h.catalog, vec![ObservationKind::Values]);
            fp_req.field_types.clone_from(&h.field_types);
            let analysis = analyze_sufficient_stats_rewrite(
                &ratio_ir,
                &fp_req,
                &DomainBudget::DEFAULT,
                SufficientStatsRewritePolicy::Enabled,
            )
            .unwrap();
            assert!(matches!(
                analysis.rewrite,
                SufficientStatsRewriteOutcome::Refused(
                    SufficientStatsRefusal::FinalizedRateOrMeanMeasure { .. }
                )
            ));

            let sql =
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')";
            let ir = parse_sql_to_ir(sql).unwrap();
            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let finalized_cohort =
                |seg_id: &str, ck: &str, rc: &str, num: i128, den: i128| SufficientStatsCohort {
                    format: SUFFICIENT_STATS_COHORT_DOMAIN.to_owned(),
                    segment_id: seg_id.to_owned(),
                    relation: "ab_trials".to_owned(),
                    layer: Layer::Silver,
                    domain: cohort_eq_domain(ck),
                    disjointness: CohortDisjointness::ProvenDisjointDomain,
                    groups: vec![CohortGroupStats {
                        group_keys: BTreeMap::new(),
                        row_count: ExactInt::parse(rc).unwrap(),
                        field_stats: BTreeMap::from([(
                            "success".to_owned(),
                            CohortMeasureStat::FinalizedMeanOnly {
                                mean: CanonicalValue::ExactRational(
                                    ExactRational::from_i128(num, den).unwrap(),
                                ),
                                unit: "count".to_owned(),
                                currency: None,
                            },
                        )]),
                    }],
                    cohort_evidence_refs: vec![],
                };
            let segs = vec![
                register_cohort_seg(&mut store, finalized_cohort("seg-c1", "c1", "2", 1, 2)),
                register_cohort_seg(&mut store, finalized_cohort("seg-c2", "c2", "10", 9, 10)),
            ];
            let checked = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            let err = h
                .exec_cohorts(&checked, &ir, &store)
                .expect_err("FinalizedMeanOnly cohort MUST fail closed");
            assert!(matches!(err, CheckedExecError::RuntimeDivergence { .. }));
        }

        #[test]
        fn ef05_refuses_missing_denominator_on_one_cohort() {
            // Oracle: #91 Test plan (Edges — remove one denominator).
            let ir = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let segs = vec![
                register_cohort_seg(
                    &mut store,
                    make_ungrouped_cohort(
                        "seg-c1",
                        cohort_eq_domain("c1"),
                        Some("1"),
                        Some("2"),
                        "2",
                        "ev-1",
                    ),
                ),
                register_cohort_seg(
                    &mut store,
                    make_ungrouped_cohort(
                        "seg-c2",
                        cohort_eq_domain("c2"),
                        Some("9"),
                        None,
                        "10",
                        "ev-2",
                    ),
                ),
            ];
            let checked = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            let err = h
                .exec_cohorts(&checked, &ir, &store)
                .expect_err("missing denominator MUST fail closed");
            assert!(matches!(err, CheckedExecError::RuntimeDivergence { .. }));
        }

        #[test]
        fn ef05_refuses_duplicate_population_and_partial_overlap_cohorts() {
            // Oracle: RFC 10 §4 / #91 — duplicate population and partial overlap cannot be combined.
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let d = "a".repeat(64);

            let ir_in = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let dup_segs = vec![
                make_segment(
                    "seg-c1-a",
                    cohort_eq_domain("c1"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
                make_segment(
                    "seg-c1-b",
                    cohort_eq_domain("c1"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
                make_segment(
                    "seg-c2",
                    cohort_eq_domain("c2"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
            ];
            let dup_outcome = h.admit(
                &ir_in,
                &[ObservationKind::Values],
                dup_segs,
                SufficientStatsRewritePolicy::Enabled,
            );
            assert_eq!(dup_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                dup_outcome.reason(),
                Some(CheckedRefusalReason::CoverageRejected { rejections, .. })
                if rejections.iter().any(|r| matches!(
                    r.kind,
                    CoverageRejectionKind::OverlappingSufficientStatistics { .. }
                ))
            ));

            let ir_days = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE day >= '2026-01-01' AND day < '2026-01-04'",
            )
            .unwrap();
            let day_axis = Some(TemporalAxis {
                field_id: "day".to_owned(),
                temporal_role: TemporalRole::EventTime,
            });
            let overlap_segs = vec![
                make_segment(
                    "seg-d1",
                    day_interval_domain("2026-01-01", "2026-01-03"),
                    day_axis.clone(),
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
                make_segment(
                    "seg-d2",
                    day_interval_domain("2026-01-02", "2026-01-04"),
                    day_axis,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
            ];
            let overlap_outcome = h.admit(
                &ir_days,
                &[ObservationKind::Values],
                overlap_segs,
                SufficientStatsRewritePolicy::Enabled,
            );
            assert_eq!(overlap_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                overlap_outcome.reason(),
                Some(CheckedRefusalReason::CoverageRejected { rejections, .. })
                if rejections.iter().any(|r| matches!(
                    r.kind,
                    CoverageRejectionKind::OverlappingSufficientStatistics { .. }
                ))
            ));
        }

        #[test]
        fn ef05_refuses_overhanging_cohort_scope_and_unknown_overlap_flag() {
            // Oracle: RFC 10 §4 / #91 — overhanging cohort scope and UnknownOverlap fail closed.
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let d = "a".repeat(64);
            let ir_days = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE day >= '2026-01-01' AND day < '2026-01-04'",
            )
            .unwrap();
            let day_axis = Some(TemporalAxis {
                field_id: "day".to_owned(),
                temporal_role: TemporalRole::EventTime,
            });
            let overhang_outcome = h.admit(
                &ir_days,
                &[ObservationKind::Values],
                vec![make_segment(
                    "seg-overhang",
                    day_interval_domain("2026-01-01", "2026-01-05"),
                    day_axis,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                )],
                SufficientStatsRewritePolicy::Enabled,
            );
            assert_eq!(overhang_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                overhang_outcome.reason(),
                Some(CheckedRefusalReason::CoverageRejected { rejections, .. })
                if rejections.iter().any(|r| matches!(
                    r.kind,
                    CoverageRejectionKind::SufficientStatsScopeMismatch { .. }
                ))
            ));

            let ir_in = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let mut unk_c1 = make_ungrouped_cohort(
                "seg-c1",
                cohort_eq_domain("c1"),
                Some("1"),
                Some("2"),
                "2",
                "ev-1",
            );
            unk_c1.disjointness = CohortDisjointness::UnknownOverlap;
            let segs = vec![
                register_cohort_seg(&mut store, unk_c1),
                register_cohort_seg(
                    &mut store,
                    make_ungrouped_cohort(
                        "seg-c2",
                        cohort_eq_domain("c2"),
                        Some("9"),
                        Some("10"),
                        "10",
                        "ev-2",
                    ),
                ),
            ];
            let checked = h
                .admit(
                    &ir_in,
                    &[ObservationKind::Values],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            let err = h
                .exec_cohorts(&checked, &ir_in, &store)
                .expect_err("UnknownOverlap cohort MUST fail closed at dispatch");
            assert!(matches!(err, CheckedExecError::RuntimeDivergence { .. }));
        }

        #[test]
        fn ef05_refuses_lineage_and_resolution_history_claims_from_shortcut() {
            // Oracle: RFC 10 §4 / #91 — values-only rewrite cannot satisfy lineage or retraction.
            let ir = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let h = Harness::exact(BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]));

            for forbidden_obs in [
                ObservationKind::Lineage,
                ObservationKind::PerGrainExplanation,
                ObservationKind::ResolutionHistory,
            ] {
                let mut fp_req = FootprintRequest::query(
                    &h.subject,
                    &h.catalog,
                    vec![ObservationKind::Values, forbidden_obs],
                );
                fp_req.field_types.clone_from(&h.field_types);
                let analysis = analyze_sufficient_stats_rewrite(
                    &ir,
                    &fp_req,
                    &DomainBudget::DEFAULT,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .unwrap();
                assert!(matches!(
                    analysis.rewrite,
                    SufficientStatsRewriteOutcome::Refused(
                        SufficientStatsRefusal::NonValuesOnlyObservation { .. }
                    )
                ));
            }

            let d = "b".repeat(64);
            let segs = vec![
                make_segment(
                    "seg-c1",
                    cohort_eq_domain("c1"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
                make_segment(
                    "seg-c2",
                    cohort_eq_domain("c2"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
            ];
            let outcome = h.admit(
                &ir,
                &[ObservationKind::Values, ObservationKind::Lineage],
                segs,
                SufficientStatsRewritePolicy::Enabled,
            );
            assert!(outcome.as_admitted().is_none());
        }

        #[test]
        fn ef05_refuses_binary64_reordered_reductions_at_every_boundary() {
            // Oracle: RFC 10 §3–§4 / #91 — binary64 reductions are non-associative and forbidden.
            let left_to_right = ((1e16_f64 + 1.0) + 1.0) + (-1e16_f64);
            let regrouped = (1e16_f64 + (-1e16_f64)) + (1.0 + 1.0);
            assert_ne!(left_to_right, regrouped);

            let sql =
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')";
            let bin64_ir = parse_sql_to_ir_with_profile(
                sql,
                KEN_BINARY64_PROFILE_ID,
                DEFAULT_EXECUTION_PROFILE,
            )
            .unwrap();
            let h_bin = Harness::for_profile(
                NumericProfile::Binary64FiniteV1,
                BTreeSet::from([ObservationKind::Values]),
            );
            let mut fp_req = FootprintRequest::query(
                &h_bin.subject,
                &h_bin.catalog,
                vec![ObservationKind::Values],
            );
            fp_req.field_types.clone_from(&h_bin.field_types);
            let analysis = analyze_sufficient_stats_rewrite(
                &bin64_ir,
                &fp_req,
                &DomainBudget::DEFAULT,
                SufficientStatsRewritePolicy::Enabled,
            )
            .unwrap();
            assert!(matches!(
                analysis.rewrite,
                SufficientStatsRewriteOutcome::Refused(
                    SufficientStatsRefusal::NonExactNumericProfile { .. }
                )
            ));

            // Defense-in-depth: containment solver also rejects crafted binary64 SufficientStatistics footprint.
            let h_exact = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let exact_ir = parse_sql_to_ir(sql).unwrap();
            let mut exact_req = FootprintRequest::query(
                &h_exact.subject,
                &h_exact.catalog,
                vec![ObservationKind::Values],
            );
            exact_req.field_types.clone_from(&h_exact.field_types);
            let mut crafted = analyze_sufficient_stats_rewrite(
                &exact_ir,
                &exact_req,
                &DomainBudget::DEFAULT,
                SufficientStatsRewritePolicy::Enabled,
            )
            .unwrap()
            .footprint;
            crafted
                .alternatives
                .retain(|a| a.strategy == PlanStrategy::SufficientStatistics);
            crafted.subjects[0] = h_bin.subject.clone();
            crafted.footprint_digest = None;

            let d = "c".repeat(64);
            let segs = vec![
                make_segment(
                    "seg-c1",
                    cohort_eq_domain("c1"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
                make_segment(
                    "seg-c2",
                    cohort_eq_domain("c2"),
                    None,
                    CompletenessKind::SufficientStatistics,
                    &d,
                    64,
                ),
            ];
            let (manifest, _) =
                build_manifest_and_claims(&h_bin.subject, segs, &h_bin.trust_digest);
            let solve_res = solve_coverage(
                &crafted,
                &manifest,
                &[],
                &h_bin.catalog,
                &h_bin.row_store,
                &h_bin.solver_config,
            )
            .unwrap();
            assert_eq!(solve_res.status(), CoverageDecisionStatus::Rejected);
            assert!(solve_res.rejections().iter().any(|r| matches!(
                r.kind,
                CoverageRejectionKind::SufficientStatsIneligible { .. }
            )));
        }

        #[test]
        fn ef05_refuses_order_stats_non_additive_widened_predicates_and_projection_stitching() {
            // Oracle: RFC 10 §4 / #91 — MEDIAN, non-additive AVG, widened LIKE predicate, and
            // projection stitching without a lossless key are all refused.
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let check = |sql: &str| {
                let ir = parse_sql_to_ir(sql).unwrap();
                let mut req =
                    FootprintRequest::query(&h.subject, &h.catalog, vec![ObservationKind::Values]);
                req.field_types.clone_from(&h.field_types);
                analyze_sufficient_stats_rewrite(
                    &ir,
                    &req,
                    &DomainBudget::DEFAULT,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .unwrap()
                .rewrite
            };

            assert!(matches!(
                check("SELECT MEDIAN(success) AS m FROM ab_trials WHERE cohort IN ('c1', 'c2')"),
                SufficientStatsRewriteOutcome::Refused(
                    SufficientStatsRefusal::UnsupportedAggregateOp { .. }
                )
            ));
            assert!(matches!(
                check(
                    "SELECT AVG(unique_subjects) AS u FROM ab_trials WHERE cohort IN ('c1', 'c2')"
                ),
                SufficientStatsRewriteOutcome::Refused(
                    SufficientStatsRefusal::NonAdditiveMeasure { .. }
                )
            ));
            assert!(matches!(
                check("SELECT AVG(success) AS a FROM ab_trials WHERE cohort LIKE 'c%'"),
                SufficientStatsRewriteOutcome::Refused(
                    SufficientStatsRefusal::WidenedPreGroupPredicate { .. }
                )
            ));

            // Projection stitching across partial-projection segments MUST be rejected.
            let ir = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let d = "d".repeat(64);
            let key_only_fields: Vec<TypedFieldRef> = trials_typed_fields()
                .into_iter()
                .filter(|f| f.field_id != "success")
                .collect();
            let measure_only_fields: Vec<TypedFieldRef> = trials_typed_fields()
                .into_iter()
                .filter(|f| f.field_id == "success")
                .collect();
            let stitch_segs = vec![
                (
                    SegmentDescriptor {
                        segment_id: "seg-keys-only".to_owned(),
                        layer: Layer::Silver,
                        relation: "ab_trials".to_owned(),
                        grain: vec!["cohort".to_owned(), "trial_id".to_owned()],
                        fields: key_only_fields,
                        domain: cohort_eq_domain("c1"),
                        temporal_axis: None,
                        completeness_kind: CompletenessKind::SufficientStatistics,
                        content_ref: ContentRef::Local {
                            content_digest: d.clone(),
                            byte_length: 64,
                        },
                    },
                    d.clone(),
                ),
                (
                    SegmentDescriptor {
                        segment_id: "seg-measure-only".to_owned(),
                        layer: Layer::Silver,
                        relation: "ab_trials".to_owned(),
                        grain: vec!["cohort".to_owned(), "trial_id".to_owned()],
                        fields: measure_only_fields,
                        domain: cohort_eq_domain("c1"),
                        temporal_axis: None,
                        completeness_kind: CompletenessKind::SufficientStatistics,
                        content_ref: ContentRef::Local {
                            content_digest: d.clone(),
                            byte_length: 64,
                        },
                    },
                    d,
                ),
            ];
            let stitch_out = h.admit(
                &ir,
                &[ObservationKind::Values],
                stitch_segs,
                SufficientStatsRewritePolicy::Enabled,
            );
            assert_eq!(stitch_out.status(), CoverageDecisionStatus::Rejected);
            assert!(matches!(
                stitch_out.reason(),
                Some(CheckedRefusalReason::CoverageRejected { rejections, .. })
                if rejections.iter().any(|r| matches!(
                    r.kind,
                    CoverageRejectionKind::UnsupportedProjectionStitching { .. }
                ))
            ));
        }

        #[test]
        fn ef05_refuses_cross_strategy_stale_cut_budget_and_cancellation() {
            // Oracle: EF05 / EF08 — cross-strategy dispatch, stale cut, cohort budget exhaustion,
            // and cancellation all fail closed with zero unauthorized reads.
            let ir = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let c1 = make_ungrouped_cohort(
                "seg-c1",
                cohort_eq_domain("c1"),
                Some("1"),
                Some("2"),
                "2",
                "ev-1",
            );
            let c2 = make_ungrouped_cohort(
                "seg-c2",
                cohort_eq_domain("c2"),
                Some("9"),
                Some("10"),
                "10",
                "ev-2",
            );
            let segs = vec![
                register_cohort_seg(&mut store, c1),
                register_cohort_seg(&mut store, c2),
            ];
            let checked = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();

            let contracts = h.contracts();
            let exec_ctx = ExecContext::with_scopes(["ab_trials"]);

            let scan_spy = ScanSpyProvider::new(InMemoryCutProvider::new());
            let raw_req = CheckedDispatchRequest::with_default_budget(
                &checked,
                &ir,
                &contracts,
                &exec_ctx,
                default_metadata(),
            );
            assert!(matches!(
                execute_checked(&raw_req, &scan_spy),
                Err(CheckedExecError::RuntimeDivergence { .. })
            ));
            assert_eq!(scan_spy.scan_count(), 0);

            let spy = SufficientStatsSpyProvider::new(&store);
            let run_with = |c: &CheckedDispatchContracts<'_>,
                            ec: &ExecContext,
                            b: SufficientStatsExecBudget| {
                execute_checked_sufficient_stats(
                    &CheckedSufficientStatsDispatchRequest {
                        checked: &checked,
                        ir: &ir,
                        contracts: c,
                        exec_ctx: ec,
                        budget: b,
                        metadata: default_metadata(),
                    },
                    &spy,
                )
            };
            let stale_contracts = CheckedDispatchContracts {
                active_cut_digest: ALT_CUT_DIGEST,
                ..contracts
            };
            assert!(matches!(
                run_with(
                    &stale_contracts,
                    &exec_ctx,
                    SufficientStatsExecBudget::default()
                ),
                Err(CheckedExecError::SubjectMismatch { .. })
            ));
            let cancelled = ExecContext::with_scopes(["ab_trials"]);
            cancelled.cancel();
            assert_eq!(
                run_with(&contracts, &cancelled, SufficientStatsExecBudget::default()),
                Err(CheckedExecError::Cancelled)
            );
            assert!(matches!(
                run_with(
                    &contracts,
                    &exec_ctx,
                    SufficientStatsExecBudget {
                        max_cohorts: 1,
                        ..SufficientStatsExecBudget::default()
                    }
                ),
                Err(CheckedExecError::RuntimeDivergence { .. })
            ));
            assert_eq!(spy.fetch_count(), 0);
        }

        #[test]
        fn ef05_refuses_unit_mismatch_and_detects_cohort_tampering() {
            // Oracle: RFC 10 §4 / EF05 — incompatible units fail closed and tampering alters digest.
            let ir = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let mut bad_unit_c1 = make_ungrouped_cohort(
                "seg-c1",
                cohort_eq_domain("c1"),
                Some("1"),
                Some("2"),
                "2",
                "ev-1",
            );
            if let Some(CohortMeasureStat::ExactSumAndCount { unit, .. }) =
                bad_unit_c1.groups[0].field_stats.get_mut("success")
            {
                *unit = "ms".to_owned();
            }
            let segs = vec![
                register_cohort_seg(&mut store, bad_unit_c1.clone()),
                register_cohort_seg(
                    &mut store,
                    make_ungrouped_cohort(
                        "seg-c2",
                        cohort_eq_domain("c2"),
                        Some("9"),
                        Some("10"),
                        "10",
                        "ev-2",
                    ),
                ),
            ];
            let checked = h
                .admit(
                    &ir,
                    &[ObservationKind::Values],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            assert!(matches!(
                h.exec_cohorts(&checked, &ir, &store),
                Err(CheckedExecError::RuntimeDivergence { .. })
            ));
            let (orig_d, _) = canonical_sufficient_stats_cohort_digest_hex(&bad_unit_c1).unwrap();
            let mut tampered = bad_unit_c1;
            tampered.groups[0].row_count = ExactInt::parse("99").unwrap();
            let (tamp_d, _) = canonical_sufficient_stats_cohort_digest_hex(&tampered).unwrap();
            assert_ne!(orig_d, tamp_d);
        }

        fn build_grouped_ir(group_keys: Vec<GroupKey>) -> QueryIr {
            let mut ir = parse_sql_to_ir(
                "SELECT grp, SUM(success) AS sum_s FROM ab_trials WHERE cohort IN ('c1', 'c2') GROUP BY grp",
            )
            .unwrap();
            let QueryNode::Group { ref mut keys, .. } = ir.root else {
                panic!("expected root Group node");
            };
            *keys = group_keys;
            ir
        }

        fn make_custom_group_stat(
            group_keys: BTreeMap<String, CanonicalValue>,
            row_count: &str,
            partial_sum: &str,
            non_null_count: &str,
        ) -> CohortGroupStats {
            CohortGroupStats {
                group_keys,
                row_count: ExactInt::parse(row_count).unwrap(),
                field_stats: BTreeMap::from([(
                    "success".to_owned(),
                    CohortMeasureStat::ExactSumAndCount {
                        partial_sum: Some(ExactPartialSum::ExactInt {
                            value: ExactInt::parse(partial_sum).unwrap(),
                        }),
                        non_null_count: Some(ExactInt::parse(non_null_count).unwrap()),
                        unit: "count".to_owned(),
                        currency: None,
                    },
                )]),
            }
        }

        fn make_grouped_cohort(
            segment_id: &str,
            cohort_val: &str,
            groups: Vec<CohortGroupStats>,
        ) -> SufficientStatsCohort {
            SufficientStatsCohort {
                format: SUFFICIENT_STATS_COHORT_DOMAIN.to_owned(),
                segment_id: segment_id.to_owned(),
                relation: "ab_trials".to_owned(),
                layer: Layer::Silver,
                domain: cohort_eq_domain(cohort_val),
                disjointness: CohortDisjointness::ProvenDisjointDomain,
                groups,
                cohort_evidence_refs: vec![format!("ev-{segment_id}")],
            }
        }

        fn resign_sufficient_stats_receipt(receipt: &mut CheckedSufficientStatsReceipt) {
            let payload = serde_json::json!({
                "acceptedWitnessDigests": receipt.accepted_witness_digests,
                "admissionPolicyDigest": receipt.admission_policy_digest,
                "admittedAt": receipt.admitted_at.to_canonical_string(),
                "audience": receipt.audience,
                "cohortResultDigest": receipt.cohort_result_digest,
                "cohortsRead": receipt.cohorts_read,
                "contextBindingDigest": receipt.context_binding_digest,
                "decisionDigest": receipt.decision_digest,
                "dispatchedAt": receipt.dispatched_at.to_canonical_string(),
                "footprintDigest": receipt.footprint_digest,
                "manifestDigest": receipt.manifest_digest,
                "observedValuesDigest": receipt.observed_values_digest,
                "requestedObservations": receipt.requested_observations,
                "rewriteDigest": receipt.rewrite_digest,
                "rewriteRuleId": receipt.rewrite_rule_id,
                "scopeDigest": receipt.scope_digest,
                "selectedAlternativeId": receipt.selected_alternative_id,
                "selectedSegmentIds": receipt.selected_segment_ids,
                "trustSnapshotDigest": receipt.trust_snapshot_digest,
                "valuesOnlyClaim": receipt.values_only_claim,
                "version": receipt.version,
            });
            receipt.receipt_digest =
                domain_digest_hex(CHECKED_SUFFICIENT_STATS_RECEIPT_DOMAIN, &payload)
                    .expect("compute test receipt digest");
        }

        #[test]
        fn ef05_refuses_ambiguous_swapped_group_key_aliases() {
            // Oracle: FB-7 — GROUP BY grp AS day, day AS grp makes base_set == alias_set == {"day", "grp"}
            // while alias != base_field_id, so an untagged cohort key map cannot be unambiguously
            // interpreted as base-keyed vs alias-keyed and MUST fail closed with RuntimeDivergence.
            let ir = build_grouped_ir(vec![
                GroupKey {
                    alias: "day".to_owned(),
                    expr: Expr::Field {
                        field_id: "grp".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
                GroupKey {
                    alias: "grp".to_owned(),
                    expr: Expr::Field {
                        field_id: "day".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            ]);
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let ambiguous_keys = BTreeMap::from([
                ("grp".to_owned(), CanonicalValue::String("alpha".to_owned())),
                (
                    "day".to_owned(),
                    CanonicalValue::String("2026-01-01".to_owned()),
                ),
            ]);
            let err = exec_two_cohort_grouped(
                &h,
                &ir,
                vec![make_custom_group_stat(
                    ambiguous_keys.clone(),
                    "1",
                    "4",
                    "1",
                )],
                vec![make_custom_group_stat(ambiguous_keys, "1", "6", "1")],
            )
            .expect_err("ambiguous swapped alias/base group keys MUST fail closed");
            assert!(
                matches!(
                    err,
                    CheckedExecError::RuntimeDivergence { ref detail }
                    if detail.contains("ambiguous") && detail.contains("swapped")
                ),
                "expected RuntimeDivergence citing ambiguous swapped alias/base group keys, got {err:?}"
            );
        }

        #[test]
        fn ef05_disjoint_renamed_group_key_aliases_resolve_base_and_alias_cohorts() {
            // Oracle: FB-7 — non-ambiguous renamed aliases (grp AS grp_out, day AS day_out)
            // resolve cleanly without swapping for both base-keyed and alias-keyed cohorts,
            // matching direct row evaluation.
            let ir = build_grouped_ir(vec![
                GroupKey {
                    alias: "grp_out".to_owned(),
                    expr: Expr::Field {
                        field_id: "grp".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
                GroupKey {
                    alias: "day_out".to_owned(),
                    expr: Expr::Field {
                        field_id: "day".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            ]);
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));

            let base_keys = BTreeMap::from([
                ("grp".to_owned(), CanonicalValue::String("alpha".to_owned())),
                (
                    "day".to_owned(),
                    CanonicalValue::String("2026-01-01".to_owned()),
                ),
            ]);
            let base_res = exec_two_cohort_grouped(
                &h,
                &ir,
                vec![make_custom_group_stat(base_keys.clone(), "1", "4", "1")],
                vec![make_custom_group_stat(base_keys, "1", "6", "1")],
            )
            .expect("base-keyed disjoint renamed cohort must execute");
            assert_eq!(base_res.rows.len(), 1);
            assert_eq!(
                base_res.rows[0].fields["grp_out"],
                Value::String("alpha".to_owned())
            );
            assert_eq!(
                base_res.rows[0].fields["day_out"],
                Value::String("2026-01-01".to_owned())
            );

            let alias_keys = BTreeMap::from([
                (
                    "grp_out".to_owned(),
                    CanonicalValue::String("alpha".to_owned()),
                ),
                (
                    "day_out".to_owned(),
                    CanonicalValue::String("2026-01-01".to_owned()),
                ),
            ]);
            let alias_res = exec_two_cohort_grouped(
                &h,
                &ir,
                vec![make_custom_group_stat(alias_keys.clone(), "1", "4", "1")],
                vec![make_custom_group_stat(alias_keys, "1", "6", "1")],
            )
            .expect("alias-keyed disjoint renamed cohort must execute");
            assert_eq!(alias_res.rows.len(), 1);
            assert_eq!(
                alias_res.rows[0].fields["grp_out"],
                Value::String("alpha".to_owned())
            );
            assert_eq!(
                alias_res.rows[0].fields["day_out"],
                Value::String("2026-01-01".to_owned())
            );

            let tracker = ExactTracker::new(ExactBudget::default());
            let mk_row = |cohort: &str, tid: &str, s: i128| {
                let mut f = BTreeMap::new();
                f.insert("cohort".to_owned(), Value::String(cohort.to_owned()));
                f.insert("trial_id".to_owned(), Value::String(tid.to_owned()));
                f.insert("grp".to_owned(), Value::String("alpha".to_owned()));
                f.insert("day".to_owned(), Value::String("2026-01-01".to_owned()));
                f.insert(
                    "success".to_owned(),
                    Value::ExactInt(ExactBigInt::from_i128(s, &tracker).unwrap()),
                );
                Row::with_evidence(f, vec![format!("raw-{tid}")])
            };
            let direct_rows = run_direct_rows(
                &ir,
                &ken_compiler::query_ir_digest_hex(&ir).unwrap(),
                vec![mk_row("c1", "t1", 4), mk_row("c2", "t2", 6)],
            );
            let schema = derive_query_output_schema(&ir, &h.catalog, &h.field_types).unwrap();
            for res in [&base_res, &alias_res] {
                let cmp = compare_rows_values_and_derivation(
                    &res.rows,
                    &direct_rows,
                    &schema,
                    OrderSemantics::UnorderedBag,
                    EXACT_PROFILE_ID,
                    DEFAULT_EXECUTION_PROFILE,
                )
                .unwrap();
                assert!(cmp.values_comparison.values_equal);
            }
        }

        #[test]
        fn ef05_refuses_rogue_extra_group_key_and_contradictory_aliases_on_repeated_base_field() {
            // Oracle: F-9 — GROUP BY grp AS g1, grp AS g2 accepts exact base-keyed {"grp": "alpha"}
            // and consistent alias-keyed {"g1": "alpha", "g2": "alpha"}, while rejecting malformed
            // rogue key {"grp": "alpha", "rogue": "X"} and contradictory {"g1": "alpha", "g2": "beta"}.
            let ir = build_grouped_ir(vec![
                GroupKey {
                    alias: "g1".to_owned(),
                    expr: Expr::Field {
                        field_id: "grp".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
                GroupKey {
                    alias: "g2".to_owned(),
                    expr: Expr::Field {
                        field_id: "grp".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            ]);
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));

            let run_case = |gkeys: BTreeMap<String, CanonicalValue>| {
                let mut store =
                    CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST)
                        .unwrap();
                let segs = vec![
                    register_cohort_seg(
                        &mut store,
                        make_grouped_cohort(
                            "seg-c1",
                            "c1",
                            vec![make_custom_group_stat(gkeys.clone(), "1", "3", "1")],
                        ),
                    ),
                    register_cohort_seg(
                        &mut store,
                        make_grouped_cohort(
                            "seg-c2",
                            "c2",
                            vec![make_custom_group_stat(gkeys, "1", "7", "1")],
                        ),
                    ),
                ];
                let checked = h
                    .admit(
                        &ir,
                        &[ObservationKind::Values],
                        segs,
                        SufficientStatsRewritePolicy::Enabled,
                    )
                    .into_admitted()
                    .unwrap();
                h.exec_cohorts(&checked, &ir, &store)
            };

            // Legitimate base-keyed cohort {"grp": "alpha"} must succeed.
            let base_ok = run_case(BTreeMap::from([(
                "grp".to_owned(),
                CanonicalValue::String("alpha".to_owned()),
            )]))
            .expect("base-keyed cohort for repeated base field must succeed");
            assert_eq!(
                base_ok.rows[0].fields["g1"],
                Value::String("alpha".to_owned())
            );
            assert_eq!(
                base_ok.rows[0].fields["g2"],
                Value::String("alpha".to_owned())
            );

            // Consistent alias-keyed cohort {"g1": "alpha", "g2": "alpha"} must succeed.
            let alias_ok = run_case(BTreeMap::from([
                ("g1".to_owned(), CanonicalValue::String("alpha".to_owned())),
                ("g2".to_owned(), CanonicalValue::String("alpha".to_owned())),
            ]))
            .expect("consistent alias-keyed cohort must succeed");
            assert_eq!(alias_ok.rows[0].fields["g1"], base_ok.rows[0].fields["g1"]);

            // Rogue extra key {"grp": "alpha", "rogue": "X"} MUST fail closed.
            let rogue_err = run_case(BTreeMap::from([
                ("grp".to_owned(), CanonicalValue::String("alpha".to_owned())),
                ("rogue".to_owned(), CanonicalValue::String("X".to_owned())),
            ]))
            .expect_err("rogue extra group key MUST fail closed");
            assert!(matches!(
                rogue_err,
                CheckedExecError::RuntimeDivergence { .. }
            ));

            // Contradictory alias values {"g1": "alpha", "g2": "beta"} MUST fail closed.
            let conflict_err = run_case(BTreeMap::from([
                ("g1".to_owned(), CanonicalValue::String("alpha".to_owned())),
                ("g2".to_owned(), CanonicalValue::String("beta".to_owned())),
            ]))
            .expect_err("contradictory alias values for same base field MUST fail closed");
            assert!(matches!(
                conflict_err,
                CheckedExecError::RuntimeDivergence { .. }
            ));
        }

        fn exec_two_cohort_grouped(
            h: &Harness,
            ir: &QueryIr,
            c1_groups: Vec<CohortGroupStats>,
            c2_groups: Vec<CohortGroupStats>,
        ) -> Result<CheckedSufficientStatsResult, CheckedExecError> {
            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let segs = vec![
                register_cohort_seg(&mut store, make_grouped_cohort("seg-c1", "c1", c1_groups)),
                register_cohort_seg(&mut store, make_grouped_cohort("seg-c2", "c2", c2_groups)),
            ];
            let checked = h
                .admit(
                    ir,
                    &[ObservationKind::Values],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            h.exec_cohorts(&checked, ir, &store)
        }

        fn build_valid_f09_result() -> CheckedSufficientStatsResult {
            let ir = parse_sql_to_ir(
                "SELECT AVG(success) AS avg_success FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let h = Harness::exact(BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowOrder,
            ]));
            let mut store =
                CutBoundSufficientStatsStore::new(PROVIDER_KIND, NAMESPACE, CUT_DIGEST).unwrap();
            let segs = vec![
                register_cohort_seg(
                    &mut store,
                    make_ungrouped_cohort(
                        "seg-c1",
                        cohort_eq_domain("c1"),
                        Some("1"),
                        Some("2"),
                        "2",
                        "ev-1",
                    ),
                ),
                register_cohort_seg(
                    &mut store,
                    make_ungrouped_cohort(
                        "seg-c2",
                        cohort_eq_domain("c2"),
                        Some("9"),
                        Some("10"),
                        "10",
                        "ev-2",
                    ),
                ),
            ];
            let checked = h
                .admit(
                    &ir,
                    &[ObservationKind::Values, ObservationKind::RowOrder],
                    segs,
                    SufficientStatsRewritePolicy::Enabled,
                )
                .into_admitted()
                .unwrap();
            h.exec_cohorts(&checked, &ir, &store).unwrap()
        }

        fn assert_forged_receipt_rejected(
            valid: &CheckedSufficientStatsResult,
            label: &str,
            mutator: impl FnOnce(&mut CheckedSufficientStatsReceipt),
        ) {
            let mut forged = valid.receipt.clone();
            mutator(&mut forged);
            resign_sufficient_stats_receipt(&mut forged);
            let res = verify_checked_sufficient_stats_receipt(
                &forged,
                &valid.rows,
                &valid.observed_values,
            );
            assert!(
                matches!(
                    res,
                    Err(CheckedExecError::Exec(ExecError::ReceiptMismatch { .. }))
                ),
                "self-signed forged receipt ({label}) MUST fail with ReceiptMismatch, got {res:?}"
            );
        }

        #[test]
        fn ef05_refuses_mixed_base_and_alias_keys_within_single_group() {
            // Oracle: F-9 — enforce one consistent keying convention per group.
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let ir = build_grouped_ir(vec![
                GroupKey {
                    alias: "g".to_owned(),
                    expr: Expr::Field {
                        field_id: "grp".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
                GroupKey {
                    alias: "d".to_owned(),
                    expr: Expr::Field {
                        field_id: "day".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            ]);
            let mixed_keys = BTreeMap::from([
                ("grp".to_owned(), CanonicalValue::String("alpha".to_owned())),
                (
                    "d".to_owned(),
                    CanonicalValue::String("2026-01-01".to_owned()),
                ),
            ]);
            assert!(matches!(
                exec_two_cohort_grouped(
                    &h,
                    &ir,
                    vec![make_custom_group_stat(mixed_keys.clone(), "1", "1", "1")],
                    vec![make_custom_group_stat(mixed_keys, "1", "2", "1")],
                ),
                Err(CheckedExecError::RuntimeDivergence { .. })
            ));
        }

        #[test]
        fn ef05_refuses_colliding_alias_keyed_group_map() {
            // Oracle: F-9 — reject alias-keyed group_keys when a renamed alias collides with
            // another spec's base_field_id, while accepting exact base-field-ID keying.
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let ir = build_grouped_ir(vec![
                GroupKey {
                    alias: "day".to_owned(),
                    expr: Expr::Field {
                        field_id: "grp".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
                GroupKey {
                    alias: "day_out".to_owned(),
                    expr: Expr::Field {
                        field_id: "day".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                },
            ]);
            let colliding_alias_keys = BTreeMap::from([
                ("day".to_owned(), CanonicalValue::String("alpha".to_owned())),
                (
                    "day_out".to_owned(),
                    CanonicalValue::String("2026-01-01".to_owned()),
                ),
            ]);
            assert!(matches!(
                exec_two_cohort_grouped(
                    &h,
                    &ir,
                    vec![make_custom_group_stat(
                        colliding_alias_keys.clone(),
                        "1",
                        "1",
                        "1",
                    )],
                    vec![make_custom_group_stat(colliding_alias_keys, "1", "2", "1")],
                ),
                Err(CheckedExecError::RuntimeDivergence { .. })
            ));

            let base_keys = BTreeMap::from([
                ("grp".to_owned(), CanonicalValue::String("alpha".to_owned())),
                (
                    "day".to_owned(),
                    CanonicalValue::String("2026-01-01".to_owned()),
                ),
            ]);
            let ok = exec_two_cohort_grouped(
                &h,
                &ir,
                vec![make_custom_group_stat(base_keys.clone(), "1", "1", "1")],
                vec![make_custom_group_stat(base_keys, "1", "2", "1")],
            )
            .expect("exact base-field-ID keying must succeed unambiguously");
            assert_eq!(ok.rows[0].fields["day"], Value::String("alpha".to_owned()));
            assert_eq!(
                ok.rows[0].fields["day_out"],
                Value::String("2026-01-01".to_owned())
            );
        }

        #[test]
        fn ef05_refuses_mixed_keying_conventions_across_groups_in_same_cohort() {
            // Oracle: F-9 — groups within a single cohort must use one consistent keying convention.
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let ir = build_grouped_ir(vec![GroupKey {
                alias: "g".to_owned(),
                expr: Expr::Field {
                    field_id: "grp".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }]);
            let g0 = make_custom_group_stat(
                BTreeMap::from([("grp".to_owned(), CanonicalValue::String("alpha".to_owned()))]),
                "1",
                "1",
                "1",
            );
            let g1 = make_custom_group_stat(
                BTreeMap::from([("g".to_owned(), CanonicalValue::String("beta".to_owned()))]),
                "1",
                "2",
                "1",
            );
            let c2 = make_custom_group_stat(
                BTreeMap::from([("grp".to_owned(), CanonicalValue::String("alpha".to_owned()))]),
                "1",
                "3",
                "1",
            );
            assert!(matches!(
                exec_two_cohort_grouped(&h, &ir, vec![g0, g1], vec![c2]),
                Err(CheckedExecError::RuntimeDivergence { .. })
            ));
        }

        #[test]
        fn ef05_refuses_duplicate_group_key_tuples_within_single_cohort() {
            // Oracle: F-9 — duplicate group-key tuples inside a single SufficientStatsCohort::groups
            // slice must fail closed rather than silently double-counting.
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));

            // 1. Grouped duplicate key tuple in seg-c1.
            let grouped_ir = parse_sql_to_ir(
                "SELECT grp, SUM(success) AS sum_s FROM ab_trials WHERE cohort IN ('c1', 'c2') GROUP BY grp",
            )
            .unwrap();
            let g_err = exec_two_cohort_grouped(
                &h,
                &grouped_ir,
                vec![
                    make_group_stat("dup", "2", Some("10"), "2"),
                    make_group_stat("dup", "3", Some("15"), "3"),
                ],
                vec![make_group_stat("dup", "1", Some("5"), "1")],
            )
            .expect_err("duplicate grouped key tuple within one cohort MUST fail closed");
            assert!(matches!(g_err, CheckedExecError::RuntimeDivergence { .. }));

            // 2. Ungrouped duplicate empty-key tuple in seg-c1.
            let ungrouped_ir = parse_sql_to_ir(
                "SELECT SUM(success) AS sum_s FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let u_err = exec_two_cohort_grouped(
                &h,
                &ungrouped_ir,
                vec![
                    make_custom_group_stat(BTreeMap::new(), "2", "10", "2"),
                    make_custom_group_stat(BTreeMap::new(), "2", "10", "2"),
                ],
                vec![make_custom_group_stat(BTreeMap::new(), "1", "5", "1")],
            )
            .expect_err("duplicate ungrouped tuple within one cohort MUST fail closed");
            assert!(matches!(u_err, CheckedExecError::RuntimeDivergence { .. }));
        }

        #[test]
        fn ef05_verify_receipt_rejects_self_signed_forged_structure_and_observations() {
            // Oracle: F-10 — verify_checked_sufficient_stats_receipt must enforce structural,
            // canonical sorted-unique, and values-only observation invariants even when self-signed.
            let valid = build_valid_f09_result();
            verify_checked_sufficient_stats_receipt(
                &valid.receipt,
                &valid.rows,
                &valid.observed_values,
            )
            .expect("baseline valid receipt must verify");

            let d_a = "a".repeat(64);
            let d_b = "b".repeat(64);
            let d_upper = "A".repeat(64);

            assert_forged_receipt_rejected(&valid, "forged rewrite_rule_id", |r| {
                r.rewrite_rule_id = "forged".to_owned();
            });
            assert_forged_receipt_rejected(&valid, "empty accepted_witness_digests", |r| {
                r.accepted_witness_digests.clear();
            });
            assert_forged_receipt_rejected(&valid, "unsorted accepted_witness_digests", |r| {
                r.accepted_witness_digests = vec![d_b.clone(), d_a.clone()];
            });
            assert_forged_receipt_rejected(&valid, "duplicate accepted_witness_digests", |r| {
                r.accepted_witness_digests = vec![d_a.clone(), d_a.clone()];
            });
            assert_forged_receipt_rejected(&valid, "non-hex accepted_witness_digests", |r| {
                r.accepted_witness_digests = vec!["not-hex".to_owned()];
            });
            assert_forged_receipt_rejected(&valid, "uppercase accepted_witness_digests", |r| {
                r.accepted_witness_digests = vec![d_upper.clone()];
            });
            assert_forged_receipt_rejected(&valid, "empty selected_segment_ids", |r| {
                r.selected_segment_ids.clear();
            });
            assert_forged_receipt_rejected(&valid, "unsorted selected_segment_ids", |r| {
                r.selected_segment_ids = vec!["seg-c2".to_owned(), "seg-c1".to_owned()];
            });
            assert_forged_receipt_rejected(&valid, "duplicate selected_segment_ids", |r| {
                r.selected_segment_ids = vec!["seg-c1".to_owned(), "seg-c1".to_owned()];
            });
            assert_forged_receipt_rejected(&valid, "blank selected_segment_ids", |r| {
                r.selected_segment_ids = vec!["   ".to_owned()];
            });
            assert_forged_receipt_rejected(&valid, "empty selected_alternative_id", |r| {
                r.selected_alternative_id.clear();
            });
            assert_forged_receipt_rejected(&valid, "empty audience", |r| {
                r.audience.clear();
            });
            assert_forged_receipt_rejected(&valid, "empty requested_observations", |r| {
                r.requested_observations.clear();
            });
            assert_forged_receipt_rejected(&valid, "non-values-only requested_observations", |r| {
                r.requested_observations = vec![ObservationKind::Lineage];
            });
            assert_forged_receipt_rejected(&valid, "unsorted requested_observations", |r| {
                r.requested_observations = vec![ObservationKind::Values, ObservationKind::RowOrder];
            });
            assert_forged_receipt_rejected(&valid, "duplicate requested_observations", |r| {
                r.requested_observations = vec![ObservationKind::Values, ObservationKind::Values];
            });
            assert_forged_receipt_rejected(&valid, "cohorts_read exceeds selected segments", |r| {
                r.cohorts_read = r.selected_segment_ids.len() + 1;
            });

            // NUL-containing fields cannot be JCS-signed; verify structural check rejects them
            // directly with ReceiptMismatch (before canonical digest recomputation).
            for (label, mutate) in [
                (
                    "NUL selected_segment_ids",
                    (|r: &mut CheckedSufficientStatsReceipt| {
                        r.selected_segment_ids = vec!["seg\0c1".to_owned()];
                    }) as fn(&mut CheckedSufficientStatsReceipt),
                ),
                ("NUL selected_alternative_id", |r| {
                    r.selected_alternative_id = "alt\0bad".to_owned();
                }),
                ("NUL audience", |r| {
                    r.audience = "audience\0bad".to_owned();
                }),
            ] {
                let mut forged = valid.receipt.clone();
                mutate(&mut forged);
                let res = verify_checked_sufficient_stats_receipt(
                    &forged,
                    &valid.rows,
                    &valid.observed_values,
                );
                assert!(
                    matches!(
                        res,
                        Err(CheckedExecError::Exec(ExecError::ReceiptMismatch { ref reason }))
                        if reason.contains("NUL-free")
                    ),
                    "{label} MUST fail with NUL-free ReceiptMismatch, got {res:?}"
                );
            }
        }

        #[test]
        fn ef05_verify_receipt_rejects_non_hex_digests_and_non_exact_observed_values() {
            // Oracle: F-10 — all receipt digest fields require lowercase 64-hex SHA-256 and
            // observed_values must bind the ExactV1 numeric profile.
            let valid = build_valid_f09_result();
            let d_upper = "A".repeat(64);

            assert_forged_receipt_rejected(&valid, "bad rewrite_digest", |r| {
                r.rewrite_digest = "not-hex".to_owned();
            });
            assert_forged_receipt_rejected(&valid, "bad context_binding_digest", |r| {
                r.context_binding_digest = "not-hex".to_owned();
            });
            assert_forged_receipt_rejected(&valid, "bad footprint_digest", |r| {
                r.footprint_digest = "not-hex".to_owned();
            });
            assert_forged_receipt_rejected(&valid, "bad manifest_digest", |r| {
                r.manifest_digest = "not-hex".to_owned();
            });
            assert_forged_receipt_rejected(&valid, "bad decision_digest", |r| {
                r.decision_digest = "not-hex".to_owned();
            });
            assert_forged_receipt_rejected(&valid, "bad trust_snapshot_digest", |r| {
                r.trust_snapshot_digest = "not-hex".to_owned();
            });
            assert_forged_receipt_rejected(&valid, "bad admission_policy_digest", |r| {
                r.admission_policy_digest = "not-hex".to_owned();
            });
            assert_forged_receipt_rejected(&valid, "uppercase scope_digest", |r| {
                r.scope_digest = d_upper.clone();
            });

            // Non-exact observed_values must also be rejected even when self-signed.
            let mut bad_obs = valid.observed_values.clone();
            bad_obs.numeric_profile_id = KEN_BINARY64_PROFILE_ID.to_owned();
            bad_obs.numeric_profile_digest =
                profile_digest_hex(NumericProfile::Binary64FiniteV1).unwrap();
            bad_obs.observed_values_digest = None;
            let bad_obs_digest = observed_values_digest_hex(&bad_obs).unwrap();
            bad_obs.observed_values_digest = Some(bad_obs_digest.clone());
            let mut bad_obs_receipt = valid.receipt.clone();
            bad_obs_receipt.observed_values_digest = bad_obs_digest;
            resign_sufficient_stats_receipt(&mut bad_obs_receipt);
            let bad_obs_res =
                verify_checked_sufficient_stats_receipt(&bad_obs_receipt, &valid.rows, &bad_obs);
            assert!(
                matches!(
                    bad_obs_res,
                    Err(CheckedExecError::Exec(ExecError::ReceiptMismatch { .. }))
                ),
                "binary64 observed_values MUST be rejected, got {bad_obs_res:?}"
            );
        }

        #[test]
        fn ef05_verify_receipt_rejects_contradictory_rows_and_observed_values() {
            // Oracle: FB-5 — verify_checked_sufficient_stats_receipt must rebuild observed_values
            // from rows and reject contradictory rows (SUM=10) vs observed_values (SUM=999),
            // as well as extra unprojected row columns, even under a freshly self-signed receipt.
            let ir = parse_sql_to_ir(
                "SELECT SUM(success) AS sum_s FROM ab_trials WHERE cohort IN ('c1', 'c2')",
            )
            .unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let valid = exec_two_cohort_grouped(
                &h,
                &ir,
                vec![make_custom_group_stat(BTreeMap::new(), "1", "4", "1")],
                vec![make_custom_group_stat(BTreeMap::new(), "1", "6", "1")],
            )
            .unwrap();
            let tracker = ExactTracker::new(ExactBudget::default());
            assert_eq!(
                valid.rows[0].fields["sum_s"],
                Value::ExactInt(ExactBigInt::from_i128(10, &tracker).unwrap())
            );

            // Construct a valid, self-consistent ObservedValues claiming SUM=999 while rows have SUM=10.
            let mut contradictory_obs = valid.observed_values.clone();
            contradictory_obs.rows[0].values[0] =
                CanonicalValue::ExactInt(ExactInt::parse("999").unwrap());
            contradictory_obs.observed_values_digest = None;
            let obs_999_digest = observed_values_digest_hex(&contradictory_obs).unwrap();
            contradictory_obs.observed_values_digest = Some(obs_999_digest.clone());

            let mut forged_receipt = valid.receipt.clone();
            forged_receipt.observed_values_digest = obs_999_digest;
            forged_receipt.cohort_result_digest = canonical_result_digest_hex(&valid.rows).unwrap();
            resign_sufficient_stats_receipt(&mut forged_receipt);

            let res = verify_checked_sufficient_stats_receipt(
                &forged_receipt,
                &valid.rows,
                &contradictory_obs,
            );
            assert!(
                matches!(
                    res,
                    Err(CheckedExecError::Exec(ExecError::ReceiptMismatch { .. }))
                ),
                "contradictory rows (SUM=10) vs observed_values (SUM=999) MUST be rejected, got {res:?}"
            );

            // Also reject rows containing extra fields absent from observed_values.schema.
            let mut extra_col_rows = valid.rows.clone();
            extra_col_rows[0]
                .fields
                .insert("rogue_col".to_owned(), Value::String("hidden".to_owned()));
            let mut extra_col_receipt = valid.receipt.clone();
            extra_col_receipt.cohort_result_digest =
                canonical_result_digest_hex(&extra_col_rows).unwrap();
            resign_sufficient_stats_receipt(&mut extra_col_receipt);

            let extra_res = verify_checked_sufficient_stats_receipt(
                &extra_col_receipt,
                &extra_col_rows,
                &valid.observed_values,
            );
            assert!(
                matches!(
                    extra_res,
                    Err(CheckedExecError::Exec(ExecError::ReceiptMismatch { .. }))
                ),
                "rows with extra columns absent from observed_values.schema MUST be rejected, got {extra_res:?}"
            );
        }

        #[test]
        fn ef05_verify_receipt_rejects_mutated_observed_values_self_digest() {
            // Oracle: FB-5 — verify_checked_sufficient_stats_receipt must validate observed_values
            // via validate_observed_values and reject a mutated observed_values_digest.
            let valid = build_valid_f09_result();
            let mut mutated_obs = valid.observed_values.clone();
            mutated_obs.observed_values_digest = Some("0".repeat(64));

            let res =
                verify_checked_sufficient_stats_receipt(&valid.receipt, &valid.rows, &mutated_obs);
            assert!(
                matches!(
                    res,
                    Err(CheckedExecError::Exec(ExecError::ReceiptMismatch { .. }))
                ),
                "mutated observed_values.observed_values_digest MUST be rejected, got {res:?}"
            );
        }

        #[test]
        fn ef05_compare_receipts_rejects_mismatched_receipt_for_distinct_evidence_rows() {
            // Oracle: CR-20 / EF05 — compare_receipts_values_and_derivation must verify each
            // (receipt, rows) pair before comparing digests; passing the left receipt for right
            // rows with unchanged values and distinct evidence_refs must fail rather than falsely
            // claiming ValuesAndEvidenceEqual.
            let fixture = load_f09_fixture();
            let ir = parse_sql_to_ir(fixture["golden"]["sql"].as_str().unwrap()).unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let ir_digest = ken_compiler::query_ir_digest_hex(&ir).unwrap();

            let direct_rows = run_direct_rows(&ir, &ir_digest, fixture_raw_rows(&fixture, None));
            let alt_rows =
                run_direct_rows(&ir, &ir_digest, fixture_raw_rows(&fixture, Some("repub")));
            let plan = ken_compiler::AdmittedPlan {
                query_ir_digest: ir_digest,
                cut_digest: CUT_DIGEST.to_owned(),
                catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                obligations: vec![],
            };
            let exec_ctx = ExecContext::with_scopes(["ab_trials"]);
            let r1 = ken_exec::emit_derivation_receipt(
                &plan,
                &ir,
                &exec_ctx,
                &direct_rows,
                default_metadata(),
            )
            .unwrap();
            let schema = derive_query_output_schema(&ir, &h.catalog, &h.field_types).unwrap();

            let right_mismatch = compare_receipts_values_and_derivation(
                &direct_rows,
                &r1,
                &alt_rows,
                &r1,
                &schema,
                OrderSemantics::UnorderedBag,
            );
            assert!(
                matches!(right_mismatch, Err(ExecError::ReceiptMismatch { .. })),
                "right rows with distinct evidence_refs paired with left receipt MUST be rejected, got {right_mismatch:?}"
            );

            let left_mismatch = compare_receipts_values_and_derivation(
                &alt_rows,
                &r1,
                &direct_rows,
                &r1,
                &schema,
                OrderSemantics::UnorderedBag,
            );
            assert!(
                matches!(left_mismatch, Err(ExecError::ReceiptMismatch { .. })),
                "left rows with distinct evidence_refs paired with right receipt MUST be rejected, got {left_mismatch:?}"
            );
        }

        #[test]
        fn ef05_compare_receipts_rejects_invalid_receipt_version() {
            // Oracle: CR-20 / EF05 — compare_receipts_values_and_derivation must reject a receipt
            // carrying an unsupported version on either side via verify_derivation_receipt.
            let fixture = load_f09_fixture();
            let ir = parse_sql_to_ir(fixture["golden"]["sql"].as_str().unwrap()).unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let ir_digest = ken_compiler::query_ir_digest_hex(&ir).unwrap();

            let direct_rows = run_direct_rows(&ir, &ir_digest, fixture_raw_rows(&fixture, None));
            let plan = ken_compiler::AdmittedPlan {
                query_ir_digest: ir_digest,
                cut_digest: CUT_DIGEST.to_owned(),
                catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                obligations: vec![],
            };
            let exec_ctx = ExecContext::with_scopes(["ab_trials"]);
            let valid_receipt = ken_exec::emit_derivation_receipt(
                &plan,
                &ir,
                &exec_ctx,
                &direct_rows,
                default_metadata(),
            )
            .unwrap();
            let mut bad_version = valid_receipt.clone();
            bad_version.version = "ken.derivation-receipt/v999".to_owned();
            let schema = derive_query_output_schema(&ir, &h.catalog, &h.field_types).unwrap();

            let left_res = compare_receipts_values_and_derivation(
                &direct_rows,
                &bad_version,
                &direct_rows,
                &valid_receipt,
                &schema,
                OrderSemantics::UnorderedBag,
            );
            assert!(
                matches!(left_res, Err(ExecError::ReceiptMismatch { .. })),
                "invalid left receipt version MUST be rejected, got {left_res:?}"
            );

            let right_res = compare_receipts_values_and_derivation(
                &direct_rows,
                &valid_receipt,
                &direct_rows,
                &bad_version,
                &schema,
                OrderSemantics::UnorderedBag,
            );
            assert!(
                matches!(right_res, Err(ExecError::ReceiptMismatch { .. })),
                "invalid right receipt version MUST be rejected, got {right_res:?}"
            );
        }

        #[test]
        fn ef05_compare_receipts_rejects_tampered_derivation_digest() {
            // Oracle: CR-20 / EF05 — compare_receipts_values_and_derivation must reject a receipt
            // whose derivation_digest does not match its semantic inputs on either side.
            let fixture = load_f09_fixture();
            let ir = parse_sql_to_ir(fixture["golden"]["sql"].as_str().unwrap()).unwrap();
            let h = Harness::exact(BTreeSet::from([ObservationKind::Values]));
            let ir_digest = ken_compiler::query_ir_digest_hex(&ir).unwrap();

            let direct_rows = run_direct_rows(&ir, &ir_digest, fixture_raw_rows(&fixture, None));
            let plan = ken_compiler::AdmittedPlan {
                query_ir_digest: ir_digest,
                cut_digest: CUT_DIGEST.to_owned(),
                catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
                obligations: vec![],
            };
            let exec_ctx = ExecContext::with_scopes(["ab_trials"]);
            let valid_receipt = ken_exec::emit_derivation_receipt(
                &plan,
                &ir,
                &exec_ctx,
                &direct_rows,
                default_metadata(),
            )
            .unwrap();
            let mut tampered = valid_receipt.clone();
            tampered.derivation_digest = "0".repeat(64);
            let schema = derive_query_output_schema(&ir, &h.catalog, &h.field_types).unwrap();

            let left_res = compare_receipts_values_and_derivation(
                &direct_rows,
                &tampered,
                &direct_rows,
                &valid_receipt,
                &schema,
                OrderSemantics::UnorderedBag,
            );
            assert!(
                matches!(left_res, Err(ExecError::ReceiptMismatch { .. })),
                "tampered left derivation_digest MUST be rejected, got {left_res:?}"
            );

            let right_res = compare_receipts_values_and_derivation(
                &direct_rows,
                &valid_receipt,
                &direct_rows,
                &tampered,
                &schema,
                OrderSemantics::UnorderedBag,
            );
            assert!(
                matches!(right_res, Err(ExecError::ReceiptMismatch { .. })),
                "tampered right derivation_digest MUST be rejected, got {right_res:?}"
            );
        }
    }
}
