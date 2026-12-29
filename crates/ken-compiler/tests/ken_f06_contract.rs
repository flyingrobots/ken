//! Contract tests for `F06` — prove complete coverage for the selected population (`EF02`, `EF03`).
//!
//! Structured into `ken_f06_contract::golden` and `ken_f06_contract::boundary` so
//! `cargo test --test ken_f06_contract`, `cargo test ken_f06_contract::golden`, and
//! `cargo test ken_f06_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f06_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_canon::ExactInt;
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageGapKind, CoveragePlanProposal, CoverageRejectionKind,
        CoverageSolveOutcome, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget,
        SegmentContentAdapter, SegmentContentQuery, SegmentContentResult, SegmentRow,
        VerifiedSegmentClaim, VerifyAndSolveRequest, evaluate_proposal_rows, solve_coverage,
        verify_and_solve_coverage,
    };
    use ken_compiler::domain::{DomainBudget, DomainNormalization, solve_query_demand};
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageDecisionStatus,
        CoverageManifest, CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind,
        EvidenceLimits, EvidenceSubject, FieldEquality, FieldInterval, FieldNullConstraint,
        NullConstraintKind, ObservationKind, PopulationDomain, SegmentDescriptor, TemporalAxis,
        TypedFieldRef, WitnessCheckResult, decision_digest_hex, manifest_digest_hex,
        validate_coverage_decision, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintRequest;
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
        TrustedKey, UtcTimestamp, WitnessGapReason, WitnessProof, WitnessRejectionReason,
        WitnessVerificationOutcome, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        DEFAULT_EXECUTION_PROFILE, FieldMeta, Layer, MeasureLaw, RelationMeta, SemanticType,
        TemporalRole, parse_sql_to_ir,
    };
    use ken_numeric::EXACT_PROFILE_ID;
    use serde::Deserialize;
    use serde_json::Value;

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
    const COMPANION_CATALOG_DIGEST: &str =
        "4444444444444444444444444444444444444444444444444444444444444444";
    const NUMERIC_PROFILE_DIGEST: &str =
        "5555555555555555555555555555555555555555555555555555555555555555";
    const ADMISSION_POLICY_DIGEST: &str =
        "6666666666666666666666666666666666666666666666666666666666666666";

    const ISSUER_ID: &str = "ken.trusted-attester/v1";
    const REVOKED_ISSUER_ID: &str = "ken.revoked-attester/v1";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const AUDIENCE_INTERNAL: &str = "audience:internal-analytics";
    const POPULATION_SCOPE: &str = "repo=flyingrobots/ken;layer=silver";

    const ACTIVE_KEY_ID: &str = "key-f06-active-2026";
    const ACTIVE_SECRET_HEX: &str =
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const REVOKED_KEY_ID: &str = "key-f06-revoked-2025";
    const REVOKED_SECRET_HEX: &str =
        "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn gh_profile_catalog() -> BTreeMap<String, RelationMeta> {
        let path = repo_root().join("fixtures/gh-profile/catalog_v2.json");
        let raw = fs::read_to_string(&path).expect("read catalog_v2.json");
        let doc: Value = serde_json::from_str(&raw).expect("parse catalog_v2.json");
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
                        quantity_kind: st["quantityKind"]
                            .as_str()
                            .expect("quantityKind")
                            .to_owned(),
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

    fn frozen_cut_rows() -> Vec<SegmentRow> {
        let path = repo_root().join("fixtures/gh-profile/frozen_cut.json");
        let raw = fs::read_to_string(&path).expect("read frozen_cut.json");
        let doc: Value = serde_json::from_str(&raw).expect("parse frozen_cut.json");
        let mut out = Vec::new();
        for row in doc["rows"].as_array().expect("rows array") {
            let mut values = BTreeMap::new();
            values.insert(
                "day".to_owned(),
                CanonicalValue::String(row["day"].as_str().expect("day").to_owned()),
            );
            values.insert(
                "repo".to_owned(),
                CanonicalValue::String(row["repo"].as_str().expect("repo").to_owned()),
            );
            values.insert(
                "observed_at".to_owned(),
                CanonicalValue::String(
                    row["observed_at"].as_str().expect("observed_at").to_owned(),
                ),
            );
            values.insert(
                "commits".to_owned(),
                CanonicalValue::ExactInt(
                    ExactInt::parse(&row["commits"].as_i64().expect("commits").to_string())
                        .expect("exact int"),
                ),
            );
            values.insert(
                "views".to_owned(),
                CanonicalValue::ExactInt(
                    ExactInt::parse(&row["views"].as_i64().expect("views").to_string())
                        .expect("exact int"),
                ),
            );
            if let Some(c) = row["clones"].as_i64() {
                values.insert(
                    "clones".to_owned(),
                    CanonicalValue::ExactInt(
                        ExactInt::parse(&c.to_string()).expect("clones exact int"),
                    ),
                );
            } else {
                values.insert("clones".to_owned(), CanonicalValue::Null);
            }
            out.push(SegmentRow { values });
        }
        out
    }

    fn catalog_pair() -> PinnedCatalogPair {
        PinnedCatalogPair::new(BASE_CATALOG_DIGEST, COMPANION_CATALOG_DIGEST)
            .expect("pinned catalog pair")
    }

    fn scope_binding() -> ScopeBinding {
        ScopeBinding::new(AUDIENCE_INTERNAL, POPULATION_SCOPE).expect("scope binding")
    }

    fn subject_for_cut(cut_digest: &str) -> EvidenceSubject {
        let pair = catalog_pair();
        let scope = scope_binding();
        EvidenceSubject {
            provider_kind: "parley-vous".to_owned(),
            namespace: "flyingrobots/ken".to_owned(),
            native_cut_digest: cut_digest.to_owned(),
            resolver_version: "ken.resolver/v1".to_owned(),
            catalog_digest: pair.base_catalog_digest().to_owned(),
            evidence_catalog_digest: Some(pair.evidence_catalog_digest().to_owned()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: NUMERIC_PROFILE_DIGEST.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        }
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

    fn ken_row(day: &str, views: i64) -> SegmentRow {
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
        values.insert(
            "commits".to_owned(),
            CanonicalValue::ExactInt(ExactInt::parse("1").expect("commits")),
        );
        values.insert(
            "clones".to_owned(),
            CanonicalValue::ExactInt(ExactInt::parse("0").expect("clones")),
        );
        values.insert(
            "observed_at".to_owned(),
            CanonicalValue::String(format!("{day}T12:05:00Z")),
        );
        SegmentRow { values }
    }

    fn ken_day_domain(lower: &str, upper: &str) -> PopulationDomain {
        PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "repo".to_owned(),
                value: CanonicalValue::String("flyingrobots/ken".to_owned()),
            }],
            key_sets: vec![],
            intervals: vec![FieldInterval {
                field_id: "day".to_owned(),
                lower_inclusive: Some(CanonicalValue::String(lower.to_owned())),
                upper_exclusive: Some(CanonicalValue::String(upper.to_owned())),
            }],
            null_constraints: vec![],
            temporal_role: Some(TemporalRole::EventTime),
            unrestricted: false,
        }
    }

    fn build_trust_env() -> (TrustSnapshot, String, OfflineTrustVerifier) {
        let mut verifier = OfflineTrustVerifier::new();
        let active_key_digest = verifier
            .register_key(ACTIVE_KEY_ID, KEN_HMAC_SHA256_ALG, ACTIVE_SECRET_HEX)
            .expect("register active key");
        let revoked_key_digest = verifier
            .register_key(REVOKED_KEY_ID, KEN_HMAC_SHA256_ALG, REVOKED_SECRET_HEX)
            .expect("register revoked key");

        let scope = AuthorityScope {
            allowed_authority_kinds: vec![AuthorityKind::Attested, AuthorityKind::Reconstructed],
            allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
            allowed_providers: vec!["parley-vous".to_owned()],
            allowed_namespaces: vec!["flyingrobots/ken".to_owned()],
            allowed_audiences: vec![AUDIENCE_INTERNAL.to_owned()],
            allowed_layers: vec![Layer::Bronze, Layer::Silver, Layer::Gold],
            allowed_relations: vec!["gh_profile_repo_daily".to_owned()],
            allowed_claim_kinds: vec![
                CompletenessKind::CompleteRange,
                CompletenessKind::CompleteRelation,
                CompletenessKind::CompleteKeySet,
                CompletenessKind::EmptyCompleteRange,
                CompletenessKind::ResolutionHistory,
            ],
            allowed_scope_digests: vec![],
        };

        let mut snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "trust-f06-v1".to_owned(),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![
                TrustedAuthority {
                    issuer_id: ISSUER_ID.to_owned(),
                    scope: scope.clone(),
                    pinned_keys: vec![
                        TrustedKey {
                            key_id: ACTIVE_KEY_ID.to_owned(),
                            algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                            key_digest: active_key_digest,
                            status: KeyStatus::Active,
                        },
                        TrustedKey {
                            key_id: REVOKED_KEY_ID.to_owned(),
                            algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                            key_digest: revoked_key_digest,
                            status: KeyStatus::Revoked,
                        },
                    ],
                    valid_from: Some(VALID_FROM.to_owned()),
                    valid_until: Some(VALID_UNTIL.to_owned()),
                    revoked: false,
                },
                TrustedAuthority {
                    issuer_id: REVOKED_ISSUER_ID.to_owned(),
                    scope,
                    pinned_keys: vec![],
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
        snapshot.snapshot_digest = Some(digest.clone());
        (snapshot, digest, verifier)
    }

    struct SegmentSpecInput {
        segment_id: String,
        layer: Layer,
        fields: Vec<TypedFieldRef>,
        domain: PopulationDomain,
        temporal_axis: Option<TemporalAxis>,
        completeness_kind: CompletenessKind,
        rows: Vec<SegmentRow>,
    }

    struct BuiltManifestBundle {
        manifest: CoverageManifest,
        claims: BTreeMap<String, ClaimVerificationInput>,
        store: CutBoundSegmentStore,
    }

    fn build_attested_bundle(
        subject: &EvidenceSubject,
        snapshot_digest: &str,
        specs: Vec<SegmentSpecInput>,
    ) -> BuiltManifestBundle {
        let mut store = CutBoundSegmentStore::new(
            &subject.provider_kind,
            &subject.namespace,
            &subject.native_cut_digest,
        )
        .expect("cut-bound store");

        let mut segments = Vec::new();
        let mut coverage_claims = Vec::new();
        let mut claims = BTreeMap::new();

        for spec in specs {
            let (content_digest, byte_length) = store
                .register_segment_rows(&spec.segment_id, spec.rows)
                .expect("register segment rows");

            let seg = SegmentDescriptor {
                segment_id: spec.segment_id.clone(),
                layer: spec.layer,
                relation: "gh_profile_repo_daily".to_owned(),
                grain: vec!["day".to_owned(), "repo".to_owned()],
                fields: spec.fields,
                domain: spec.domain.clone(),
                temporal_axis: spec.temporal_axis,
                completeness_kind: spec.completeness_kind,
                content_ref: ContentRef::Local {
                    content_digest: content_digest.clone(),
                    byte_length,
                },
            };

            let mut witness = CoverageWitness {
                format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                witness_id: format!("wit-{}", spec.segment_id),
                subject: subject.clone(),
                layer: spec.layer,
                relation: "gh_profile_repo_daily".to_owned(),
                claim_kind: spec.completeness_kind,
                domain: spec.domain,
                check_result: WitnessCheckResult::Verified,
                covered_content_digests: vec![content_digest],
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: ISSUER_ID.to_owned(),
                    verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                    trust_snapshot_digest: Some(snapshot_digest.to_owned()),
                    valid_from: Some(VALID_FROM.to_owned()),
                    valid_until: Some(VALID_UNTIL.to_owned()),
                },
                instantiated_requirement_digest: None,
                derivation_digest: None,
                witness_digest: None,
                signatures: vec![],
                metadata: None,
            };
            let w_digest = witness_digest_hex(&witness).expect("witness digest");
            witness.witness_digest = Some(w_digest.clone());

            let proof = OfflineTrustVerifier::sign_attestation(
                &witness,
                snapshot_digest,
                AUDIENCE_INTERNAL,
                ACTIVE_KEY_ID,
                KEN_HMAC_SHA256_ALG,
                ACTIVE_SECRET_HEX,
            )
            .expect("sign attestation");

            let claim_id = format!("claim-{}", spec.segment_id);
            coverage_claims.push(CoverageClaim {
                claim_id: claim_id.clone(),
                segment_id: spec.segment_id,
                witness_digest: Some(w_digest),
                establishment_kind: EstablishmentKind::Attested,
            });
            claims.insert(
                claim_id,
                ClaimVerificationInput {
                    witness,
                    proof: WitnessProof::Attestation(proof),
                },
            );
            segments.push(seg);
        }

        let mut manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments,
            coverage_claims,
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        let m_digest = manifest_digest_hex(&manifest).expect("manifest digest");
        manifest.manifest_digest = Some(m_digest);

        BuiltManifestBundle {
            manifest,
            claims,
            store,
        }
    }

    fn normalize_sql(sql: &str, subject: &EvidenceSubject) -> DomainNormalization {
        let catalog = gh_profile_catalog();
        let ir = parse_sql_to_ir(sql).expect("parse SQL");
        let req = FootprintRequest::query(subject, &catalog, vec![ObservationKind::Values]);
        solve_query_demand(&ir, &req, &DomainBudget::DEFAULT).expect("normalize demand")
    }

    fn run_end_to_end(
        norm: &DomainNormalization,
        bundle: &BuiltManifestBundle,
        snapshot: &TrustSnapshot,
        snapshot_digest: &str,
        verifier: &OfflineTrustVerifier,
        budget: ProofBudget,
    ) -> CoverageSolveOutcome {
        let catalog = gh_profile_catalog();
        let pair = catalog_pair();
        let scope = scope_binding();
        let config = CoverageSolverConfig {
            admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: snapshot_digest.to_owned(),
            proof_budget: budget,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let outcome = verify_and_solve_coverage(
            &VerifyAndSolveRequest {
                footprint: &norm.footprint,
                manifest: &bundle.manifest,
                claim_inputs: &bundle.claims,
                trust_snapshot: snapshot,
                catalog_pair: &pair,
                audience: AUDIENCE_INTERNAL,
                scope_binding: Some(&scope),
                evaluation_time: UtcTimestamp::parse(EVAL_TIME).expect("eval time"),
                live_revocation_verified: false,
                catalog: &catalog,
                config: &config,
            },
            verifier,
            &bundle.store,
        )
        .expect("solver must return a valid outcome");

        validate_coverage_decision(outcome.decision(), &EvidenceLimits::DEFAULT)
            .expect("emitted CoverageDecision must validate canonically");
        let recomputed = decision_digest_hex(outcome.decision()).expect("decision digest");
        assert_eq!(outcome.decision_digest(), recomputed);
        assert_eq!(
            outcome.decision().decision_digest.as_deref(),
            Some(recomputed.as_str())
        );
        outcome
    }

    fn sum_proposal_views(proposal: &CoveragePlanProposal, store: &CutBoundSegmentStore) -> i64 {
        let mut total = 0i64;
        for req_plan in &proposal.requirement_plans {
            let rows = evaluate_proposal_rows(proposal, &req_plan.requirement_id, store)
                .expect("evaluate proposal rows via cut-bound store");
            for row in rows {
                if let Some(CanonicalValue::ExactInt(v)) = row.values.get("views") {
                    total += v.as_str().parse::<i64>().expect("parse views");
                }
            }
        }
        total
    }

    /// Independent reference calendar bitmap oracle (shares zero solver code).
    /// Maps each day in `demanded_days` to the minimum UTF-8 `segment_id` covering it.
    fn independent_calendar_bitmap_oracle(
        demanded_days: &[&str],
        segments: &[(&str, &str, &str)],
    ) -> Result<BTreeMap<String, String>, Vec<String>> {
        let mut selected = BTreeMap::new();
        let mut missing = Vec::new();
        for &day in demanded_days {
            let mut covering: Vec<&str> = segments
                .iter()
                .filter(|(_, lo, hi)| day >= *lo && day < *hi)
                .map(|(id, _, _)| *id)
                .collect();
            covering.sort_unstable();
            if let Some(&winner) = covering.first() {
                selected.insert(day.to_owned(), winner.to_owned());
            } else {
                missing.push(day.to_owned());
            }
        }
        if missing.is_empty() {
            Ok(selected)
        } else {
            Err(missing)
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        cases: Vec<FixtureCase>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureCase {
        id: String,
        sql: String,
        cut: String,
        segments: Vec<FixtureSegment>,
        expected_status: String,
        expected_views_sum: Option<i64>,
        expected_suppliers: Option<Vec<String>>,
        expected_gap_lower: Option<String>,
        expected_gap_upper: Option<String>,
        expected_rejection_code: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureSegment {
        segment_id: String,
        completeness_kind: CompletenessKind,
        lower_inclusive: String,
        upper_exclusive: String,
        rows: Vec<FixtureRow>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureRow {
        day: String,
        repo: String,
        views: i64,
    }

    mod golden {
        use super::*;

        #[test]
        fn two_day_gh_profile_fixture_establishes_330_views() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            // Slice rows directly from the frozen gh-profile fixture for KEN on days 1 & 2.
            let ken_rows: Vec<SegmentRow> = frozen_cut_rows()
                .into_iter()
                .filter(|r| {
                    r.values.get("repo")
                        == Some(&CanonicalValue::String("flyingrobots/ken".to_owned()))
                })
                .collect();
            assert_eq!(ken_rows.len(), 2, "frozen fixture has exactly two KEN days");

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-gh-ken-days-01-02".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: ken_day_domain("2026-01-01", "2026-01-03"),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: ken_rows,
                }],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            let proposal = outcome
                .proposal()
                .expect("Established outcome must yield a plan proposal");
            assert_eq!(proposal.selected_alternative_id, "alt-partitioned-coverage");
            assert_eq!(
                proposal.selected_segment_ids,
                vec!["seg-gh-ken-days-01-02".to_owned()]
            );

            // Compare selected segment IDs against independent calendar bitmap oracle.
            let expected_bitmap = independent_calendar_bitmap_oracle(
                &["2026-01-01", "2026-01-02"],
                &[("seg-gh-ken-days-01-02", "2026-01-01", "2026-01-03")],
            )
            .expect("bitmap covered");
            let expected_ids: BTreeSet<String> = expected_bitmap.into_values().collect();
            let actual_ids: BTreeSet<String> =
                proposal.selected_segment_ids.iter().cloned().collect();
            assert_eq!(actual_ids, expected_ids);

            // Evaluate the established partition via the cut-bound adapter: 240 + 90 = 330.
            assert_eq!(sum_proposal_views(proposal, &bundle.store), 330);
        }

        #[test]
        fn three_day_query_requires_witness_even_when_observed_total_remains_330() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            // Even though all observed KEN rows in frozen_cut.json sum to 330,
            // coverage is only attested for [2026-01-01, 2026-01-03).
            let ken_rows: Vec<SegmentRow> = frozen_cut_rows()
                .into_iter()
                .filter(|r| {
                    r.values.get("repo")
                        == Some(&CanonicalValue::String("flyingrobots/ken".to_owned()))
                })
                .collect();

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-gh-ken-days-01-02".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: ken_day_domain("2026-01-01", "2026-01-03"),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: ken_rows,
                }],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(
                outcome.proposal().is_none(),
                "incomplete coverage must never return a plan proposal"
            );
            assert!(outcome.decision().selected_alternative_id.is_none());

            let gap = outcome
                .gaps()
                .iter()
                .find(|g| g.kind == CoverageGapKind::MissingRangeCoverage)
                .expect("explicit missing range gap required");
            let gap_dom = gap.uncovered_domain.as_ref().expect("uncovered domain");
            let day_iv = gap_dom
                .intervals
                .iter()
                .find(|iv| iv.field_id == "day")
                .expect("day gap interval");
            assert_eq!(
                day_iv.lower_inclusive,
                Some(CanonicalValue::String("2026-01-03".to_owned()))
            );
            assert_eq!(
                day_iv.upper_exclusive,
                Some(CanonicalValue::String("2026-01-04".to_owned()))
            );
        }

        #[test]
        fn three_day_query_with_empty_complete_day_three_witness_establishes_330() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-ken-days-01-02".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-ken-day-03-empty".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-03", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::EmptyCompleteRange,
                        rows: vec![],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            let proposal = outcome.proposal().expect("proposal");
            assert_eq!(
                proposal.selected_segment_ids,
                vec![
                    "seg-ken-day-03-empty".to_owned(),
                    "seg-ken-days-01-02".to_owned()
                ]
            );
            assert_eq!(sum_proposal_views(proposal, &bundle.store), 330);
        }

        #[test]
        fn three_day_query_hypothetical_cut2_establishes_400_and_rejects_cut1_reuse() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject_cut2 = subject_for_cut(CUT2_DIGEST);
            let norm_cut2 = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject_cut2);

            // Cut-1 manifest cannot be reused for Cut-2 footprint.
            let subject_cut1 = subject_for_cut(CUT1_DIGEST);
            let cut1_bundle = build_attested_bundle(
                &subject_cut1,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-ken-days-01-02".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: ken_day_domain("2026-01-01", "2026-01-03"),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                }],
            );
            let reused = run_end_to_end(
                &norm_cut2,
                &cut1_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(reused.status(), CoverageDecisionStatus::Rejected);
            assert!(reused.rejections().iter().any(|r| matches!(
                r.kind,
                CoverageRejectionKind::SubjectBindingMismatch {
                    field: "nativeCutDigest"
                }
            )));

            // Properly bound Cut-2 witnesses with the hypothetical 70-view day 3 establish 400.
            let cut2_bundle = build_attested_bundle(
                &subject_cut2,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-ken-days-01-02".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-ken-day-03-70".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-03", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-03", 70)],
                    },
                ],
            );
            let outcome = run_end_to_end(
                &norm_cut2,
                &cut2_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            let proposal = outcome.proposal().expect("proposal");
            assert_eq!(sum_proposal_views(proposal, &cut2_bundle.store), 400);
        }

        #[test]
        fn adjacent_partitions_combine_and_match_independent_calendar_bitmap() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-day-01".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-02"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-day-02".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 90)],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            let proposal = outcome.proposal().expect("proposal");
            let expected_bitmap = independent_calendar_bitmap_oracle(
                &["2026-01-01", "2026-01-02"],
                &[
                    ("seg-day-01", "2026-01-01", "2026-01-02"),
                    ("seg-day-02", "2026-01-02", "2026-01-03"),
                ],
            )
            .expect("bitmap covered");
            let expected_ids: Vec<String> = expected_bitmap
                .values()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            assert_eq!(proposal.selected_segment_ids, expected_ids);
            assert_eq!(sum_proposal_views(proposal, &bundle.store), 330);
        }

        #[test]
        fn full_relation_complete_segment_establishes_fallback_or_partition() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            // Full unrestricted Silver relation segment from frozen_cut.json (contains all repos).
            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-full-silver-cut1".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: PopulationDomain {
                        equalities: vec![],
                        key_sets: vec![],
                        intervals: vec![],
                        null_constraints: vec![],
                        temporal_role: None,
                        unrestricted: true,
                    },
                    temporal_axis: None,
                    completeness_kind: CompletenessKind::CompleteRelation,
                    rows: frozen_cut_rows(),
                }],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            let proposal = outcome.proposal().expect("proposal");
            assert_eq!(
                proposal.selected_segment_ids,
                vec!["seg-full-silver-cut1".to_owned()]
            );
            // Only flyingrobots/ken rows in [01-01, 01-03) are evaluated -> 330 (not bunny/wesley/parley).
            assert_eq!(sum_proposal_views(proposal, &bundle.store), 330);
        }

        fn assert_fixture_case_outcome(
            case: FixtureCase,
            outcome: &CoverageSolveOutcome,
            store: &CutBoundSegmentStore,
        ) {
            match case.expected_status.as_str() {
                "established" => {
                    assert_eq!(
                        outcome.status(),
                        CoverageDecisionStatus::Established,
                        "case {} expected Established",
                        case.id
                    );
                    let proposal = outcome.proposal().expect("proposal");
                    if let Some(expected_sum) = case.expected_views_sum {
                        assert_eq!(
                            sum_proposal_views(proposal, store),
                            expected_sum,
                            "case {} views sum mismatch",
                            case.id
                        );
                    }
                    if let Some(expected_suppliers) = case.expected_suppliers {
                        assert_eq!(
                            proposal.selected_segment_ids, expected_suppliers,
                            "case {} selected suppliers mismatch",
                            case.id
                        );
                    }
                }
                "requiresEvidence" => {
                    assert_eq!(
                        outcome.status(),
                        CoverageDecisionStatus::RequiresEvidence,
                        "case {} expected RequiresEvidence",
                        case.id
                    );
                    assert!(outcome.proposal().is_none());
                    if let (Some(lo), Some(hi)) = (case.expected_gap_lower, case.expected_gap_upper)
                    {
                        let found_gap = outcome.gaps().iter().any(|g| {
                            g.uncovered_domain.as_ref().is_some_and(|dom| {
                                dom.intervals.iter().any(|iv| {
                                    iv.field_id == "day"
                                        && iv.lower_inclusive
                                            == Some(CanonicalValue::String(lo.clone()))
                                        && iv.upper_exclusive
                                            == Some(CanonicalValue::String(hi.clone()))
                                })
                            })
                        });
                        assert!(
                            found_gap,
                            "case {} missing expected gap [{lo}, {hi}); gaps={:?}",
                            case.id,
                            outcome.gaps()
                        );
                    }
                }
                "rejected" => {
                    assert_eq!(
                        outcome.status(),
                        CoverageDecisionStatus::Rejected,
                        "case {} expected Rejected",
                        case.id
                    );
                    assert!(outcome.proposal().is_none());
                    if let Some(code) = case.expected_rejection_code {
                        assert!(
                            outcome
                                .rejections()
                                .iter()
                                .any(|r| r.kind.reason_code() == code),
                            "case {} expected rejection code {code}; got {:?}",
                            case.id,
                            outcome.rejections()
                        );
                    }
                }
                other => panic!("unknown expectedStatus {other}"),
            }
        }

        #[test]
        fn fixture_ef02_ef03_containment_cases_all_match_specification() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let path = repo_root().join("fixtures/footprint/ef02_ef03_containment_cases.json");
            let raw = fs::read_to_string(&path).expect("read ef02_ef03_containment_cases.json");
            let fixture: FixtureFile =
                serde_json::from_str(&raw).expect("parse ef02_ef03_containment_cases.json");
            assert!(!fixture.cases.is_empty(), "fixture must have cases");

            for case in fixture.cases {
                let cut_digest = match case.cut.as_str() {
                    "cut1" => CUT1_DIGEST,
                    "cut2" => CUT2_DIGEST,
                    other => panic!("unexpected cut {other} in case {}", case.id),
                };
                let subject = subject_for_cut(cut_digest);
                let norm = normalize_sql(&case.sql, &subject);
                let specs: Vec<SegmentSpecInput> = case
                    .segments
                    .iter()
                    .map(|s| {
                        let rows = s
                            .rows
                            .iter()
                            .map(|r| {
                                let mut row = ken_row(&r.day, r.views);
                                row.values.insert(
                                    "repo".to_owned(),
                                    CanonicalValue::String(r.repo.clone()),
                                );
                                row
                            })
                            .collect();
                        SegmentSpecInput {
                            segment_id: s.segment_id.clone(),
                            layer: Layer::Silver,
                            fields: silver_repo_daily_fields(),
                            domain: ken_day_domain(&s.lower_inclusive, &s.upper_exclusive),
                            temporal_axis: Some(TemporalAxis {
                                field_id: "day".to_owned(),
                                temporal_role: TemporalRole::EventTime,
                            }),
                            completeness_kind: s.completeness_kind,
                            rows,
                        }
                    })
                    .collect();
                let bundle = build_attested_bundle(&subject, &snap_digest, specs);
                let outcome = run_end_to_end(
                    &norm,
                    &bundle,
                    &snapshot,
                    &snap_digest,
                    &verifier,
                    ProofBudget::DEFAULT,
                );
                assert_fixture_case_outcome(case, &outcome, &bundle.store);
            }
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn duplicate_compatible_interval_contributes_once_using_canonical_segment_order() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            let rows = vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)];
            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-zeta".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: rows.clone(),
                    },
                    SegmentSpecInput {
                        segment_id: "seg-alpha".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows,
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            let proposal = outcome.proposal().expect("proposal");
            assert_eq!(
                proposal.selected_segment_ids,
                vec!["seg-alpha".to_owned()],
                "duplicate compatible interval must select only lowest UTF-8 segment_id"
            );
            assert_eq!(
                proposal.requirement_plans[0].assignments.len(),
                1,
                "single cell must have single supplier"
            );
            assert_eq!(
                proposal.requirement_plans[0].assignments[0].redundant_segment_ids,
                vec!["seg-zeta".to_owned()]
            );
            // Must NOT double-count into 660!
            assert_eq!(sum_proposal_views(proposal, &bundle.store), 330);
        }

        #[test]
        fn partial_compatible_overlap_partitions_endpoints_and_counts_middle_cell_once() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT2_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            // seg-b covers [01-01, 01-03); seg-a covers [01-02, 01-04).
            // They agree on the overlap [01-02, 01-03) (views = 90).
            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-b-days12".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-a-days23".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 90), ken_row("2026-01-03", 70)],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
            let proposal = outcome.proposal().expect("proposal");
            let assignments = &proposal.requirement_plans[0].assignments;
            assert_eq!(
                assignments.len(),
                3,
                "must partition at all endpoints into 3 disjoint cells"
            );
            assert_eq!(assignments[0].supplier_segment_id, "seg-b-days12");
            assert_eq!(
                assignments[1].supplier_segment_id, "seg-a-days23",
                "overlap cell [01-02, 01-03) must pick canonical lowest UTF-8 segment_id"
            );
            assert_eq!(
                assignments[1].redundant_segment_ids,
                vec!["seg-b-days12".to_owned()]
            );
            assert_eq!(assignments[2].supplier_segment_id, "seg-a-days23");
            // 240 + 90 + 70 = 400 (NOT double-counted 490!).
            assert_eq!(sum_proposal_views(proposal, &bundle.store), 400);
        }

        #[test]
        fn conflicting_overlap_rejects_and_never_falls_back() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT2_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            // Day 2 disagrees: 90 vs 95!
            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-a".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-b".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 95), ken_row("2026-01-03", 70)],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(outcome.proposal().is_none());
            assert!(outcome.rejections().iter().any(|r| matches!(
                &r.kind,
                CoverageRejectionKind::ConflictingOverlap {
                    left_segment_id,
                    right_segment_id,
                    ..
                } if left_segment_id == "seg-a" && right_segment_id == "seg-b"
            )));
        }

        #[test]
        fn empty_complete_range_conflicting_with_nonempty_overlap_rejects() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-a-days12".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-b-day2-empty".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::EmptyCompleteRange,
                        rows: vec![],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(
                outcome
                    .rejections()
                    .iter()
                    .any(|r| matches!(r.kind, CoverageRejectionKind::ConflictingOverlap { .. }))
            );
        }

        #[test]
        fn missing_interior_day_blocks_with_exact_middle_gap() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT2_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-day-01".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-02"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-day-03".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-03", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-03", 70)],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(outcome.proposal().is_none());
            let gap = outcome
                .gaps()
                .iter()
                .find(|g| g.kind == CoverageGapKind::MissingRangeCoverage)
                .expect("missing interior range gap");
            let dom = gap.uncovered_domain.as_ref().expect("gap domain");
            let iv = dom
                .intervals
                .iter()
                .find(|i| i.field_id == "day")
                .expect("day interval");
            assert_eq!(
                iv.lower_inclusive,
                Some(CanonicalValue::String("2026-01-02".to_owned()))
            );
            assert_eq!(
                iv.upper_exclusive,
                Some(CanonicalValue::String("2026-01-03".to_owned()))
            );
        }

        #[test]
        fn unsupported_projection_stitching_is_rejected() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let sql = "\
                SELECT repo, SUM(views) AS views, SUM(commits) AS commits \
                FROM gh_profile_repo_daily \
                WHERE repo = 'flyingrobots/ken' \
                  AND day >= '2026-01-01' AND day < '2026-01-03' \
                GROUP BY repo";
            let norm = normalize_sql(sql, &subject);

            let fields_views_only: Vec<TypedFieldRef> = silver_repo_daily_fields()
                .into_iter()
                .filter(|f| f.field_id != "commits")
                .collect();
            let fields_commits_only: Vec<TypedFieldRef> = silver_repo_daily_fields()
                .into_iter()
                .filter(|f| f.field_id != "views")
                .collect();

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-views-only".to_owned(),
                        layer: Layer::Silver,
                        fields: fields_views_only,
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-commits-only".to_owned(),
                        layer: Layer::Silver,
                        fields: fields_commits_only,
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(outcome.proposal().is_none());
            assert!(outcome.rejections().iter().any(|r| matches!(
                r.kind,
                CoverageRejectionKind::UnsupportedProjectionStitching { .. }
            )));
        }

        #[test]
        fn wrong_unit_and_mixed_temporal_basis_segments_reject() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            // 1. Wrong unit on views ("kiloviews" instead of "count").
            let bad_unit_fields: Vec<TypedFieldRef> = silver_repo_daily_fields()
                .into_iter()
                .map(|mut f| {
                    if f.field_id == "views" {
                        f.unit = Some("kiloviews".to_owned());
                    }
                    f
                })
                .collect();
            let bad_unit_bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-bad-unit".to_owned(),
                    layer: Layer::Silver,
                    fields: bad_unit_fields,
                    domain: ken_day_domain("2026-01-01", "2026-01-03"),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                }],
            );
            let unit_outcome = run_end_to_end(
                &norm,
                &bad_unit_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(unit_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(unit_outcome.rejections().iter().any(|r| matches!(
                &r.kind,
                CoverageRejectionKind::IncompatibleFieldMetadata { field_id, .. }
                if field_id == "views"
            )));

            // 2. Mixed temporal basis (OBSERVATION_TIME segment for EVENT_TIME demand).
            let obs_time_domain = PopulationDomain {
                equalities: vec![FieldEquality {
                    field_id: "repo".to_owned(),
                    value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                }],
                key_sets: vec![],
                intervals: vec![FieldInterval {
                    field_id: "observed_at".to_owned(),
                    lower_inclusive: Some(CanonicalValue::String(
                        "2026-01-01T00:00:00Z".to_owned(),
                    )),
                    upper_exclusive: Some(CanonicalValue::String(
                        "2026-01-03T00:00:00Z".to_owned(),
                    )),
                }],
                null_constraints: vec![],
                temporal_role: Some(TemporalRole::ObservationTime),
                unrestricted: false,
            };
            let obs_bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-obs-time".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: obs_time_domain,
                    temporal_axis: Some(TemporalAxis {
                        field_id: "observed_at".to_owned(),
                        temporal_role: TemporalRole::ObservationTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                }],
            );
            let obs_outcome = run_end_to_end(
                &norm,
                &obs_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(obs_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(obs_outcome.rejections().iter().any(|r| matches!(
                r.kind,
                CoverageRejectionKind::MixedTemporalBasis {
                    demand_role: TemporalRole::EventTime,
                    segment_role: TemporalRole::ObservationTime,
                    ..
                }
            )));
        }

        #[test]
        fn bronze_layer_cannot_discharge_silver_demand() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-bronze-only".to_owned(),
                    layer: Layer::Bronze,
                    fields: silver_repo_daily_fields(),
                    domain: ken_day_domain("2026-01-01", "2026-01-03"),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                }],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(outcome.proposal().is_none());
        }

        #[test]
        fn null_branch_exclusion_blocks_until_null_segment_is_supplied() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let sql = "\
                SELECT repo, SUM(clones) AS clones \
                FROM gh_profile_repo_daily \
                WHERE repo = 'flyingrobots/ken' \
                  AND day >= '2026-01-01' AND day < '2026-01-03' \
                GROUP BY repo";
            let norm = normalize_sql(sql, &subject);

            let mut not_null_domain = ken_day_domain("2026-01-01", "2026-01-03");
            not_null_domain.null_constraints.push(FieldNullConstraint {
                field_id: "clones".to_owned(),
                constraint: NullConstraintKind::IsNotNull,
            });

            // Only clones IS NOT NULL covered -> clones IS NULL branch is uncovered!
            let partial_bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-clones-not-null".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: not_null_domain.clone(),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                }],
            );
            let partial_outcome = run_end_to_end(
                &norm,
                &partial_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(
                partial_outcome.status(),
                CoverageDecisionStatus::RequiresEvidence
            );
            assert!(partial_outcome.gaps().iter().any(|g| matches!(
                &g.kind,
                CoverageGapKind::MissingNullBranchCoverage { field_id } if field_id == "clones"
            )));

            // Adding an EmptyCompleteRange witness for clones IS NULL completes coverage.
            let mut is_null_domain = ken_day_domain("2026-01-01", "2026-01-03");
            is_null_domain.null_constraints.push(FieldNullConstraint {
                field_id: "clones".to_owned(),
                constraint: NullConstraintKind::IsNull,
            });
            let complete_bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-clones-not-null".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: not_null_domain,
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-clones-is-null".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: is_null_domain,
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::EmptyCompleteRange,
                        rows: vec![],
                    },
                ],
            );
            let complete_outcome = run_end_to_end(
                &norm,
                &complete_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(
                complete_outcome.status(),
                CoverageDecisionStatus::Established
            );
        }

        #[test]
        fn unverified_and_expired_witnesses_require_evidence_fail_closed() {
            let (_snapshot, snap_digest, _verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);
            let catalog = gh_profile_catalog();
            let config = CoverageSolverConfig {
                admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
                trust_profile_digest: snap_digest.clone(),
                proof_budget: ProofBudget::DEFAULT,
                evidence_limits: EvidenceLimits::DEFAULT,
            };

            let base_bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-days-01-02".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: ken_day_domain("2026-01-01", "2026-01-03"),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                }],
            );

            let unverified = solve_coverage(
                &norm.footprint,
                &base_bundle.manifest,
                &[],
                &catalog,
                &base_bundle.store,
                &config,
            )
            .expect("solve");
            assert_eq!(
                unverified.status(),
                CoverageDecisionStatus::RequiresEvidence
            );
            assert!(unverified.proposal().is_none());

            let expired = solve_coverage(
                &norm.footprint,
                &base_bundle.manifest,
                &[VerifiedSegmentClaim {
                    claim_id: "claim-seg-days-01-02".to_owned(),
                    segment_id: "seg-days-01-02".to_owned(),
                    verification: WitnessVerificationOutcome::RequiresEvidence {
                        reasons: vec![WitnessGapReason::WitnessExpired],
                    },
                }],
                &catalog,
                &base_bundle.store,
                &config,
            )
            .expect("solve");
            assert_eq!(expired.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(expired.gaps().iter().any(|g| matches!(
                &g.kind,
                CoverageGapKind::UnestablishedClaim { reasons, .. }
                if reasons.contains(&WitnessGapReason::WitnessExpired)
            )));
        }

        #[test]
        fn revoked_signing_key_witness_rejects_fail_closed() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            let mut revoked_bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-revoked".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: ken_day_domain("2026-01-01", "2026-01-03"),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                }],
            );
            let claim_input = revoked_bundle
                .claims
                .get_mut("claim-seg-revoked")
                .expect("claim input");
            let revoked_proof = OfflineTrustVerifier::sign_attestation(
                &claim_input.witness,
                &snap_digest,
                AUDIENCE_INTERNAL,
                REVOKED_KEY_ID,
                KEN_HMAC_SHA256_ALG,
                REVOKED_SECRET_HEX,
            )
            .expect("sign with revoked key");
            claim_input.proof = WitnessProof::Attestation(revoked_proof);

            let revoked_outcome = run_end_to_end(
                &norm,
                &revoked_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(revoked_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(revoked_outcome.rejections().iter().any(|r| matches!(
                &r.kind,
                CoverageRejectionKind::RejectedWitness { reasons, .. }
                if reasons.iter().any(|wr| matches!(wr, WitnessRejectionReason::KeyRevoked { .. }))
            )));
        }

        #[test]
        fn proof_budget_exhaustion_rejects_without_silent_truncation() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT2_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-d1".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-02"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-d2".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-d3".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-03", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-03", 70)],
                    },
                ],
            );

            // Budget allows only 2 partition cells while 3 cells are needed -> must REJECT!
            let tight_budget = ProofBudget {
                max_partition_cells: 2,
                ..ProofBudget::DEFAULT
            };
            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                tight_budget,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(outcome.proposal().is_none());
            assert!(outcome.rejections().iter().any(|r| matches!(
                r.kind,
                CoverageRejectionKind::ProofBudgetExceeded {
                    budget: "maxPartitionCells",
                    ..
                }
            )));

            // Segment count cap exceeded -> must REJECT!
            let seg_budget = ProofBudget {
                max_segments: 2,
                ..ProofBudget::DEFAULT
            };
            let seg_outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                seg_budget,
            );
            assert_eq!(seg_outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(seg_outcome.rejections().iter().any(|r| matches!(
                r.kind,
                CoverageRejectionKind::ProofBudgetExceeded {
                    budget: "maxSegments",
                    ..
                }
            )));
        }

        #[test]
        fn tampered_segment_content_digest_rejects_fail_closed() {
            struct TamperingAdapter;
            impl SegmentContentAdapter for TamperingAdapter {
                fn fetch_cell_rows(&self, query: &SegmentContentQuery<'_>) -> SegmentContentResult {
                    SegmentContentResult::DigestMismatch {
                        expected_digest: query.expected_content_digest.to_owned(),
                        observed_digest: "f".repeat(64),
                    }
                }
            }

            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT2_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);
            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-a".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-b".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 90), ken_row("2026-01-03", 70)],
                    },
                ],
            );

            let catalog = gh_profile_catalog();
            let pair = catalog_pair();
            let scope = scope_binding();
            let config = CoverageSolverConfig {
                admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
                trust_profile_digest: snap_digest,
                proof_budget: ProofBudget::DEFAULT,
                evidence_limits: EvidenceLimits::DEFAULT,
            };
            let outcome = verify_and_solve_coverage(
                &VerifyAndSolveRequest {
                    footprint: &norm.footprint,
                    manifest: &bundle.manifest,
                    claim_inputs: &bundle.claims,
                    trust_snapshot: &snapshot,
                    catalog_pair: &pair,
                    audience: AUDIENCE_INTERNAL,
                    scope_binding: Some(&scope),
                    evaluation_time: UtcTimestamp::parse(EVAL_TIME).expect("eval time"),
                    live_revocation_verified: false,
                    catalog: &catalog,
                    config: &config,
                },
                &verifier,
                &TamperingAdapter,
            )
            .expect("solve");

            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(outcome.rejections().iter().any(|r| matches!(
                r.kind,
                CoverageRejectionKind::SegmentContentIntegrityFailed { .. }
            )));
        }

        #[test]
        fn decision_and_selected_suppliers_are_invariant_under_segment_permutation() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT2_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            let make_specs = |reversed: bool| {
                let mut v = vec![
                    SegmentSpecInput {
                        segment_id: "seg-c".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-a".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 90), ken_row("2026-01-03", 70)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-b".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-02"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240)],
                    },
                ];
                if reversed {
                    v.reverse();
                }
                v
            };

            let b1 = build_attested_bundle(&subject, &snap_digest, make_specs(false));
            let b2 = build_attested_bundle(&subject, &snap_digest, make_specs(true));
            let o1 = run_end_to_end(
                &norm,
                &b1,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            let o2 = run_end_to_end(
                &norm,
                &b2,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );

            assert_eq!(o1.status(), CoverageDecisionStatus::Established);
            assert_eq!(o2.status(), CoverageDecisionStatus::Established);
            assert_eq!(o1.decision_digest(), o2.decision_digest());
            assert_eq!(o1.proposal(), o2.proposal());
        }

        const FIVE_DAYS: [&str; 5] = [
            "2026-01-01",
            "2026-01-02",
            "2026-01-03",
            "2026-01-04",
            "2026-01-05",
        ];
        const FIVE_DAY_BOUNDS: [&str; 6] = [
            "2026-01-01",
            "2026-01-02",
            "2026-01-03",
            "2026-01-04",
            "2026-01-05",
            "2026-01-06",
        ];
        const FIVE_DAY_VIEWS: [i64; 5] = [10, 20, 40, 80, 160];
        const FIVE_DAY_SQL: &str = "\
            SELECT repo, SUM(views) AS views \
            FROM gh_profile_repo_daily \
            WHERE repo = 'flyingrobots/ken' \
              AND day >= '2026-01-01' AND day < '2026-01-06' \
            GROUP BY repo";

        #[test]
        fn five_day_calendar_all_32_hole_masks_match_reference_bitmap() {
            let expected_full_sum: i64 = FIVE_DAY_VIEWS.iter().sum();
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(FIVE_DAY_SQL, &subject);

            for mask in 0u8..32u8 {
                let mut specs = Vec::new();
                let mut oracle_segs: Vec<(String, &str, &str)> = Vec::new();
                for d in 0..5usize {
                    if (mask & (1u8 << d)) != 0 {
                        let seg_id = format!("seg-single-d{d}");
                        let lo = FIVE_DAY_BOUNDS[d];
                        let hi = FIVE_DAY_BOUNDS[d + 1];
                        oracle_segs.push((seg_id.clone(), lo, hi));
                        specs.push(SegmentSpecInput {
                            segment_id: seg_id,
                            layer: Layer::Silver,
                            fields: silver_repo_daily_fields(),
                            domain: ken_day_domain(lo, hi),
                            temporal_axis: Some(TemporalAxis {
                                field_id: "day".to_owned(),
                                temporal_role: TemporalRole::EventTime,
                            }),
                            completeness_kind: CompletenessKind::CompleteRange,
                            rows: vec![ken_row(FIVE_DAYS[d], FIVE_DAY_VIEWS[d])],
                        });
                    }
                }
                let oracle_refs: Vec<(&str, &str, &str)> = oracle_segs
                    .iter()
                    .map(|(id, lo, hi)| (id.as_str(), *lo, *hi))
                    .collect();
                let oracle_result = independent_calendar_bitmap_oracle(&FIVE_DAYS, &oracle_refs);

                let bundle = build_attested_bundle(&subject, &snap_digest, specs);
                let outcome = run_end_to_end(
                    &norm,
                    &bundle,
                    &snapshot,
                    &snap_digest,
                    &verifier,
                    ProofBudget::DEFAULT,
                );

                match oracle_result {
                    Ok(expected_map) => {
                        assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
                        let proposal = outcome.proposal().expect("proposal");
                        assert_eq!(
                            sum_proposal_views(proposal, &bundle.store),
                            expected_full_sum
                        );
                        let expected_ids: Vec<String> = expected_map
                            .values()
                            .cloned()
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        assert_eq!(proposal.selected_segment_ids, expected_ids);
                    }
                    Err(missing_days) => {
                        assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
                        assert!(outcome.proposal().is_none());
                        for missing_day in &missing_days {
                            let covered_by_gap = outcome.gaps().iter().any(|g| {
                                g.uncovered_domain.as_ref().is_some_and(|dom| {
                                    dom.intervals.iter().any(|iv| {
                                        iv.field_id == "day"
                                            && iv.lower_inclusive.as_ref().is_none_or(|lo| {
                                                matches!(lo, CanonicalValue::String(s) if missing_day.as_str() >= s.as_str())
                                            })
                                            && iv.upper_exclusive.as_ref().is_none_or(|hi| {
                                                matches!(hi, CanonicalValue::String(s) if missing_day.as_str() < s.as_str())
                                            })
                                    })
                                })
                            });
                            assert!(
                                covered_by_gap,
                                "mask {mask:05b}: missing day {missing_day} not reported"
                            );
                        }
                    }
                }
            }
        }

        #[test]
        fn five_day_calendar_seeded_interval_covers_match_reference_bitmap() {
            let expected_full_sum: i64 = FIVE_DAY_VIEWS.iter().sum();
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(FIVE_DAY_SQL, &subject);

            let mut all_intervals: Vec<(usize, usize)> = Vec::new();
            for lo in 0..5usize {
                for hi in (lo + 1)..=5usize {
                    all_intervals.push((lo, hi));
                }
            }

            let mut seed: u64 = 0x5EED_F060_2026_0105;
            let next_u64 = |s: &mut u64| -> u64 {
                *s ^= *s << 13;
                *s ^= *s >> 7;
                *s ^= *s << 17;
                *s
            };

            let mut established_count = 0usize;
            let mut gap_count = 0usize;

            for trial in 0..120usize {
                let seg_count = usize::try_from((next_u64(&mut seed) % 5) + 1).expect("1..=5");
                let mut specs = Vec::new();
                let mut oracle_segs: Vec<(String, &str, &str)> = Vec::new();
                for k in 0..seg_count {
                    let idx = usize::try_from(next_u64(&mut seed) % 15).expect("0..15");
                    let (lo_i, hi_i) = all_intervals[idx];
                    let rank = next_u64(&mut seed) % 90 + 10;
                    let seg_id = format!("seg-{rank:02}-t{trial:03}-k{k}");
                    let rows: Vec<SegmentRow> = (lo_i..hi_i)
                        .map(|d| ken_row(FIVE_DAYS[d], FIVE_DAY_VIEWS[d]))
                        .collect();
                    oracle_segs.push((
                        seg_id.clone(),
                        FIVE_DAY_BOUNDS[lo_i],
                        FIVE_DAY_BOUNDS[hi_i],
                    ));
                    specs.push(SegmentSpecInput {
                        segment_id: seg_id,
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain(FIVE_DAY_BOUNDS[lo_i], FIVE_DAY_BOUNDS[hi_i]),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows,
                    });
                }

                let oracle_refs: Vec<(&str, &str, &str)> = oracle_segs
                    .iter()
                    .map(|(id, lo, hi)| (id.as_str(), *lo, *hi))
                    .collect();
                let oracle_result = independent_calendar_bitmap_oracle(&FIVE_DAYS, &oracle_refs);

                let bundle = build_attested_bundle(&subject, &snap_digest, specs);
                let outcome = run_end_to_end(
                    &norm,
                    &bundle,
                    &snapshot,
                    &snap_digest,
                    &verifier,
                    ProofBudget::DEFAULT,
                );

                if let Ok(expected_day_winners) = oracle_result {
                    established_count += 1;
                    assert_eq!(outcome.status(), CoverageDecisionStatus::Established);
                    let proposal = outcome.proposal().expect("proposal");
                    assert_eq!(
                        sum_proposal_views(proposal, &bundle.store),
                        expected_full_sum
                    );
                    let expected_ids: Vec<String> = expected_day_winners
                        .values()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    assert_eq!(proposal.selected_segment_ids, expected_ids);
                } else {
                    gap_count += 1;
                    assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
                    assert!(outcome.proposal().is_none());
                }
            }

            assert!(
                established_count > 10 && gap_count > 10,
                "seeded stress must exercise both complete covers ({established_count}) and gaps ({gap_count})"
            );
        }

        #[test]
        fn conflicting_overlap_takes_precedence_over_concurrent_gap() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT2_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            // Day 2 conflicts (90 vs 99) AND Day 3 is missing -> Rejected MUST win over RequiresEvidence!
            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-a".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-b".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 99)],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(
                outcome
                    .rejections()
                    .iter()
                    .any(|r| matches!(r.kind, CoverageRejectionKind::ConflictingOverlap { .. }))
            );
        }

        #[test]
        fn unavailable_overlap_content_fails_closed_without_establishing() {
            struct UnavailableAdapter;
            impl SegmentContentAdapter for UnavailableAdapter {
                fn fetch_cell_rows(&self, query: &SegmentContentQuery<'_>) -> SegmentContentResult {
                    SegmentContentResult::Unavailable {
                        detail: format!("offline payload {} absent", query.segment_id),
                    }
                }
            }

            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT2_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);
            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-a".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-b".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-02", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 90), ken_row("2026-01-03", 70)],
                    },
                ],
            );

            let catalog = gh_profile_catalog();
            let pair = catalog_pair();
            let scope = scope_binding();
            let config = CoverageSolverConfig {
                admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
                trust_profile_digest: snap_digest,
                proof_budget: ProofBudget::DEFAULT,
                evidence_limits: EvidenceLimits::DEFAULT,
            };
            let outcome = verify_and_solve_coverage(
                &VerifyAndSolveRequest {
                    footprint: &norm.footprint,
                    manifest: &bundle.manifest,
                    claim_inputs: &bundle.claims,
                    trust_snapshot: &snapshot,
                    catalog_pair: &pair,
                    audience: AUDIENCE_INTERNAL,
                    scope_binding: Some(&scope),
                    evaluation_time: UtcTimestamp::parse(EVAL_TIME).expect("eval time"),
                    live_revocation_verified: false,
                    catalog: &catalog,
                    config: &config,
                },
                &verifier,
                &UnavailableAdapter,
            )
            .expect("solve");

            assert_eq!(outcome.status(), CoverageDecisionStatus::RequiresEvidence);
            assert!(outcome.proposal().is_none());
            assert!(
                outcome
                    .gaps()
                    .iter()
                    .any(|g| matches!(g.kind, CoverageGapKind::OverlapContentUnavailable { .. }))
            );
        }

        #[test]
        fn contradictory_empty_complete_range_containing_rows_rejects() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_THREE_DAY_KEN_SQL, &subject);

            let bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-days-01-02".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-01", "2026-01-03"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-day-03-lying-empty".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: ken_day_domain("2026-01-03", "2026-01-04"),
                        temporal_axis: Some(TemporalAxis {
                            field_id: "day".to_owned(),
                            temporal_role: TemporalRole::EventTime,
                        }),
                        completeness_kind: CompletenessKind::EmptyCompleteRange,
                        rows: vec![ken_row("2026-01-03", 70)],
                    },
                ],
            );

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(outcome.rejections().iter().any(|r| matches!(
                r.kind,
                CoverageRejectionKind::ContradictoryEmptySegment {
                    observed_rows: 1,
                    ..
                }
            )));
        }

        const OBS_TIME_SQL: &str = "\
            SELECT repo, SUM(views) AS views \
            FROM gh_profile_repo_daily \
            WHERE repo = 'flyingrobots/ken' \
              AND observed_at >= '2026-01-01T00:00:00Z' \
              AND observed_at < '2026-01-03T00:00:00Z' \
            GROUP BY repo";

        #[test]
        fn dense_timestamp_points_cannot_cover_continuous_interval() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(OBS_TIME_SQL, &subject);

            let obs_axis = Some(TemporalAxis {
                field_id: "observed_at".to_owned(),
                temporal_role: TemporalRole::ObservationTime,
            });
            let obs_eq_domain = |ts: &str| PopulationDomain {
                equalities: vec![
                    FieldEquality {
                        field_id: "observed_at".to_owned(),
                        value: CanonicalValue::String(ts.to_owned()),
                    },
                    FieldEquality {
                        field_id: "repo".to_owned(),
                        value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                    },
                ],
                key_sets: vec![],
                intervals: vec![],
                null_constraints: vec![],
                temporal_role: Some(TemporalRole::ObservationTime),
                unrestricted: false,
            };

            let points_bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-ts-pt-1".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: obs_eq_domain("2026-01-01T00:00:00Z"),
                        temporal_axis: obs_axis.clone(),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-ts-pt-2".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: obs_eq_domain("2026-01-02T00:00:00Z"),
                        temporal_axis: obs_axis,
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![],
                    },
                ],
            );
            let points_outcome = run_end_to_end(
                &norm,
                &points_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(
                points_outcome.status(),
                CoverageDecisionStatus::RequiresEvidence
            );
        }

        #[test]
        fn dense_timestamp_adjacent_half_open_intervals_establish() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(OBS_TIME_SQL, &subject);

            let obs_axis = Some(TemporalAxis {
                field_id: "observed_at".to_owned(),
                temporal_role: TemporalRole::ObservationTime,
            });
            let obs_iv_domain = |lo: &str, hi: &str| PopulationDomain {
                equalities: vec![FieldEquality {
                    field_id: "repo".to_owned(),
                    value: CanonicalValue::String("flyingrobots/ken".to_owned()),
                }],
                key_sets: vec![],
                intervals: vec![FieldInterval {
                    field_id: "observed_at".to_owned(),
                    lower_inclusive: Some(CanonicalValue::String(lo.to_owned())),
                    upper_exclusive: Some(CanonicalValue::String(hi.to_owned())),
                }],
                null_constraints: vec![],
                temporal_role: Some(TemporalRole::ObservationTime),
                unrestricted: false,
            };

            let adjacent_bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![
                    SegmentSpecInput {
                        segment_id: "seg-ts-iv-1".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: obs_iv_domain("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"),
                        temporal_axis: obs_axis.clone(),
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-01", 240)],
                    },
                    SegmentSpecInput {
                        segment_id: "seg-ts-iv-2".to_owned(),
                        layer: Layer::Silver,
                        fields: silver_repo_daily_fields(),
                        domain: obs_iv_domain("2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z"),
                        temporal_axis: obs_axis,
                        completeness_kind: CompletenessKind::CompleteRange,
                        rows: vec![ken_row("2026-01-02", 90)],
                    },
                ],
            );
            let adjacent_outcome = run_end_to_end(
                &norm,
                &adjacent_bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(
                adjacent_outcome.status(),
                CoverageDecisionStatus::Established
            );
            let proposal = adjacent_outcome.proposal().expect("proposal");
            assert_eq!(sum_proposal_views(proposal, &adjacent_bundle.store), 330);
        }

        #[test]
        fn unresolved_external_segment_cannot_establish_offline_coverage() {
            let (snapshot, snap_digest, verifier) = build_trust_env();
            let subject = subject_for_cut(CUT1_DIGEST);
            let norm = normalize_sql(RFC10_TWO_DAY_KEN_SQL, &subject);

            let mut bundle = build_attested_bundle(
                &subject,
                &snap_digest,
                vec![SegmentSpecInput {
                    segment_id: "seg-ext".to_owned(),
                    layer: Layer::Silver,
                    fields: silver_repo_daily_fields(),
                    domain: ken_day_domain("2026-01-01", "2026-01-03"),
                    temporal_axis: Some(TemporalAxis {
                        field_id: "day".to_owned(),
                        temporal_role: TemporalRole::EventTime,
                    }),
                    completeness_kind: CompletenessKind::CompleteRange,
                    rows: vec![ken_row("2026-01-01", 240), ken_row("2026-01-02", 90)],
                }],
            );
            bundle.manifest.segments[0].content_ref = ContentRef::ExternalUnresolved {
                uri: "https://example.invalid/segments/seg-ext.json".to_owned(),
            };
            bundle.manifest.manifest_digest = None;
            bundle.manifest.manifest_digest =
                Some(manifest_digest_hex(&bundle.manifest).expect("rehash manifest"));

            let outcome = run_end_to_end(
                &norm,
                &bundle,
                &snapshot,
                &snap_digest,
                &verifier,
                ProofBudget::DEFAULT,
            );
            assert_eq!(outcome.status(), CoverageDecisionStatus::Rejected);
            assert!(outcome.proposal().is_none());
        }
    }
}
