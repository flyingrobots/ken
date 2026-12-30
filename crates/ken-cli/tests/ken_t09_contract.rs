//! Acceptance contract tests for `T09` — Verify either carrier with a
//! recipient-controlled native engine (`RFC 13` §4, `PR05`, `ADR 0004`,
//! `flyingrobots/ken#101`).
//!
//! Structured into `ken_t09_contract::golden` and `ken_t09_contract::boundary` so:
//! - `cargo test -p ken-cli --test ken_t09_contract`
//! - `cargo test -p ken-cli --test ken_t09_contract ken_t09_contract::golden`
//! - `cargo test -p ken-cli --test ken_t09_contract ken_t09_contract::boundary`
//!
//! These targets execute the exact acceptance probes required by `flyingrobots/ken#101`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t09_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, HtmlCarrierProfile,
        HtmlShellSpec, ParentRefV2, PortableBundleV2, encode_carrier_v2, encode_manifest_v2_jcs,
        export_bundle_v2, render_html_carrier_v2,
    };
    use ken_canon::canonicalize_value_jcs;
    use ken_catalog::{
        CATALOG_V2_FORMAT, CatalogV2, EVIDENCE_CATALOG_V1_FORMAT, EvidenceCatalogV1, EvidenceRole,
        FieldEvidenceV1, FieldV2, MeasureLaw as CatalogMeasureLaw, RelationEvidenceV1,
        RelationLayer, RelationV2, SemanticProfileId, SemanticTypeV2, catalog_digest_hex,
        evidence_catalog_digest_hex,
    };
    use ken_cli::verify::{
        COVERAGE_CLAIM_PROOFS_FORMAT, CarrierFormat, CarrierKind, CoverageClaimProofEntry,
        CoverageClaimProofsEntry, DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST, ExecutionProfileEntry,
        HistoricalTrustMode, HistoricalTrustPolicy, HistoricalTrustStatus,
        IsolatedEvaluatorInputStore, LocalReconstructorPolicy, NumericProfileEntry,
        OverallVerificationStatus, PINNED_PARLEY_CUT_FORMAT, PinnedKeyMaterial,
        PinnedParleyCutEntry, RecipientVerifyPolicy, ResolutionProfileEntry, SectionStatus,
        VERIFICATION_REPORT_VERSION, VERIFY_POLICY_VERSION, VerifyError, VerifyLimits,
        WireWitnessProof, encode_rows_to_expected_result, verify_carrier_bytes,
        verify_carrier_path,
    };
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolveOutcome, CoverageSolverConfig, CutBoundSegmentStore,
        ProofBudget, SegmentRow, VerifyAndSolveRequest, verify_and_solve_coverage,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_DECISION_DOMAIN, COVERAGE_MANIFEST_DOMAIN,
        COVERAGE_WITNESS_DOMAIN, CanonicalValue, CompletenessKind, ContentRef, CoverageClaim,
        CoverageDecision, CoverageDecisionStatus, CoverageManifest, CoverageWitness,
        DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits, EvidenceSubject,
        ObservationKind, PopulationDomain, SegmentDescriptor, TypedFieldRef, WitnessCheckResult,
        manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintLimits;
    use ken_compiler::operations::{
        DEFAULT_SOURCE_REHEARSAL_VERSION, OperationAdmissionOutcome, OperationAdmissionRequest,
        OperationAdmissionToken, OperationEvidenceBundle, OperationFootprintVariant,
        SourceRehearsalSpec, SourceRetractionTarget, admit_operation, derive_operation_footprint,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KeyStatus, OfflineTrustVerifier, PinnedCatalogPair,
        ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey,
        UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AdmittedPlan, AggregateOp, AudienceGrant, CheckedAuthorization, DATA_QUERY_IR_VERSION,
        DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, Expr, FieldMeta, GroupKey, Layer,
        Measure, MeasureLaw, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationMeta,
        RelationRef, SemanticType, SortDirection, SortKey, query_ir_digest_hex,
    };
    use ken_delta::{
        BranchAttributionRequest, BranchDeltaStrategy, BranchLineageRecord, BranchReceipt,
        BranchReceiptMetadata, attribute_executed_branch, canonical_branch_delta_jcs,
        canonical_branch_lineage_jcs, canonical_branch_receipt_jcs,
        canonical_resolution_profile_digest_hex,
    };
    use ken_exec::{
        BranchCutProvider, BranchExecutionOutcome, BranchRelationSchema, ExecContext,
        ExecutionMetadata, ParleyBranchRequest, Row, Value, decode_silver_rows,
        emit_derivation_receipt, execute_with_budget, orchestrate_parley_scenario_branch,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, CaptureInput, CutFileSource, OverlayBinding,
        PARLEY_PROVIDER_KIND, ScenarioResolutionBudget, build_source_history_inventory_from_cut,
        capture_manifest, pin_authoritative_inventory, resolve_verified_cut, scan_verified_cut,
        serialize_assertion_overlay_jcs,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, NumericProfile,
        profile_digest_hex,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};

    const PR05_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr05_native_carrier_verification.json");

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ken-t09-contract-{}-{label}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    /// Deterministic seeded `XorShift64` PRNG (zero ambient randomness; seed logged on failure).
    struct SeededRng(u64);

    impl SeededRng {
        const fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            })
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("rem fits usize")
        }
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureKey {
        key_id: String,
        algorithm: String,
        secret_hex: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        logical_name: String,
        source: CutFileSource,
        lines: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureTarget {
        fact_id: String,
        run: String,
        seq: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureWinner {
        group: String,
        total: String,
        fact_id: String,
        run: String,
        seq: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureDataset {
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
        expected_baseline_winner: FixtureWinner,
        expected_branch_winner: FixtureWinner,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr05Datasets {
        ranked151210: FixtureDataset,
        e19_unchanged_value: FixtureDataset,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr05Fixture {
        provider: String,
        authority_id: String,
        resolver_version: String,
        audience: String,
        issuer_id: String,
        verifier_profile_id: String,
        local_reconstructor_id: String,
        historical_key: FixtureKey,
        rotated_current_key: FixtureKey,
        historical_evaluation_time: String,
        current_evaluation_time: String,
        datasets: Pr05Datasets,
    }

    fn load_fixture() -> Pr05Fixture {
        serde_json::from_str(PR05_FIXTURE_JSON).expect("parse pr05 fixture")
    }

    fn build_catalog_pair(relation: &str) -> (CatalogV2, EvidenceCatalogV1, String, String) {
        let base = CatalogV2 {
            format: CATALOG_V2_FORMAT.to_owned(),
            semantic_profile: SemanticProfileId::try_from("ken.semantic/v1".to_owned())
                .expect("semantic profile"),
            numeric_profiles: vec![EXACT_PROFILE_ID.to_owned()],
            law_ids: vec![
                "D01".to_owned(),
                "D02".to_owned(),
                "D03".to_owned(),
                "D04".to_owned(),
                "D05".to_owned(),
                "D06".to_owned(),
                "S01".to_owned(),
            ],
            relations: vec![RelationV2 {
                name: relation.to_owned(),
                layer: RelationLayer::Silver,
                grain: vec!["group".to_owned()],
                fields: vec![
                    FieldV2 {
                        id: "group".to_owned(),
                        physical_type: "String".to_owned(),
                        semantic_type: SemanticTypeV2 {
                            quantity_kind: "GroupId".to_owned(),
                            unit: "dimension".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law: CatalogMeasureLaw::NonAdditive,
                            additive_across: vec![],
                            zero_denominator: None,
                        },
                    },
                    FieldV2 {
                        id: "value".to_owned(),
                        physical_type: "Int64".to_owned(),
                        semantic_type: SemanticTypeV2 {
                            quantity_kind: "MetricValue".to_owned(),
                            unit: "count".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law: CatalogMeasureLaw::Sum,
                            additive_across: vec!["group".to_owned()],
                            zero_denominator: None,
                        },
                    },
                ],
            }],
        };
        let base_digest = catalog_digest_hex(&base).expect("base catalog digest");
        let evidence = EvidenceCatalogV1 {
            format: EVIDENCE_CATALOG_V1_FORMAT.to_owned(),
            base_catalog_digest: base_digest.clone(),
            relations: BTreeMap::from([(
                relation.to_owned(),
                RelationEvidenceV1 {
                    privacy_unit: None,
                    fields: BTreeMap::from([
                        (
                            "group".to_owned(),
                            FieldEvidenceV1 {
                                nullable: false,
                                domain: None,
                                roles: vec![EvidenceRole::Public],
                            },
                        ),
                        (
                            "value".to_owned(),
                            FieldEvidenceV1 {
                                nullable: false,
                                domain: None,
                                roles: vec![EvidenceRole::Public],
                            },
                        ),
                    ]),
                },
            )]),
            relationships: BTreeMap::new(),
        };
        let ev_digest = evidence_catalog_digest_hex(&evidence).expect("evidence catalog digest");
        (base, evidence, base_digest, ev_digest)
    }

    fn relation_meta_from_name(relation: &str) -> BTreeMap<String, RelationMeta> {
        let mut fields = BTreeMap::new();
        fields.insert(
            "group".to_owned(),
            FieldMeta {
                field_id: "group".to_owned(),
                quantity_kind: "GroupId".to_owned(),
                unit: "dimension".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        );
        fields.insert(
            "value".to_owned(),
            FieldMeta {
                field_id: "value".to_owned(),
                quantity_kind: "MetricValue".to_owned(),
                unit: "count".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::Sum,
                additive_across: BTreeSet::from(["group".to_owned()]),
            },
        );
        BTreeMap::from([(
            relation.to_owned(),
            RelationMeta {
                name: relation.to_owned(),
                grain: vec!["group".to_owned()],
                fields,
            },
        )])
    }

    fn ranked_top_k_query_ir(relation: &str, limit: u64) -> QueryIr {
        let scan = QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: relation.to_owned(),
                schema_digest: None,
            },
        };
        let grouped = QueryNode::Group {
            input: Box::new(scan),
            keys: vec![GroupKey {
                alias: "group".to_owned(),
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }],
            measures: vec![Measure {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        };
        let projected = QueryNode::Project {
            input: Box::new(grouped),
            fields: vec![
                ProjectedField {
                    alias: "group".to_owned(),
                    expr: Expr::Field {
                        field_id: "group".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                },
                ProjectedField {
                    alias: "total".to_owned(),
                    expr: Expr::AggregateRef {
                        alias: "total".to_owned(),
                        agg: AggregateOp::Sum,
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        };
        let sorted = QueryNode::Sort {
            input: Box::new(projected),
            keys: vec![
                SortKey {
                    expr: Expr::Field {
                        field_id: "total".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    direction: SortDirection::Desc,
                    nulls: NullsOrder::Last,
                },
                SortKey {
                    expr: Expr::Field {
                        field_id: "group".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    direction: SortDirection::Asc,
                    nulls: NullsOrder::Last,
                },
            ],
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Limit {
                input: Box::new(sorted),
                count: limit,
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        }
    }

    fn build_schema(relation: &str) -> BranchRelationSchema {
        BranchRelationSchema {
            relation: relation.to_owned(),
            fact_id_field: None,
            fields: vec![
                TypedFieldRef {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: Some("dimension".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
            ],
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_trust_snapshot(
        snapshot_id: &str,
        issuer_id: &str,
        verifier_profile_id: &str,
        namespace: &str,
        relation: &str,
        audience: &str,
        key: &FixtureKey,
        local_reconstructor_id: Option<&str>,
    ) -> (TrustSnapshot, String) {
        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(&key.key_id, &key.algorithm, &key.secret_hex)
            .expect("register key");

        let mut authorities = vec![TrustedAuthority {
            issuer_id: issuer_id.to_owned(),
            scope: AuthorityScope {
                allowed_authority_kinds: vec![
                    AuthorityKind::Attested,
                    AuthorityKind::Reconstructed,
                ],
                allowed_verifier_profiles: vec![verifier_profile_id.to_owned()],
                allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                allowed_namespaces: vec![namespace.to_owned()],
                allowed_audiences: vec![audience.to_owned()],
                allowed_layers: vec![Layer::Silver, Layer::Bronze],
                allowed_relations: vec![relation.to_owned()],
                allowed_claim_kinds: vec![
                    CompletenessKind::CompleteRelation,
                    CompletenessKind::ResolutionHistory,
                ],
                allowed_scope_digests: vec![],
            },
            pinned_keys: vec![TrustedKey {
                key_id: key.key_id.clone(),
                algorithm: key.algorithm.clone(),
                key_digest,
                status: KeyStatus::Active,
            }],
            valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
            valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
            revoked: false,
        }];

        if let Some(local_id) = local_reconstructor_id {
            authorities.push(TrustedAuthority {
                issuer_id: local_id.to_owned(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![AuthorityKind::Reconstructed],
                    allowed_verifier_profiles: vec![verifier_profile_id.to_owned()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![namespace.to_owned()],
                    allowed_audiences: vec![audience.to_owned()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![relation.to_owned()],
                    allowed_claim_kinds: vec![
                        CompletenessKind::CompleteRelation,
                        CompletenessKind::ResolutionHistory,
                    ],
                    allowed_scope_digests: vec![],
                },
                pinned_keys: vec![],
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                revoked: false,
            });
        }

        let mut snap = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
            valid_from: "2026-01-01T00:00:00Z".to_owned(),
            valid_until: "2027-12-31T23:59:59Z".to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities,
            revoked_issuers: vec![],
            revoked_key_ids: vec![],
            snapshot_digest: None,
        };
        let digest = trust_snapshot_digest_hex(&snap).expect("trust snapshot digest");
        snap.snapshot_digest = Some(digest.clone());
        (snap, digest)
    }

    struct BuiltFixtureBundles {
        baseline_bundle: PortableBundleV2,
        branch_bundle: PortableBundleV2,
        baseline_entries: Vec<BundleEntryInputV2>,
        branch_entries: Vec<BundleEntryInputV2>,
        parent_ref: ParentRefV2,
        same_trust_policy: RecipientVerifyPolicy,
        rotated_trust_policy: RecipientVerifyPolicy,
        historical_snapshot_digest: String,
        baseline_decision_digest: String,
        branch_decision_digest: String,
        baseline_rows: Vec<Row>,
        branch_rows: Vec<Row>,
    }

    fn silver_rows_to_segment_rows(silver_rows: &[Row]) -> Vec<SegmentRow> {
        silver_rows
            .iter()
            .map(|r| {
                let mut values = BTreeMap::new();
                for (k, v) in &r.fields {
                    let cv = match v {
                        Value::Null => CanonicalValue::Null,
                        Value::Bool(b) => CanonicalValue::Bool(*b),
                        Value::String(s) => CanonicalValue::String(s.clone()),
                        Value::ExactInt(i) => CanonicalValue::ExactInt(
                            ken_canon::ExactInt::parse(&i.to_canonical_string()).expect("exact"),
                        ),
                        Value::ExactRational(q) => CanonicalValue::ExactRational(
                            ken_canon::ExactRational::from_i128(
                                q.num_string().parse::<i128>().expect("num"),
                                q.den_string().parse::<i128>().expect("den"),
                            )
                            .expect("rat"),
                        ),
                        Value::Binary64Finite(f) => CanonicalValue::Binary64Finite(*f),
                    };
                    values.insert(k.clone(), cv);
                }
                SegmentRow { values }
            })
            .collect()
    }

    #[allow(clippy::too_many_lines)]
    fn build_full_fixture(fixture: &Pr05Fixture, ds: &FixtureDataset) -> BuiltFixtureBundles {
        let root = "/cut";
        let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut capture_inputs = Vec::new();
        let mut raw_bronze_blobs: Vec<(String, Vec<u8>)> = Vec::new();

        for f in &ds.files {
            let full_path = format!("{root}/{}", f.logical_name);
            if let Some((parent, _)) = full_path.rsplit_once('/')
                && !parent.is_empty()
            {
                fs_mem
                    .create_dir_all(parent, Access::Default)
                    .expect("create dir");
            }
            let mut bytes = Vec::new();
            for line in &f.lines {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
            }
            fs_mem
                .create_new(&full_path, &bytes, Access::Default)
                .expect("write bronze");
            capture_inputs.push(CaptureInput {
                logical_name: f.logical_name.clone(),
                path: full_path,
                source: f.source,
            });
            raw_bronze_blobs.push((format!("inputs/bronze/{}", f.logical_name), bytes));
        }

        let inventory = pin_authoritative_inventory(
            &fs_mem,
            &ds.namespace,
            &fixture.authority_id,
            &capture_inputs,
        )
        .expect("pin inventory");
        let cut_manifest =
            capture_manifest(&fs_mem, &ds.namespace, &capture_inputs).expect("capture manifest");
        let scanned = scan_verified_cut(&fs_mem, root, &cut_manifest).expect("scan cut");
        let source_history = build_source_history_inventory_from_cut(
            &fs_mem,
            root,
            &inventory,
            &cut_manifest,
            &ds.relation,
        )
        .expect("build source history");

        let (base_catalog, evidence_catalog, base_cat_digest, ev_cat_digest) =
            build_catalog_pair(&ds.relation);
        let ir = ranked_top_k_query_ir(&ds.relation, 1);
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let schema = build_schema(&ds.relation);
        let catalog_meta = relation_meta_from_name(&ds.relation);

        let scope_binding =
            ScopeBinding::new(&fixture.audience, &ds.authorization_scope).expect("scope binding");
        let num_digest = profile_digest_hex(NumericProfile::ExactV1).expect("num digest");
        let res_profile_digest =
            canonical_resolution_profile_digest_hex(&fixture.resolver_version).expect("res digest");

        let (hist_snap, hist_snap_digest) = build_trust_snapshot(
            "snap-pr05-historical",
            &fixture.issuer_id,
            &fixture.verifier_profile_id,
            &ds.namespace,
            &ds.relation,
            &fixture.audience,
            &fixture.historical_key,
            None,
        );
        let (curr_snap, _curr_snap_digest) = build_trust_snapshot(
            "snap-pr05-current-rotated",
            &fixture.issuer_id,
            &fixture.verifier_profile_id,
            &ds.namespace,
            &ds.relation,
            &fixture.audience,
            &fixture.rotated_current_key,
            Some(&fixture.local_reconstructor_id),
        );

        let subject = EvidenceSubject {
            provider_kind: fixture.provider.clone(),
            namespace: ds.namespace.clone(),
            native_cut_digest: scanned.cut_id.clone(),
            resolver_version: fixture.resolver_version.clone(),
            catalog_digest: base_cat_digest.clone(),
            evidence_catalog_digest: Some(ev_cat_digest.clone()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: num_digest.clone(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope_binding.scope_digest().to_owned(),
        };

        let baseline_silver = resolve_verified_cut(&fs_mem, root, &cut_manifest).expect("resolve");
        let exec_ctx = ExecContext::with_scopes([ds.relation.as_str()]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let baseline_silver_rows =
            decode_silver_rows(&baseline_silver.rows, &schema, &mut tracker, &exec_ctx)
                .expect("decode silver");

        let mut store =
            CutBoundSegmentStore::new(&fixture.provider, &ds.namespace, &scanned.cut_id)
                .expect("segment store");
        let seg_rows = silver_rows_to_segment_rows(&baseline_silver_rows);
        let (silver_digest, silver_len) = store
            .register_segment_rows("seg-silver", seg_rows.clone())
            .expect("register silver");
        let bronze_digest = source_history
            .canonical_digest_hex()
            .expect("bronze digest");
        store
            .register_verified_segment("seg-bronze", &bronze_digest, seg_rows)
            .expect("register bronze");

        let unrestricted = PopulationDomain {
            equalities: vec![],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: true,
        };

        let make_claim_proof = |claim_id: &str,
                                wid: &str,
                                layer: Layer,
                                claim_kind: CompletenessKind,
                                content_digest: &str| {
            let mut w = CoverageWitness {
                format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                witness_id: wid.to_owned(),
                subject: subject.clone(),
                layer,
                relation: ds.relation.clone(),
                claim_kind,
                domain: unrestricted.clone(),
                check_result: WitnessCheckResult::Verified,
                covered_content_digests: vec![content_digest.to_owned()],
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: fixture.issuer_id.clone(),
                    verifier_profile_id: fixture.verifier_profile_id.clone(),
                    trust_snapshot_digest: Some(hist_snap_digest.clone()),
                    valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                    valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                },
                instantiated_requirement_digest: None,
                derivation_digest: None,
                witness_digest: None,
                signatures: vec![],
                metadata: None,
            };
            let wd = witness_digest_hex(&w).expect("witness digest");
            w.witness_digest = Some(wd.clone());
            let att = OfflineTrustVerifier::sign_attestation(
                &w,
                &hist_snap_digest,
                &fixture.audience,
                &fixture.historical_key.key_id,
                &fixture.historical_key.algorithm,
                &fixture.historical_key.secret_hex,
            )
            .expect("sign attestation");
            let proof = WitnessProof::Attestation(att);
            (
                wd,
                ClaimVerificationInput {
                    witness: w.clone(),
                    proof: proof.clone(),
                },
                CoverageClaimProofEntry {
                    claim_id: claim_id.to_owned(),
                    witness: w,
                    proof: WireWitnessProof::from(&proof),
                },
            )
        };

        let (silver_wd, silver_ci, silver_wire) = make_claim_proof(
            "claim-silver",
            "wit-silver",
            Layer::Silver,
            CompletenessKind::CompleteRelation,
            &silver_digest,
        );
        let (bronze_wd, bronze_ci, bronze_wire) = make_claim_proof(
            "claim-bronze",
            "wit-bronze",
            Layer::Bronze,
            CompletenessKind::ResolutionHistory,
            &bronze_digest,
        );

        let mut cov_manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments: vec![
                SegmentDescriptor {
                    segment_id: "seg-silver".to_owned(),
                    layer: Layer::Silver,
                    relation: ds.relation.clone(),
                    grain: vec!["group".to_owned()],
                    fields: schema.fields.clone(),
                    domain: unrestricted.clone(),
                    temporal_axis: None,
                    completeness_kind: CompletenessKind::CompleteRelation,
                    content_ref: ContentRef::Local {
                        content_digest: silver_digest,
                        byte_length: silver_len,
                    },
                },
                SegmentDescriptor {
                    segment_id: "seg-bronze".to_owned(),
                    layer: Layer::Bronze,
                    relation: ds.relation.clone(),
                    grain: vec!["group".to_owned()],
                    fields: schema.fields.clone(),
                    domain: unrestricted,
                    temporal_axis: None,
                    completeness_kind: CompletenessKind::ResolutionHistory,
                    content_ref: ContentRef::Local {
                        content_digest: bronze_digest,
                        byte_length: 1,
                    },
                },
            ],
            coverage_claims: vec![
                CoverageClaim {
                    claim_id: "claim-silver".to_owned(),
                    segment_id: "seg-silver".to_owned(),
                    witness_digest: Some(silver_wd),
                    establishment_kind: EstablishmentKind::Attested,
                },
                CoverageClaim {
                    claim_id: "claim-bronze".to_owned(),
                    segment_id: "seg-bronze".to_owned(),
                    witness_digest: Some(bronze_wd),
                    establishment_kind: EstablishmentKind::Attested,
                },
            ],
            issuer_id: fixture.issuer_id.clone(),
            verifier_profile_id: fixture.verifier_profile_id.clone(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        cov_manifest.manifest_digest = Some(manifest_digest_hex(&cov_manifest).expect("md"));

        let claim_inputs = BTreeMap::from([
            ("claim-silver".to_owned(), silver_ci),
            ("claim-bronze".to_owned(), bronze_ci),
        ]);
        let claim_proofs_wire = CoverageClaimProofsEntry {
            format: COVERAGE_CLAIM_PROOFS_FORMAT.to_owned(),
            claims: vec![silver_wire, bronze_wire],
        };

        let mut hist_verifier = OfflineTrustVerifier::new();
        hist_verifier
            .register_key(
                &fixture.historical_key.key_id,
                &fixture.historical_key.algorithm,
                &fixture.historical_key.secret_hex,
            )
            .expect("reg hist key");

        let auth = CheckedAuthorization {
            audience: fixture.audience.clone(),
            grant: AudienceGrant::Entitled,
            population_scope: ds.authorization_scope.clone(),
            authorized_relations: BTreeSet::from([ds.relation.clone()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        };
        let catalog_pair =
            PinnedCatalogPair::new(&base_cat_digest, &ev_cat_digest).expect("cat pair");
        let hist_time = UtcTimestamp::parse(&fixture.historical_evaluation_time).expect("ts");
        let curr_time = UtcTimestamp::parse(&fixture.current_evaluation_time).expect("ts");
        let field_types = BTreeMap::new();
        let disjoint = BTreeSet::new();
        let solver_config = CoverageSolverConfig {
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: hist_snap_digest.clone(),
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };

        // Admit baseline query under historical snapshot and capture canonical CoverageDecision.
        let baseline_variant = OperationFootprintVariant::ValueQuery {
            subject: subject.clone(),
            requested_observations: vec![
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ],
        };
        let baseline_fp = derive_operation_footprint(
            &ir,
            &baseline_variant,
            &catalog_meta,
            &field_types,
            FootprintLimits::DEFAULT,
            DomainBudget::DEFAULT,
        )
        .expect("baseline footprint");
        let baseline_solve = verify_and_solve_coverage(
            &VerifyAndSolveRequest {
                footprint: &baseline_fp.footprint,
                manifest: &cov_manifest,
                claim_inputs: &claim_inputs,
                catalog_pair: &catalog_pair,
                trust_snapshot: &hist_snap,
                audience: &fixture.audience,
                scope_binding: Some(&scope_binding),
                evaluation_time: hist_time,
                live_revocation_verified: false,
                catalog: &catalog_meta,
                config: &solver_config,
            },
            &hist_verifier,
            &store,
        )
        .expect("solve baseline");
        let baseline_decision = match baseline_solve {
            CoverageSolveOutcome::Established { decision, .. } => decision,
            other => panic!("expected baseline Established, got {other:?}"),
        };
        let baseline_token = match admit_operation(
            &OperationAdmissionRequest {
                ir: &ir,
                variant: &baseline_variant,
                catalog: &catalog_meta,
                catalog_pair: &catalog_pair,
                field_types: &field_types,
                evidence: OperationEvidenceBundle::SingleSubject {
                    manifest: &cov_manifest,
                    claim_inputs: &claim_inputs,
                    content_adapter: &store,
                    source_history: None,
                },
                trust_snapshot: &hist_snap,
                authorization: &auth,
                evaluation_time: hist_time,
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &disjoint,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &solver_config,
            },
            &hist_verifier,
        ) {
            OperationAdmissionOutcome::Admitted(tok) => *tok,
            other => panic!("expected baseline admitted, got {other:?}"),
        };
        let baseline_decision_digest = baseline_token.decision_digests()[0].clone();

        // Overlay and branch admission under historical snapshot.
        let overlay_targets: Vec<AssertionOverlayTarget> = ds
            .targets
            .iter()
            .map(|t| AssertionOverlayTarget::new(&t.fact_id, &t.run, t.seq).expect("target"))
            .collect();
        let overlay = AssertionOverlay::new(
            &ds.scenario_id,
            OverlayBinding {
                base_cut_digest: scanned.cut_id.clone(),
                provider: fixture.provider.clone(),
                namespace: ds.namespace.clone(),
                relation: ds.relation.clone(),
                scope_digest: scope_binding.scope_digest().to_owned(),
            },
            overlay_targets,
        )
        .expect("overlay");
        let overlay_digest =
            ken_history::compute_assertion_overlay_digest(&overlay).expect("overlay digest");

        let competing_fact_ids: Vec<String> = baseline_silver
            .rows
            .iter()
            .map(|r| r.fact_id.clone())
            .collect();
        let branch_variant = OperationFootprintVariant::SourceRehearsal {
            spec: SourceRehearsalSpec {
                baseline_subject: subject.clone(),
                scenario_id: overlay.scenario_id().to_owned(),
                scenario_digest: overlay_digest,
                explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
                targets: overlay
                    .targets()
                    .iter()
                    .map(|t| SourceRetractionTarget {
                        fact_id: t.fact_id().to_owned(),
                        run: t.run().to_owned(),
                        seq: t.seq(),
                    })
                    .collect(),
                competing_fact_ids,
            },
        };
        let branch_fp = derive_operation_footprint(
            &ir,
            &branch_variant,
            &catalog_meta,
            &field_types,
            FootprintLimits::DEFAULT,
            DomainBudget::DEFAULT,
        )
        .expect("branch footprint");
        let branch_solve = verify_and_solve_coverage(
            &VerifyAndSolveRequest {
                footprint: &branch_fp.footprint,
                manifest: &cov_manifest,
                claim_inputs: &claim_inputs,
                catalog_pair: &catalog_pair,
                trust_snapshot: &hist_snap,
                audience: &fixture.audience,
                scope_binding: Some(&scope_binding),
                evaluation_time: hist_time,
                live_revocation_verified: false,
                catalog: &catalog_meta,
                config: &solver_config,
            },
            &hist_verifier,
            &store,
        )
        .expect("solve branch");
        let branch_decision = match branch_solve {
            CoverageSolveOutcome::Established { decision, .. } => decision,
            other => panic!("expected branch Established, got {other:?}"),
        };

        let branch_token: OperationAdmissionToken = match admit_operation(
            &OperationAdmissionRequest {
                ir: &ir,
                variant: &branch_variant,
                catalog: &catalog_meta,
                catalog_pair: &catalog_pair,
                field_types: &field_types,
                evidence: OperationEvidenceBundle::SingleSubject {
                    manifest: &cov_manifest,
                    claim_inputs: &claim_inputs,
                    content_adapter: &store,
                    source_history: Some(&source_history),
                },
                trust_snapshot: &hist_snap,
                authorization: &auth,
                evaluation_time: hist_time,
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &disjoint,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &solver_config,
            },
            &hist_verifier,
        ) {
            OperationAdmissionOutcome::Admitted(tok) => *tok,
            other => panic!("expected branch admitted, got {other:?}"),
        };
        let branch_decision_digest = branch_token.decision_digests()[0].clone();

        // Execute baseline + branch to build authentic reference commitments.
        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: scanned.cut_id.clone(),
            catalog_digest: base_cat_digest.clone(),
            obligations: vec![],
        };
        let baseline_provider =
            BranchCutProvider::for_baseline(&scanned.cut_id, &ds.relation, baseline_silver_rows);
        let baseline_rows = execute_with_budget(
            &plan,
            &ir,
            &baseline_provider,
            &exec_ctx,
            ExactBudget::default(),
        )
        .expect("exec baseline");
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &exec_ctx,
            &baseline_rows,
            ExecutionMetadata {
                invocation_id: "pr05-baseline-build".to_owned(),
                physical_plan_id: "ken-exec/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("baseline receipt");

        let executed_branch = match orchestrate_parley_scenario_branch(
            &fs_mem,
            root,
            &ParleyBranchRequest {
                inventory: &inventory,
                manifest: &cut_manifest,
                relation: &ds.relation,
                authorization_scope: &ds.authorization_scope,
                overlay: &overlay,
                admission_token: &branch_token,
                source_history: Some(&source_history),
                plan: &plan,
                ir: &ir,
                schema: &schema,
                expected_baseline_receipt: &baseline_receipt,
                exec_ctx: &exec_ctx,
                exec_budget: ExactBudget::default(),
                scenario_budget: ScenarioResolutionBudget::default(),
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            },
        ) {
            BranchExecutionOutcome::Executed(exec) => exec,
            other => panic!("expected executed branch, got {other:?}"),
        };

        // Build baseline bundle entries.
        let pinned_cut_bytes = serde_json::to_vec(&PinnedParleyCutEntry {
            format: PINNED_PARLEY_CUT_FORMAT.to_owned(),
            inventory: inventory.clone(),
            manifest: cut_manifest.clone(),
        })
        .expect("ser cut");
        let claim_proofs_bytes = serde_json::to_vec(&claim_proofs_wire).expect("ser proofs");
        let query_bytes = serde_json::to_vec(&ir).expect("ser ir");
        let base_cat_bytes = serde_json::to_vec(&base_catalog).expect("ser base cat");
        let ev_cat_bytes = serde_json::to_vec(&evidence_catalog).expect("ser ev cat");
        let num_prof_bytes = serde_json::to_vec(&NumericProfileEntry {
            profile: EXACT_PROFILE_ID.to_owned(),
            profile_digest: Some(num_digest),
        })
        .expect("ser num prof");
        let exec_prof_bytes = serde_json::to_vec(&ExecutionProfileEntry {
            profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        })
        .expect("ser exec prof");
        let res_prof_bytes = serde_json::to_vec(&ResolutionProfileEntry {
            version: Some("ken.resolution-profile/v1".to_owned()),
            resolver_version: fixture.resolver_version.clone(),
        })
        .expect("ser res prof");
        let cov_manifest_bytes = serde_json::to_vec(&cov_manifest).expect("ser cov manifest");
        let hist_snap_bytes = serde_json::to_vec(&hist_snap).expect("ser hist snap");

        let baseline_exp_res_bytes =
            serde_json::to_vec(&encode_rows_to_expected_result(&baseline_rows).expect("enc res"))
                .expect("ser exp res");
        let baseline_exp_lin_bytes = canonical_branch_lineage_jcs(
            &BranchLineageRecord::from_rows(&baseline_rows).expect("lin"),
        )
        .expect("lin jcs")
        .into_bytes();
        let baseline_cov_dec_bytes = serde_json::to_vec(&baseline_decision).expect("ser base dec");

        let mut baseline_entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.ir.json".to_owned(),
                bytes: query_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.catalog.json".to_owned(),
                bytes: base_cat_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.catalog.json".to_owned(),
                bytes: ev_cat_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: num_prof_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: exec_prof_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ResolutionProfile,
                path: "profiles/resolution.json".to_owned(),
                bytes: res_prof_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "evidence/coverage.manifest.json".to_owned(),
                bytes: cov_manifest_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageDecision,
                path: "evidence/coverage.decision.json".to_owned(),
                bytes: baseline_cov_dec_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::TrustSnapshot,
                path: "trust/historical.snapshot.json".to_owned(),
                bytes: hist_snap_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/cut.metadata.json".to_owned(),
                bytes: pinned_cut_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/coverage.proofs.json".to_owned(),
                bytes: claim_proofs_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: baseline_exp_res_bytes.clone(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: baseline_exp_lin_bytes.clone(),
            },
        ];
        for (p, b) in &raw_bronze_blobs {
            baseline_entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: p.clone(),
                bytes: b.clone(),
            });
        }

        let baseline_bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            baseline_entries.clone(),
            BundleLimitsV2::default(),
        )
        .expect("export baseline bundle");
        let parent_artifact_digest = baseline_bundle.artifact_digest().to_owned();
        let parent_manifest_bytes =
            encode_manifest_v2_jcs(&baseline_bundle.manifest).expect("parent manifest jcs");

        // Attribute branch to get canonical branch receipt + delta explanation.
        let grain = ["group"];
        let attribution = attribute_executed_branch(&BranchAttributionRequest {
            executed: &executed_branch,
            overlay: &overlay,
            admission_token: &branch_token,
            parent_artifact_digest: &parent_artifact_digest,
            evidence_catalog_digest: &ev_cat_digest,
            resolution_profile_digest: &res_profile_digest,
            strategy: BranchDeltaStrategy::AdditiveWithRankBoundary {
                grain_fields: &grain,
                group_field: "group",
                measure_field: "value",
                rank_field: "group",
                limit: 1,
                predicate: None,
            },
            budget: ExactBudget::default(),
            metadata: &BranchReceiptMetadata {
                invocation_id: "pr05-branch-build".to_owned(),
                physical_plan_id: "ken-exec/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
                viewer_build: None,
            },
        })
        .expect("attribute branch");

        let branch_exp_res_bytes = serde_json::to_vec(
            &encode_rows_to_expected_result(&executed_branch.branch_rows).expect("enc branch res"),
        )
        .expect("ser branch exp res");
        let branch_exp_lin_bytes = canonical_branch_lineage_jcs(&attribution.lineage)
            .expect("branch lin jcs")
            .into_bytes();
        let branch_exp_expl_bytes =
            canonical_branch_delta_jcs(attribution.explanation.as_ref().expect("explanation"))
                .expect("delta jcs")
                .into_bytes();
        let branch_receipt_bytes = canonical_branch_receipt_jcs(&attribution.receipt)
            .expect("branch receipt jcs")
            .into_bytes();
        let baseline_receipt_bytes =
            serde_json::to_vec(&baseline_receipt).expect("ser baseline receipt");
        let overlay_bytes = serialize_assertion_overlay_jcs(&overlay)
            .expect("overlay jcs")
            .into_bytes();
        let branch_cov_dec_bytes =
            serde_json::to_vec(&branch_decision).expect("ser branch decision");

        let mut branch_entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.ir.json".to_owned(),
                bytes: query_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.catalog.json".to_owned(),
                bytes: base_cat_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.catalog.json".to_owned(),
                bytes: ev_cat_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: num_prof_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: exec_prof_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ResolutionProfile,
                path: "profiles/resolution.json".to_owned(),
                bytes: res_prof_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "evidence/coverage.manifest.json".to_owned(),
                bytes: cov_manifest_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageDecision,
                path: "evidence/coverage.decision.json".to_owned(),
                bytes: branch_cov_dec_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::TrustSnapshot,
                path: "trust/historical.snapshot.json".to_owned(),
                bytes: hist_snap_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/cut.metadata.json".to_owned(),
                bytes: pinned_cut_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/coverage.proofs.json".to_owned(),
                bytes: claim_proofs_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/branch.result.json".to_owned(),
                bytes: branch_exp_res_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/branch.lineage.json".to_owned(),
                bytes: branch_exp_lin_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedExplanation,
                path: "expected/branch.delta.json".to_owned(),
                bytes: branch_exp_expl_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::AssertionOverlay,
                path: "branch/overlay.json".to_owned(),
                bytes: overlay_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaselineReceipt,
                path: "branch/baseline.receipt.json".to_owned(),
                bytes: baseline_receipt_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BranchReceipt,
                path: "branch/branch.receipt.json".to_owned(),
                bytes: branch_receipt_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ParentManifest,
                path: "parent/manifest.v2.json".to_owned(),
                bytes: parent_manifest_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Auxiliary,
                path: "parent/expected.result.json".to_owned(),
                bytes: baseline_exp_res_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Auxiliary,
                path: "parent/expected.lineage.json".to_owned(),
                bytes: baseline_exp_lin_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Auxiliary,
                path: "parent/coverage.decision.json".to_owned(),
                bytes: baseline_cov_dec_bytes,
            },
        ];
        for (p, b) in &raw_bronze_blobs {
            branch_entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: p.clone(),
                bytes: b.clone(),
            });
        }

        let parent_ref = ParentRefV2 {
            parent_artifact_digest,
        };
        let branch_bundle = export_bundle_v2(
            BundleKindV2::Branch,
            Some(parent_ref.clone()),
            branch_entries.clone(),
            BundleLimitsV2::default(),
        )
        .expect("export branch bundle");
        assert!(
            branch_bundle.manifest.offline_complete,
            "self-contained branch fixture must be offlineComplete"
        );

        let hist_key_mat = PinnedKeyMaterial {
            key_id: fixture.historical_key.key_id.clone(),
            algorithm: fixture.historical_key.algorithm.clone(),
            secret_hex: fixture.historical_key.secret_hex.clone(),
        };
        let curr_key_mat = PinnedKeyMaterial {
            key_id: fixture.rotated_current_key.key_id.clone(),
            algorithm: fixture.rotated_current_key.algorithm.clone(),
            secret_hex: fixture.rotated_current_key.secret_hex.clone(),
        };

        let same_trust_policy = RecipientVerifyPolicy {
            audience: fixture.audience.clone(),
            authorization_scope: ds.authorization_scope.clone(),
            allowed_relations: BTreeSet::from([ds.relation.clone()]),
            allowed_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            evaluation_time: hist_time,
            current_trust_snapshot: hist_snap,
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            pinned_keys: vec![hist_key_mat.clone()],
            local_reconstructor: None,
            historical_trust: HistoricalTrustPolicy {
                mode: HistoricalTrustMode::AllowPinned,
                authorized_snapshot_digests: BTreeSet::from([hist_snap_digest.clone()]),
                evaluation_time: hist_time,
                pinned_keys: vec![hist_key_mat.clone()],
            },
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            exact_budget: ExactBudget::default(),
            scenario_budget: ScenarioResolutionBudget::default(),
        };

        let rotated_trust_policy = RecipientVerifyPolicy {
            audience: fixture.audience.clone(),
            authorization_scope: ds.authorization_scope.clone(),
            allowed_relations: BTreeSet::from([ds.relation.clone()]),
            allowed_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            evaluation_time: curr_time,
            current_trust_snapshot: curr_snap,
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            pinned_keys: vec![curr_key_mat],
            local_reconstructor: Some(LocalReconstructorPolicy {
                issuer_id: fixture.local_reconstructor_id.clone(),
                verifier_profile_id: fixture.verifier_profile_id.clone(),
            }),
            historical_trust: HistoricalTrustPolicy {
                mode: HistoricalTrustMode::AllowPinned,
                authorized_snapshot_digests: BTreeSet::from([hist_snap_digest.clone()]),
                evaluation_time: hist_time,
                pinned_keys: vec![hist_key_mat],
            },
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            exact_budget: ExactBudget::default(),
            scenario_budget: ScenarioResolutionBudget::default(),
        };

        BuiltFixtureBundles {
            baseline_bundle,
            branch_bundle,
            baseline_entries,
            branch_entries,
            parent_ref,
            same_trust_policy,
            rotated_trust_policy,
            historical_snapshot_digest: hist_snap_digest,
            baseline_decision_digest,
            branch_decision_digest,
            baseline_rows,
            branch_rows: executed_branch.branch_rows,
        }
    }

    fn policy_to_cli_json(policy: &RecipientVerifyPolicy) -> Vec<u8> {
        let mode = match policy.historical_trust.mode {
            HistoricalTrustMode::Deny => "deny",
            HistoricalTrustMode::AllowPinned => "allowPinned",
        };
        let payload = json!({
            "version": VERIFY_POLICY_VERSION,
            "audience": policy.audience,
            "authorizationScope": policy.authorization_scope,
            "allowedRelations": policy.allowed_relations.iter().collect::<Vec<_>>(),
            "allowedObservations": policy.allowed_observations.iter().collect::<Vec<_>>(),
            "evaluationTime": policy.evaluation_time.to_canonical_string(),
            "currentTrustSnapshot": policy.current_trust_snapshot,
            "admissionPolicyDigest": policy.admission_policy_digest,
            "pinnedKeys": policy.pinned_keys,
            "localReconstructor": policy.local_reconstructor,
            "historicalTrust": {
                "mode": mode,
                "authorizedSnapshotDigests": policy.historical_trust.authorized_snapshot_digests.iter().collect::<Vec<_>>(),
                "evaluationTime": policy.historical_trust.evaluation_time.to_canonical_string(),
                "pinnedKeys": policy.historical_trust.pinned_keys,
            },
            "disclosurePolicy": "fullInternal",
        });
        serde_json::to_vec(&payload).expect("serialize policy")
    }

    fn replace_role_bytes(
        entries: &[BundleEntryInputV2],
        target_role: BundleRoleV2,
        new_bytes: &[u8],
    ) -> Vec<BundleEntryInputV2> {
        entries
            .iter()
            .map(|e| match e {
                BundleEntryInputV2::Embedded { role, path, .. } if *role == target_role => {
                    BundleEntryInputV2::Embedded {
                        role: *role,
                        path: path.clone(),
                        bytes: new_bytes.to_vec(),
                    }
                }
                other => other.clone(),
            })
            .collect()
    }

    fn remove_role(
        entries: &[BundleEntryInputV2],
        target_role: BundleRoleV2,
    ) -> Vec<BundleEntryInputV2> {
        entries
            .iter()
            .filter(|e| match e {
                BundleEntryInputV2::Embedded { role, .. }
                | BundleEntryInputV2::External { role, .. } => *role != target_role,
            })
            .cloned()
            .collect()
    }

    fn assert_zero_expected_reads(
        trace: &ken_cli::verify::EvaluatorAccessTrace,
        required_roles: &[BundleRoleV2],
    ) {
        assert_eq!(
            trace.expected_output_read_count, 0,
            "evaluator must read zero expected-output entries"
        );
        assert_eq!(
            trace.forbidden_attempt_count, 0,
            "evaluator must make zero forbidden role requests"
        );
        for forbidden in [
            BundleRoleV2::ExpectedResult,
            BundleRoleV2::ExpectedLineage,
            BundleRoleV2::ExpectedExplanation,
            BundleRoleV2::BaselineReceipt,
            BundleRoleV2::BranchReceipt,
            BundleRoleV2::CoverageDecision,
        ] {
            let count = trace
                .reads_by_role
                .get(forbidden.as_str())
                .copied()
                .unwrap_or(0);
            assert_eq!(
                count, 0,
                "expected-output role {forbidden:?} must have 0 evaluator reads, observed {count}"
            );
        }
        assert!(
            !trace.events.is_empty(),
            "non-zero evaluator read witness required"
        );
        for ev in &trace.events {
            assert!(
                ev.allowed,
                "every recorded event must be an allowed input read"
            );
            assert!(
                !ev.role.is_expected_commitment(),
                "forbidden expected-output role {:?} appeared in trace events",
                ev.role
            );
        }
        for req in required_roles {
            let count = trace.reads_by_role.get(req.as_str()).copied().unwrap_or(0);
            assert!(
                count >= 1,
                "required evaluator input role {req:?} must be read at least once"
            );
        }
    }

    pub mod golden {
        use super::*;

        /// Oracle: RFC 13 §4 (PR05) & Issue #101 `ken_t09_contract::golden` —
        /// `.ken` and `.html` carriers (including distinct HTML shells) yield identical
        /// `VerificationFacts` for baseline, ranked branch (`15 -> 10 / 12`), and E19 branch.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn ken_and_html_carriers_yield_identical_verification_facts() {
            let fixture = load_fixture();
            let limits = VerifyLimits::default();

            for ds in [
                &fixture.datasets.ranked151210,
                &fixture.datasets.e19_unchanged_value,
            ] {
                let built = build_full_fixture(&fixture, ds);

                for bundle in [&built.baseline_bundle, &built.branch_bundle] {
                    let ken_bytes = encode_carrier_v2(bundle, limits.bundle).expect("encode .ken");
                    let html_a = render_html_carrier_v2(
                        bundle,
                        HtmlCarrierProfile::V1,
                        &HtmlShellSpec {
                            title: "Shell Alpha".to_owned(),
                            shell_version: "ken.shell/v1-alpha".to_owned(),
                            static_summary: "Alpha static summary".to_owned(),
                        },
                        limits.html,
                    )
                    .expect("render html A");
                    let html_b = render_html_carrier_v2(
                        bundle,
                        HtmlCarrierProfile::V1,
                        &HtmlShellSpec {
                            title: "Shell Beta".to_owned(),
                            shell_version: "ken.shell/v1-beta".to_owned(),
                            static_summary: "Beta static summary".to_owned(),
                        },
                        limits.html,
                    )
                    .expect("render html B");

                    assert_ne!(html_a.shell_digest, html_b.shell_digest);
                    assert_ne!(html_a.distribution_digest, html_b.distribution_digest);

                    let r_ken = verify_carrier_bytes(
                        &ken_bytes,
                        CarrierFormat::Auto,
                        &built.same_trust_policy,
                        limits,
                    )
                    .expect("verify .ken");
                    let r_html_a = verify_carrier_bytes(
                        &html_a.html_bytes,
                        CarrierFormat::Auto,
                        &built.same_trust_policy,
                        limits,
                    )
                    .expect("verify .html A");
                    let r_html_b = verify_carrier_bytes(
                        &html_b.html_bytes,
                        CarrierFormat::Html,
                        &built.same_trust_policy,
                        limits,
                    )
                    .expect("verify .html B");

                    assert_eq!(r_ken.version, VERIFICATION_REPORT_VERSION);
                    assert_eq!(r_ken.carrier_envelope.carrier_kind, CarrierKind::Ken);
                    assert_eq!(r_html_a.carrier_envelope.carrier_kind, CarrierKind::Html);
                    assert_eq!(r_html_b.carrier_envelope.carrier_kind, CarrierKind::Html);
                    assert_ne!(
                        r_html_a.carrier_envelope.shell_digest,
                        r_html_b.carrier_envelope.shell_digest
                    );

                    // Carrier-invariant verification facts MUST match identically!
                    assert_eq!(r_ken.facts, r_html_a.facts);
                    assert_eq!(r_ken.facts, r_html_b.facts);

                    let jcs_ken = canonicalize_value_jcs(
                        &serde_json::to_value(&r_ken.facts).expect("facts val"),
                    )
                    .expect("jcs ken");
                    let jcs_html = canonicalize_value_jcs(
                        &serde_json::to_value(&r_html_a.facts).expect("facts val"),
                    )
                    .expect("jcs html");
                    assert_eq!(jcs_ken, jcs_html);

                    assert_eq!(r_ken.facts.byte_integrity.status, SectionStatus::Verified);
                    assert_eq!(r_ken.facts.coverage.status, SectionStatus::Verified);
                    assert_eq!(r_ken.facts.replay.status, SectionStatus::Verified);
                    assert_eq!(
                        r_ken.facts.historical_trust.status,
                        HistoricalTrustStatus::Verified
                    );
                    assert!(r_ken.facts.historical_trust.historical_verified);
                    assert_eq!(
                        r_ken.facts.overall_status,
                        OverallVerificationStatus::Verified
                    );
                    if bundle.manifest.kind == BundleKindV2::Baseline {
                        assert_eq!(
                            r_ken.facts.coverage.current_decision_digest.as_deref(),
                            Some(built.baseline_decision_digest.as_str())
                        );
                    } else {
                        assert_eq!(
                            r_ken.facts.coverage.current_decision_digest.as_deref(),
                            Some(built.branch_decision_digest.as_str())
                        );
                    }

                    let required_roles: Vec<BundleRoleV2> = match bundle.manifest.kind {
                        BundleKindV2::Baseline => vec![
                            BundleRoleV2::Query,
                            BundleRoleV2::BaseCatalog,
                            BundleRoleV2::EvidenceCatalog,
                            BundleRoleV2::NumericProfile,
                            BundleRoleV2::ExecutionProfile,
                            BundleRoleV2::CoverageManifest,
                            BundleRoleV2::PinnedInput,
                        ],
                        BundleKindV2::Branch => vec![
                            BundleRoleV2::Query,
                            BundleRoleV2::BaseCatalog,
                            BundleRoleV2::EvidenceCatalog,
                            BundleRoleV2::NumericProfile,
                            BundleRoleV2::ExecutionProfile,
                            BundleRoleV2::ResolutionProfile,
                            BundleRoleV2::CoverageManifest,
                            BundleRoleV2::PinnedInput,
                            BundleRoleV2::AssertionOverlay,
                        ],
                    };
                    assert_zero_expected_reads(&r_ken.evaluator_access_trace, &required_roles);
                    assert_zero_expected_reads(&r_html_a.evaluator_access_trace, &required_roles);
                }

                // Verify expected semantic winner values match fixture oracles independently.
                let base_winner = &built.baseline_rows[0];
                assert_eq!(
                    base_winner.fields.get("group"),
                    Some(&Value::String(ds.expected_baseline_winner.group.clone()))
                );
                let mut tracker = ExactTracker::new(ExactBudget::default());
                let exp_base_total =
                    ExactBigInt::parse_str(&ds.expected_baseline_winner.total, &mut tracker)
                        .expect("base total");
                assert_eq!(
                    base_winner.fields.get("total"),
                    Some(&Value::ExactInt(exp_base_total))
                );
                let expected_base_prefix = format!(
                    "parley:{}:{}:{}@",
                    ds.expected_baseline_winner.fact_id,
                    ds.expected_baseline_winner.run,
                    ds.expected_baseline_winner.seq
                );
                assert!(
                    base_winner
                        .evidence_refs
                        .iter()
                        .any(|r| r.starts_with(&expected_base_prefix)),
                    "baseline winner must cite expected native evidence prefix {expected_base_prefix}"
                );
                let branch_winner = &built.branch_rows[0];
                assert_eq!(
                    branch_winner.fields.get("group"),
                    Some(&Value::String(ds.expected_branch_winner.group.clone()))
                );
                let exp_branch_total =
                    ExactBigInt::parse_str(&ds.expected_branch_winner.total, &mut tracker)
                        .expect("branch total");
                assert_eq!(
                    branch_winner.fields.get("total"),
                    Some(&Value::ExactInt(exp_branch_total))
                );
                let expected_branch_prefix = format!(
                    "parley:{}:{}:{}@",
                    ds.expected_branch_winner.fact_id,
                    ds.expected_branch_winner.run,
                    ds.expected_branch_winner.seq
                );
                assert!(
                    branch_winner
                        .evidence_refs
                        .iter()
                        .any(|r| r.starts_with(&expected_branch_prefix)),
                    "branch winner must cite expected native evidence prefix {expected_branch_prefix}"
                );
            }
        }

        /// Oracle: RFC 13 §4 (PR05) — Current access evaluated under rotated recipient
        /// trust snapshot produces a fresh decision digest distinct from the historical
        /// decision digest, while historical coverage recheck independently reproduces
        /// and verifies the historical decision digest under the authorized historical snapshot.
        #[test]
        fn rotated_current_trust_snapshot_separates_current_and_historical_decisions() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let ken_bytes =
                encode_carrier_v2(&built.branch_bundle, limits.bundle).expect("encode .ken");
            let report = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.rotated_trust_policy,
                limits,
            )
            .expect("verify rotated");

            assert_eq!(report.facts.byte_integrity.status, SectionStatus::Verified);
            assert_eq!(report.facts.coverage.status, SectionStatus::Verified);
            assert!(report.facts.coverage.used_local_reconstruction);
            assert_eq!(report.facts.replay.status, SectionStatus::Verified);
            assert_eq!(
                report.facts.historical_trust.status,
                HistoricalTrustStatus::Verified
            );
            assert!(report.facts.historical_trust.historical_verified);
            assert_eq!(
                report
                    .facts
                    .historical_trust
                    .recomputed_decision_digest
                    .as_deref(),
                Some(built.branch_decision_digest.as_str())
            );
            // Fresh decision digest under rotated trust snapshot differs from historical decision!
            assert_ne!(
                report.facts.coverage.current_decision_digest,
                report.facts.historical_trust.recomputed_decision_digest
            );
            assert_eq!(
                report.facts.overall_status,
                OverallVerificationStatus::Verified
            );
            assert_eq!(report.evaluator_access_trace.expected_output_read_count, 0);
        }

        /// Oracle: Issue #101 CLI scope — `ken verify` binary accepts both `.ken` and `.html`
        /// carriers and returns identical canonical JSON facts with zero expected-output reads.
        #[test]
        fn cli_verify_subcommand_verifies_ken_and_html_carriers_identically() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();
            let dir = scratch_dir("cli-golden");

            let ken_path = dir.join("branch.ken");
            let html_path = dir.join("branch.html");
            let policy_path = dir.join("policy.json");

            let ken_bytes =
                encode_carrier_v2(&built.branch_bundle, limits.bundle).expect("encode .ken");
            let html_doc = render_html_carrier_v2(
                &built.branch_bundle,
                HtmlCarrierProfile::V1,
                &HtmlShellSpec::default(),
                limits.html,
            )
            .expect("render html");

            fs::write(&ken_path, &ken_bytes).expect("write .ken");
            fs::write(&html_path, &html_doc.html_bytes).expect("write .html");
            fs::write(&policy_path, policy_to_cli_json(&built.same_trust_policy))
                .expect("write policy");

            let ken_out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "verify",
                    "--carrier",
                    ken_path.to_str().expect("utf8 path"),
                    "--policy",
                    policy_path.to_str().expect("utf8 path"),
                ])
                .output()
                .expect("run ken verify .ken");
            assert!(
                ken_out.status.success(),
                "ken verify .ken failed: stderr={}",
                String::from_utf8_lossy(&ken_out.stderr)
            );

            let html_out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "verify",
                    "--carrier",
                    html_path.to_str().expect("utf8 path"),
                    "--policy",
                    policy_path.to_str().expect("utf8 path"),
                ])
                .output()
                .expect("run ken verify .html");
            assert!(
                html_out.status.success(),
                "ken verify .html failed: stderr={}",
                String::from_utf8_lossy(&html_out.stderr)
            );

            let ken_json: JsonValue =
                serde_json::from_slice(&ken_out.stdout).expect("parse ken stdout");
            let html_json: JsonValue =
                serde_json::from_slice(&html_out.stdout).expect("parse html stdout");

            assert_eq!(ken_json["version"], VERIFICATION_REPORT_VERSION);
            assert_eq!(ken_json["facts"], html_json["facts"]);
            assert_eq!(ken_json["facts"]["byteIntegrity"]["status"], "verified");
            assert_eq!(ken_json["facts"]["coverage"]["status"], "verified");
            assert_eq!(ken_json["facts"]["replay"]["status"], "verified");
            assert_eq!(ken_json["facts"]["historicalTrust"]["status"], "verified");
            assert_eq!(
                ken_json["evaluatorAccessTrace"]["expectedOutputReadCount"],
                0
            );
            assert_eq!(
                html_json["evaluatorAccessTrace"]["expectedOutputReadCount"],
                0
            );
        }
    }

    pub mod boundary {
        use super::*;

        /// Oracle: Issue #101 `ken_t09_contract::boundary` — A structurally valid `.ken`
        /// or `.html` carrier with an incorrect expected result fails comparison while
        /// reading zero expected outputs during evaluation.
        #[test]
        fn structurally_valid_carrier_with_wrong_expected_result_fails_comparison() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            // Craft a wrong expected result (total 999 instead of 12) with self-consistent
            // resultDigest AND re-export a completely valid v2 bundle container.
            let tracker = ExactTracker::new(ExactBudget::default());
            let wrong_row = Row::with_evidence(
                BTreeMap::from([
                    ("group".to_owned(), Value::String("g2".to_owned())),
                    (
                        "total".to_owned(),
                        Value::ExactInt(ExactBigInt::from_i128(999, &tracker).expect("999")),
                    ),
                ]),
                built.branch_rows[0].evidence_refs.clone(),
            );
            let wrong_exp = encode_rows_to_expected_result(&[wrong_row]).expect("enc wrong");
            let mutated_entries = replace_role_bytes(
                &built.branch_entries,
                BundleRoleV2::ExpectedResult,
                &serde_json::to_vec(&wrong_exp).expect("ser"),
            );
            let mutated_bundle = export_bundle_v2(
                BundleKindV2::Branch,
                Some(built.parent_ref.clone()),
                mutated_entries,
                limits.bundle,
            )
            .expect("structurally valid mutated bundle");

            let ken_bytes = encode_carrier_v2(&mutated_bundle, limits.bundle).expect("ken");
            let html_doc = render_html_carrier_v2(
                &mutated_bundle,
                HtmlCarrierProfile::V1,
                &HtmlShellSpec::default(),
                limits.html,
            )
            .expect("html");

            let r_ken = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect("report emitted");
            let r_html = verify_carrier_bytes(
                &html_doc.html_bytes,
                CarrierFormat::Html,
                &built.same_trust_policy,
                limits,
            )
            .expect("report emitted");

            assert_eq!(r_ken.facts, r_html.facts);
            assert_eq!(r_ken.facts.byte_integrity.status, SectionStatus::Verified);
            assert_eq!(r_ken.facts.coverage.status, SectionStatus::Verified);
            assert_eq!(r_ken.facts.replay.status, SectionStatus::Failed);
            assert_eq!(
                r_ken.facts.overall_status,
                OverallVerificationStatus::Failed
            );
            assert_eq!(r_ken.evaluator_access_trace.expected_output_read_count, 0);
            assert!(
                r_ken
                    .facts
                    .replay
                    .failures
                    .iter()
                    .any(|f| f.code == "EXPECTED_RESULT_MISMATCH")
            );

            // Confirm CLI exits non-zero on negative fixture while printing structured JSON report.
            let dir = scratch_dir("cli-wrong-result");
            let ken_path = dir.join("wrong-result.ken");
            let policy_path = dir.join("policy.json");
            fs::write(&ken_path, &ken_bytes).expect("write");
            fs::write(&policy_path, policy_to_cli_json(&built.same_trust_policy)).expect("write");

            let out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "verify",
                    "--carrier",
                    ken_path.to_str().expect("utf8"),
                    "--policy",
                    policy_path.to_str().expect("utf8"),
                ])
                .output()
                .expect("run ken verify");
            assert!(
                !out.status.success(),
                "CLI must exit non-zero on tampered result"
            );
            let parsed: JsonValue =
                serde_json::from_slice(&out.stdout).expect("structured failure report on stdout");
            assert_eq!(parsed["facts"]["replay"]["status"], "failed");
            assert_eq!(parsed["facts"]["overallStatus"], "failed");
        }

        /// Oracle: Issue #101 `ken_t09_contract::boundary` — A structurally valid carrier
        /// with an incorrect expected lineage fails comparison.
        #[test]
        fn structurally_valid_carrier_with_wrong_expected_lineage_fails_comparison() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let mut forged_lineage =
                BranchLineageRecord::from_rows(&built.branch_rows).expect("lineage");
            forged_lineage.rows[0].evidence_refs =
                vec!["parley:r1:run-a:2@forged-evidence-ref".to_owned()];
            let forged_bytes = canonical_branch_lineage_jcs(&forged_lineage)
                .expect("jcs")
                .into_bytes();

            let mutated_entries = replace_role_bytes(
                &built.branch_entries,
                BundleRoleV2::ExpectedLineage,
                &forged_bytes,
            );
            let mutated_bundle = export_bundle_v2(
                BundleKindV2::Branch,
                Some(built.parent_ref.clone()),
                mutated_entries,
                limits.bundle,
            )
            .expect("valid container");

            let ken_bytes = encode_carrier_v2(&mutated_bundle, limits.bundle).expect("ken");
            let report = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect("report");

            assert_eq!(report.facts.byte_integrity.status, SectionStatus::Verified);
            assert_eq!(report.facts.coverage.status, SectionStatus::Verified);
            assert_eq!(report.facts.replay.status, SectionStatus::Failed);
            assert_eq!(
                report.facts.overall_status,
                OverallVerificationStatus::Failed
            );
            assert!(
                report
                    .facts
                    .replay
                    .failures
                    .iter()
                    .any(|f| f.code == "EXPECTED_LINEAGE_MISMATCH")
            );
        }

        /// Oracle: Prompt + RFC 13 §4 — Verifier never trusts viewer-supplied `resultDigest`
        /// inside `expectedResult` even when row values match (or vice versa).
        #[test]
        fn viewer_supplied_result_digest_mismatch_fails_comparison() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let mut tampered_exp =
                encode_rows_to_expected_result(&built.baseline_rows).expect("enc");
            tampered_exp.result_digest = "0".repeat(64);
            let mutated_entries = replace_role_bytes(
                &built.baseline_entries,
                BundleRoleV2::ExpectedResult,
                &serde_json::to_vec(&tampered_exp).expect("ser"),
            );
            let mutated_bundle =
                export_bundle_v2(BundleKindV2::Baseline, None, mutated_entries, limits.bundle)
                    .expect("valid container");
            let ken_bytes = encode_carrier_v2(&mutated_bundle, limits.bundle).expect("ken");
            let report = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect("report");

            assert_eq!(report.facts.replay.status, SectionStatus::Failed);
            assert_eq!(
                report.facts.overall_status,
                OverallVerificationStatus::Failed
            );
        }

        /// Oracle: Issue #101 `ken_t09_contract::boundary` & RFC 13 §4 — Missing historical
        /// trust material prevents a historical verification claim while reporting completed
        /// checks honestly; `--require-historical-trust` fails closed.
        #[test]
        fn missing_historical_trust_snapshot_withholds_historical_verification_claim() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            // Remove TrustSnapshot from both parent baseline and branch child so the container
            // remains offlineComplete while lacking historical trust material.
            let parent_no_trust_entries =
                remove_role(&built.baseline_entries, BundleRoleV2::TrustSnapshot);
            let parent_no_trust = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                parent_no_trust_entries,
                limits.bundle,
            )
            .expect("valid parent without historical trust snapshot");
            let parent_no_trust_digest = parent_no_trust.artifact_digest().to_owned();
            let parent_no_trust_manifest_bytes =
                encode_manifest_v2_jcs(&parent_no_trust.manifest).expect("parent manifest jcs");

            // Update BranchReceipt.parentArtifactDigest to match the new trustless parent.
            let mut updated_branch_rcpt: BranchReceipt = serde_json::from_slice(
                built
                    .branch_bundle
                    .resolve_singleton_role(BundleRoleV2::BranchReceipt)
                    .and_then(|r| match r {
                        ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => Some(bytes),
                        ken_bundle::EntryResolutionV2::External { .. } => None,
                    })
                    .expect("branch receipt bytes"),
            )
            .expect("parse branch receipt");
            updated_branch_rcpt.parent_artifact_digest = parent_no_trust_digest.clone();
            let updated_branch_rcpt_bytes = canonical_branch_receipt_jcs(&updated_branch_rcpt)
                .expect("jcs")
                .into_bytes();

            let mut no_trust_entries =
                remove_role(&built.branch_entries, BundleRoleV2::TrustSnapshot);
            no_trust_entries = replace_role_bytes(
                &no_trust_entries,
                BundleRoleV2::ParentManifest,
                &parent_no_trust_manifest_bytes,
            );
            no_trust_entries = replace_role_bytes(
                &no_trust_entries,
                BundleRoleV2::BranchReceipt,
                &updated_branch_rcpt_bytes,
            );

            let bundle_no_trust = export_bundle_v2(
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: parent_no_trust_digest,
                }),
                no_trust_entries,
                limits.bundle,
            )
            .expect("valid container without historical trust snapshot");
            assert!(bundle_no_trust.manifest.offline_complete);

            let ken_bytes = encode_carrier_v2(&bundle_no_trust, limits.bundle).expect("ken");
            let report = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.rotated_trust_policy,
                limits,
            )
            .expect("report");

            assert_eq!(report.facts.byte_integrity.status, SectionStatus::Verified);
            assert_eq!(report.facts.coverage.status, SectionStatus::Verified);
            assert_eq!(report.facts.replay.status, SectionStatus::Verified);
            assert_eq!(
                report.facts.historical_trust.status,
                HistoricalTrustStatus::WithheldMissingTrustMaterial
            );
            assert!(!report.facts.historical_trust.historical_verified);
            assert_eq!(
                report.facts.overall_status,
                OverallVerificationStatus::VerifiedWithoutHistoricalTrust
            );
            assert!(report.passed(false));
            assert!(!report.passed(true));

            // CLI with --require-historical-trust MUST exit non-zero!
            let dir = scratch_dir("cli-missing-hist");
            let ken_path = dir.join("no-hist.ken");
            let policy_path = dir.join("policy.json");
            fs::write(&ken_path, &ken_bytes).expect("write");
            fs::write(
                &policy_path,
                policy_to_cli_json(&built.rotated_trust_policy),
            )
            .expect("write");

            let out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "verify",
                    "--carrier",
                    ken_path.to_str().expect("utf8"),
                    "--policy",
                    policy_path.to_str().expect("utf8"),
                    "--require-historical-trust",
                ])
                .output()
                .expect("run cli");
            assert!(
                !out.status.success(),
                "--require-historical-trust must fail when historical trust material is missing"
            );
        }

        /// Oracle: RFC 13 §4 — Embedded historical trust snapshot that is NOT authorized
        /// by the recipient's `HistoricalTrustPolicy` withholds any historical claim.
        #[test]
        fn unauthorized_historical_trust_snapshot_withholds_historical_claim() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let mut policy = built.same_trust_policy.clone();
            policy.historical_trust.mode = HistoricalTrustMode::Deny;

            let ken_bytes = encode_carrier_v2(&built.baseline_bundle, limits.bundle).expect("ken");
            let report = verify_carrier_bytes(&ken_bytes, CarrierFormat::Ken, &policy, limits)
                .expect("report");

            assert_eq!(report.facts.byte_integrity.status, SectionStatus::Verified);
            assert_eq!(report.facts.coverage.status, SectionStatus::Verified);
            assert_eq!(report.facts.replay.status, SectionStatus::Verified);
            assert_eq!(
                report.facts.historical_trust.status,
                HistoricalTrustStatus::WithheldUnauthorizedTrustSnapshot
            );
            assert!(!report.facts.historical_trust.historical_verified);
            assert_eq!(
                report.facts.overall_status,
                OverallVerificationStatus::VerifiedWithoutHistoricalTrust
            );
        }

        /// Oracle: RFC 13 §4 — Tampered historical coverage decision under an authorized
        /// historical trust snapshot fails historical trust verification.
        #[test]
        fn tampered_historical_coverage_decision_fails_under_authorized_snapshot() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let forged_decision = CoverageDecision {
                format: COVERAGE_DECISION_DOMAIN.to_owned(),
                footprint_digest: "a".repeat(64),
                manifest_digest: "b".repeat(64),
                admission_policy_digest: "c".repeat(64),
                trust_profile_digest: built.historical_snapshot_digest.clone(),
                selected_alternative_id: Some("alt-forged".to_owned()),
                status: CoverageDecisionStatus::Established,
                obligations: vec![],
                decision_digest: None,
                signatures: vec![],
                metadata: None,
            };
            let mutated_entries = replace_role_bytes(
                &built.baseline_entries,
                BundleRoleV2::CoverageDecision,
                &serde_json::to_vec(&forged_decision).expect("ser"),
            );
            let mutated =
                export_bundle_v2(BundleKindV2::Baseline, None, mutated_entries, limits.bundle)
                    .expect("valid container");
            let ken_bytes = encode_carrier_v2(&mutated, limits.bundle).expect("ken");
            let report = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect("report");

            assert_eq!(
                report.facts.historical_trust.status,
                HistoricalTrustStatus::Failed
            );
            assert!(!report.facts.historical_trust.historical_verified);
            assert_eq!(
                report.facts.overall_status,
                OverallVerificationStatus::Failed
            );
        }

        /// Oracle: Issue #101 Known failure modes & Risks — Forbidden evaluator role read
        /// is refused and counted; expected-answer smuggling in `PinnedInput` is rejected.
        #[test]
        fn forbidden_role_read_and_circular_input_smuggling_fail_closed() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            // 1. Direct attempt on InstrumentedInputReader to read ExpectedResult fails closed.
            let store = IsolatedEvaluatorInputStore::from_verified_bundle(&built.branch_bundle)
                .expect("isolated store");
            let mut reader = store.reader();
            let err = reader
                .read_singleton(BundleRoleV2::ExpectedResult)
                .expect_err("must forbid ExpectedResult read");
            assert_eq!(
                err,
                VerifyError::ForbiddenEvaluatorRoleRead {
                    role: BundleRoleV2::ExpectedResult,
                }
            );
            assert_eq!(reader.trace().forbidden_attempt_count, 1);
            assert_eq!(reader.trace().expected_output_read_count, 0);

            // 2. Smuggling an ExpectedResult payload inside PinnedInput fails closed.
            let mut smuggled_entries = built.baseline_entries.clone();
            let exp_bytes =
                serde_json::to_vec(&encode_rows_to_expected_result(&built.baseline_rows).unwrap())
                    .unwrap();
            smuggled_entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/smuggled.expected.json".to_owned(),
                bytes: exp_bytes,
            });
            let smuggled_bundle = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                smuggled_entries,
                limits.bundle,
            )
            .expect("valid container");
            let ken_bytes = encode_carrier_v2(&smuggled_bundle, limits.bundle).expect("ken");
            let smuggle_err = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect_err("circular input smuggling must fail closed");
            assert!(
                matches!(smuggle_err, VerifyError::CircularInputSmuggling { .. }),
                "expected CircularInputSmuggling, got {smuggle_err:?}"
            );
        }

        /// Oracle: RFC 13 §4 — Recipient's current authority governs admission; denying
        /// access under current policy fails coverage and skips replay.
        #[test]
        fn recipient_current_authority_denial_blocks_replay() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let mut denied_policy = built.same_trust_policy.clone();
            denied_policy.allowed_relations = BTreeSet::from(["other_relation".to_owned()]);

            let ken_bytes = encode_carrier_v2(&built.baseline_bundle, limits.bundle).expect("ken");
            let report =
                verify_carrier_bytes(&ken_bytes, CarrierFormat::Ken, &denied_policy, limits)
                    .expect("report");

            assert_eq!(report.facts.byte_integrity.status, SectionStatus::Verified);
            assert_eq!(report.facts.coverage.status, SectionStatus::Failed);
            assert_eq!(report.facts.replay.status, SectionStatus::Skipped);
            assert_eq!(
                report.facts.overall_status,
                OverallVerificationStatus::Failed
            );
        }

        /// Oracle: Prompt + RFC 13 §4 — Symlink (`O_NOFOLLOW`), size limits, duplicate HTML
        /// payloads, and external dependencies all fail closed without executing HTML scripts.
        #[test]
        fn symlink_limits_ambiguous_html_and_external_dependency_fail_closed() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let ken_bytes = encode_carrier_v2(&built.baseline_bundle, limits.bundle).expect("ken");
            let html_doc = render_html_carrier_v2(
                &built.baseline_bundle,
                HtmlCarrierProfile::V1,
                &HtmlShellSpec::default(),
                limits.html,
            )
            .expect("html");

            // 1. Symlink rejected via O_NOFOLLOW.
            #[cfg(unix)]
            {
                let dir = scratch_dir("symlink");
                let real_path = dir.join("real.ken");
                let link_path = dir.join("link.ken");
                fs::write(&real_path, &ken_bytes).expect("write real");
                std::os::unix::fs::symlink(&real_path, &link_path).expect("create symlink");
                let err = verify_carrier_path(
                    &link_path,
                    CarrierFormat::Auto,
                    &built.same_trust_policy,
                    limits,
                )
                .expect_err("symlink must be rejected");
                assert!(
                    matches!(err, VerifyError::UnsafeFilePath { .. }),
                    "expected UnsafeFilePath, got {err:?}"
                );
            }

            // 2. Oversized carrier rejected before decoding.
            let mut tiny_limits = limits;
            tiny_limits.bundle.max_carrier_bytes = 32;
            tiny_limits.html.bundle.max_carrier_bytes = 32;
            let lim_err = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                tiny_limits,
            )
            .expect_err("oversized carrier must fail");
            assert!(matches!(lim_err, VerifyError::Carrier(_)));

            // 3. Ambiguous HTML with duplicate inert payload fails closed without executing.
            let mut dup_html = String::from_utf8(html_doc.html_bytes).expect("utf8");
            let extra = "<script id=\"ken-investigation-payload\" type=\"application/vnd.ken.carrier+base64\" data-ken-profile=\"ken.html-carrier/v1\" data-ken-encoding=\"base64\">AAAA</script>";
            dup_html = dup_html.replace("</body>", &format!("{extra}</body>"));
            let html_err = verify_carrier_bytes(
                dup_html.as_bytes(),
                CarrierFormat::Html,
                &built.same_trust_policy,
                limits,
            )
            .expect_err("duplicate HTML payload must fail closed");
            assert!(matches!(html_err, VerifyError::HtmlCarrier(_)));

            // 4. External dependency (offlineComplete == false) fails closed without fetching.
            let mut ext_entries = built.baseline_entries.clone();
            ext_entries.push(BundleEntryInputV2::External {
                role: BundleRoleV2::Auxiliary,
                path: "external/remote.json".to_owned(),
                locator: "https://example.invalid/never-fetch.json".to_owned(),
                size_bytes: 128,
                sha256: "e".repeat(64),
            });
            let ext_bundle =
                export_bundle_v2(BundleKindV2::Baseline, None, ext_entries, limits.bundle)
                    .expect("valid external-declared bundle");
            assert!(!ext_bundle.manifest.offline_complete);
            let ext_ken = encode_carrier_v2(&ext_bundle, limits.bundle).expect("encode ext");
            let ext_report = verify_carrier_bytes(
                &ext_ken,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect("report emitted");
            assert_eq!(
                ext_report.facts.byte_integrity.status,
                SectionStatus::Verified
            );
            assert!(!ext_report.facts.byte_integrity.offline_complete);
            assert_eq!(ext_report.facts.byte_integrity.external_dependency_count, 1);
            assert_eq!(ext_report.facts.coverage.status, SectionStatus::Failed);
            assert_eq!(ext_report.facts.replay.status, SectionStatus::Skipped);
            assert_eq!(
                ext_report.facts.overall_status,
                OverallVerificationStatus::Failed
            );

            // 5. Explicit --format html refuses a .ken binary carrier fail-closed.
            let format_err = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Html,
                &built.same_trust_policy,
                limits,
            )
            .expect_err("explicit Html format must reject raw .ken bytes");
            assert!(matches!(format_err, VerifyError::HtmlCarrier(_)));
        }

        /// Oracle: Issue #101 Test Plan (Fuzz and stress) — Mutating each expected commitment
        /// independently inside an otherwise valid container MUST fail verification.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn independent_commitment_mutation_matrix_catches_every_tampered_field() {
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let orig_branch_receipt: BranchReceipt = serde_json::from_slice(
                built
                    .branch_bundle
                    .resolve_singleton_role(BundleRoleV2::BranchReceipt)
                    .and_then(|r| match r {
                        ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => Some(bytes),
                        ken_bundle::EntryResolutionV2::External { .. } => None,
                    })
                    .expect("branch receipt bytes"),
            )
            .expect("parse branch receipt");

            let flip_hex = |s: &str| -> String {
                let mut chars: Vec<char> = s.chars().collect();
                chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
                chars.into_iter().collect()
            };

            let mut receipt_mutations: Vec<(&str, BranchReceipt)> = Vec::new();
            {
                let mut r = orig_branch_receipt.clone();
                r.result_digest = flip_hex(&r.result_digest);
                receipt_mutations.push(("resultDigest", r));
            }
            {
                let mut r = orig_branch_receipt.clone();
                r.lineage_digest = flip_hex(&r.lineage_digest);
                receipt_mutations.push(("lineageDigest", r));
            }
            {
                let mut r = orig_branch_receipt.clone();
                r.resolution_trace_digest = flip_hex(&r.resolution_trace_digest);
                receipt_mutations.push(("resolutionTraceDigest", r));
            }
            {
                let mut r = orig_branch_receipt.clone();
                r.footprint_digest = flip_hex(&r.footprint_digest);
                receipt_mutations.push(("footprintDigest", r));
            }
            {
                let mut r = orig_branch_receipt.clone();
                r.baseline_derivation_digest = flip_hex(&r.baseline_derivation_digest);
                receipt_mutations.push(("baselineDerivationDigest", r));
            }
            {
                let mut r = orig_branch_receipt.clone();
                r.parent_artifact_digest = flip_hex(&r.parent_artifact_digest);
                receipt_mutations.push(("parentArtifactDigest", r));
            }
            {
                let mut r = orig_branch_receipt.clone();
                r.delta_digest = r.delta_digest.as_deref().map(flip_hex);
                receipt_mutations.push(("deltaDigest", r));
            }

            assert!(
                !receipt_mutations.is_empty(),
                "non-zero mutation matrix witnesses required"
            );
            for (field, mutated_receipt) in receipt_mutations {
                let bytes = canonical_branch_receipt_jcs(&mutated_receipt)
                    .expect("jcs")
                    .into_bytes();
                let entries =
                    replace_role_bytes(&built.branch_entries, BundleRoleV2::BranchReceipt, &bytes);
                let bundle = export_bundle_v2(
                    BundleKindV2::Branch,
                    Some(built.parent_ref.clone()),
                    entries,
                    limits.bundle,
                )
                .expect("valid container");
                let ken_bytes = encode_carrier_v2(&bundle, limits.bundle).expect("ken");
                let report = verify_carrier_bytes(
                    &ken_bytes,
                    CarrierFormat::Ken,
                    &built.same_trust_policy,
                    limits,
                )
                .expect("report");
                assert_eq!(
                    report.facts.overall_status,
                    OverallVerificationStatus::Failed,
                    "mutating BranchReceipt.{field} MUST fail verification"
                );
                assert_eq!(
                    report.facts.replay.status,
                    SectionStatus::Failed,
                    "mutating BranchReceipt.{field} MUST fail replay comparison"
                );
            }

            // Also mutate BaselineReceipt resultDigest independently.
            let mut base_rcpt: ken_exec::DerivationReceipt = serde_json::from_slice(
                built
                    .branch_bundle
                    .resolve_singleton_role(BundleRoleV2::BaselineReceipt)
                    .and_then(|r| match r {
                        ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => Some(bytes),
                        ken_bundle::EntryResolutionV2::External { .. } => None,
                    })
                    .expect("baseline receipt bytes"),
            )
            .expect("parse baseline receipt");
            base_rcpt.result_digest = flip_hex(&base_rcpt.result_digest);
            let entries = replace_role_bytes(
                &built.branch_entries,
                BundleRoleV2::BaselineReceipt,
                &serde_json::to_vec(&base_rcpt).expect("ser"),
            );
            let bundle = export_bundle_v2(
                BundleKindV2::Branch,
                Some(built.parent_ref.clone()),
                entries,
                limits.bundle,
            )
            .expect("valid container");
            let ken_bytes = encode_carrier_v2(&bundle, limits.bundle).expect("ken");
            let report = verify_carrier_bytes(
                &ken_bytes,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect("report");
            assert_eq!(report.facts.replay.status, SectionStatus::Failed);
            assert_eq!(
                report.facts.overall_status,
                OverallVerificationStatus::Failed
            );

            // Also mutate ExpectedExplanation (even while updating BranchReceipt.deltaDigest
            // to match the forged explanation) and confirm independent recomputation catches it.
            let mut forged_expl: ken_delta::BranchDeltaExplanation = serde_json::from_slice(
                built
                    .branch_bundle
                    .resolve_singleton_role(BundleRoleV2::ExpectedExplanation)
                    .and_then(|r| match r {
                        ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => Some(bytes),
                        ken_bundle::EntryResolutionV2::External { .. } => None,
                    })
                    .expect("explanation bytes"),
            )
            .expect("parse explanation");
            forged_expl.silver_transitions.clear();
            let forged_expl_bytes = canonical_branch_delta_jcs(&forged_expl)
                .expect("jcs")
                .into_bytes();
            let forged_expl_digest =
                ken_delta::compute_branch_delta_digest_hex(&forged_expl).expect("digest");
            let mut matching_rcpt = orig_branch_receipt;
            matching_rcpt.delta_digest = Some(forged_expl_digest);
            let mut expl_entries = replace_role_bytes(
                &built.branch_entries,
                BundleRoleV2::ExpectedExplanation,
                &forged_expl_bytes,
            );
            expl_entries = replace_role_bytes(
                &expl_entries,
                BundleRoleV2::BranchReceipt,
                &canonical_branch_receipt_jcs(&matching_rcpt)
                    .expect("jcs")
                    .into_bytes(),
            );
            let expl_bundle = export_bundle_v2(
                BundleKindV2::Branch,
                Some(built.parent_ref.clone()),
                expl_entries,
                limits.bundle,
            )
            .expect("valid container with forged explanation");
            let expl_ken = encode_carrier_v2(&expl_bundle, limits.bundle).expect("ken");
            let expl_report = verify_carrier_bytes(
                &expl_ken,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect("report");
            assert_eq!(expl_report.facts.replay.status, SectionStatus::Failed);
            assert_eq!(
                expl_report.facts.overall_status,
                OverallVerificationStatus::Failed
            );
            assert!(
                expl_report
                    .facts
                    .replay
                    .failures
                    .iter()
                    .any(|f| f.code == "EXPECTED_EXPLANATION_MISMATCH")
            );
        }

        /// Oracle: Issue #101 Test Plan (Fuzz and stress) — Deterministically permuting
        /// and renaming ALL bundle entry paths preserves verification verdicts, replayed
        /// digests, and zero expected-output reads across both `.ken` and `.html` carriers.
        #[test]
        #[allow(clippy::too_many_lines)]
        fn seeded_entry_path_permutation_preserves_verification_facts() {
            const SEED: u64 = 0x5430_3950_5230_3501;
            let mut rng = SeededRng::new(SEED);
            let fixture = load_fixture();
            let built = build_full_fixture(&fixture, &fixture.datasets.ranked151210);
            let limits = VerifyLimits::default();

            let ref_ken = encode_carrier_v2(&built.branch_bundle, limits.bundle).expect("ref ken");
            let ref_report = verify_carrier_bytes(
                &ref_ken,
                CarrierFormat::Ken,
                &built.same_trust_policy,
                limits,
            )
            .expect("ref verify");

            let dirs = ["alpha", "beta", "gamma", "delta", "zeta/nested", "omega"];
            let mut iterations = 0usize;

            for round in 0..20usize {
                let mut permuted: Vec<BundleEntryInputV2> = built
                    .branch_entries
                    .iter()
                    .enumerate()
                    .map(|(idx, entry)| {
                        let d = dirs[rng.next_usize(dirs.len())];
                        let tag = rng.next_u64() & 0xFFFF;
                        let new_path = format!("{d}/e{round}_{idx}_{tag:04x}.dat");
                        match entry {
                            BundleEntryInputV2::Embedded { role, bytes, .. } => {
                                BundleEntryInputV2::Embedded {
                                    role: *role,
                                    path: new_path,
                                    bytes: bytes.clone(),
                                }
                            }
                            BundleEntryInputV2::External {
                                role,
                                locator,
                                size_bytes,
                                sha256,
                                ..
                            } => BundleEntryInputV2::External {
                                role: *role,
                                path: new_path,
                                locator: locator.clone(),
                                size_bytes: *size_bytes,
                                sha256: sha256.clone(),
                            },
                        }
                    })
                    .collect();

                // Fisher-Yates shuffle entry input order.
                for i in (1..permuted.len()).rev() {
                    let j = rng.next_usize(i + 1);
                    permuted.swap(i, j);
                }

                let bundle = export_bundle_v2(
                    BundleKindV2::Branch,
                    Some(built.parent_ref.clone()),
                    permuted,
                    limits.bundle,
                )
                .unwrap_or_else(|e| panic!("seed={SEED:#x} round={round}: export failed: {e}"));

                let ken_bytes = encode_carrier_v2(&bundle, limits.bundle).expect("ken");
                let html_doc = render_html_carrier_v2(
                    &bundle,
                    HtmlCarrierProfile::V1,
                    &HtmlShellSpec::default(),
                    limits.html,
                )
                .expect("html");

                let rk = verify_carrier_bytes(
                    &ken_bytes,
                    CarrierFormat::Ken,
                    &built.same_trust_policy,
                    limits,
                )
                .unwrap_or_else(|e| panic!("seed={SEED:#x} round={round}: ken verify failed: {e}"));
                let rh = verify_carrier_bytes(
                    &html_doc.html_bytes,
                    CarrierFormat::Html,
                    &built.same_trust_policy,
                    limits,
                )
                .unwrap_or_else(|e| {
                    panic!("seed={SEED:#x} round={round}: html verify failed: {e}")
                });

                assert_eq!(
                    rk.facts, rh.facts,
                    "seed={SEED:#x} round={round}: .ken vs .html facts diverged"
                );
                assert_eq!(
                    rk.facts.coverage, ref_report.facts.coverage,
                    "seed={SEED:#x} round={round}: coverage facts changed under path permutation"
                );
                assert_eq!(
                    rk.facts.replay, ref_report.facts.replay,
                    "seed={SEED:#x} round={round}: replay facts changed under path permutation"
                );
                assert_eq!(
                    rk.facts.historical_trust, ref_report.facts.historical_trust,
                    "seed={SEED:#x} round={round}: historical trust changed under path permutation"
                );
                assert_eq!(
                    rk.evaluator_access_trace.expected_output_read_count, 0,
                    "seed={SEED:#x} round={round}: expected-output read violated"
                );
                iterations += 1;
            }
            assert_eq!(iterations, 20);
        }
    }
}
