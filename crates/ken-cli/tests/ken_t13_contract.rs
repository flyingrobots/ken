//! Acceptance contract tests for `T13` — Compare a fresh source cut in a
//! separate trusted reader (`RFC 13` §5, `PR08`, `ADR 0004`, `flyingrobots/ken#105`).
//!
//! Structured into `ken_t13_contract::golden` and `ken_t13_contract::boundary` so:
//! - `cargo test -p ken-cli --test ken_t13_contract`
//! - `cargo test -p ken-cli --test ken_t13_contract ken_t13_contract::golden`
//! - `cargo test -p ken-cli --test ken_t13_contract ken_t13_contract::boundary`
//!
//! These targets execute the exact acceptance probes required by `flyingrobots/ken#105`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t13_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, HtmlCarrierProfile,
        HtmlShellSpec, OfflineReaderLimits, OfflineReaderShellSpec, ParentRefV2, PortableBundleV2,
        decode_carrier_v2, encode_carrier_v2, encode_manifest_v2_jcs, export_bundle_v2,
        render_html_carrier_v2, render_offline_html_reader_v2,
    };
    use ken_canon::canonicalize_value_jcs;
    use ken_catalog::{
        CATALOG_V2_FORMAT, CatalogV2, EVIDENCE_CATALOG_V1_FORMAT, EvidenceCatalogV1, EvidenceRole,
        FieldEvidenceV1, FieldV2, MeasureLaw as CatalogMeasureLaw, RelationEvidenceV1,
        RelationLayer, RelationV2, SemanticProfileId, SemanticTypeV2, catalog_digest_hex,
        evidence_catalog_digest_hex,
    };
    use ken_cli::reader::{
        CONNECTED_READ_REPORT_VERSION, ConnectedReadLimits, ConnectedReadReport,
        LOCAL_PROVIDER_CONFIG_VERSION, LocalParleyProviderAdapter, LocalProviderConfig,
        LocalProviderFileSpec, LocalSourceAuthority, ParleyLiveSnapshot, ParleySourceError,
        ParleySourcePort, ReaderError, SecretCredential, SourceStatus, TrustedReaderSession,
        export_fresh_carrier_to_path, load_local_provider_config_path,
        read_and_compare_carrier_path,
    };
    use ken_cli::verify::{
        COVERAGE_CLAIM_PROOFS_FORMAT, CarrierFormat, CarrierKind, CoverageClaimProofEntry,
        CoverageClaimProofsEntry, DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST, ExecutionProfileEntry,
        HistoricalTrustMode, HistoricalTrustPolicy, LocalReconstructorPolicy, NumericProfileEntry,
        OverallVerificationStatus, PINNED_PARLEY_CUT_FORMAT, PinnedKeyMaterial,
        PinnedParleyCutEntry, RecipientVerifyPolicy, ResolutionProfileEntry, SectionStatus,
        VERIFY_POLICY_VERSION, VerifyLimits, WireWitnessProof, encode_rows_to_expected_result,
        verify_carrier_bytes,
    };
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolveOutcome, CoverageSolverConfig, CutBoundSegmentStore,
        ProofBudget, SegmentRow, VerifyAndSolveRequest, verify_and_solve_coverage,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageManifest,
        CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits,
        EvidenceSubject, ObservationKind, PopulationDomain, SegmentDescriptor, TypedFieldRef,
        WitnessCheckResult, manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintLimits;
    use ken_compiler::operations::{
        DEFAULT_SOURCE_REHEARSAL_VERSION, OperationAdmissionOutcome, OperationAdmissionRequest,
        OperationEvidenceBundle, OperationFootprintVariant, SourceRehearsalSpec,
        SourceRetractionTarget, admit_operation, derive_operation_footprint,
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
        BranchAttributionRequest, BranchDeltaStrategy, BranchLineageRecord, BranchReceiptMetadata,
        attribute_executed_branch, canonical_branch_delta_jcs, canonical_branch_lineage_jcs,
        canonical_branch_receipt_jcs, canonical_resolution_profile_digest_hex,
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
        EXACT_PROFILE_ID, ExactBudget, ExactTracker, NumericProfile, profile_digest_hex,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};
    use sha2::{Digest, Sha256};

    const PR08_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr08_connected_reader.json");

    /// Minimal valid zero-import WebAssembly binary for offline HTML reader fixtures.
    const MINIMAL_VALID_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ken-t13-contract-{}-{label}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn sha256_file_hex(path: &Path) -> String {
        let bytes = fs::read(path).expect("read file for sha256");
        hex::encode(Sha256::digest(&bytes))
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
    struct PrivateMarkers {
        root_segment: String,
        provider_id: String,
        principal: String,
        credential: String,
        live_only_file: String,
        live_only_fact_id: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HostileRedirectMarkers {
        evil_endpoint_url: String,
        evil_root_segment: String,
        script_sentinel: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LeaderExpectation {
        group: String,
        total: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RankedAdvanceDataset {
        namespace: String,
        relation: String,
        authorization_scope: String,
        pinned_files: Vec<FixtureFile>,
        appended_lines_on_second_file: Vec<String>,
        second_advance_lines_on_second_file: Vec<String>,
        expected_pinned_leader: LeaderExpectation,
        expected_first_advance_leader: LeaderExpectation,
        expected_second_advance_leader: LeaderExpectation,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct EvidenceOnlyAdvanceDataset {
        namespace: String,
        relation: String,
        authorization_scope: String,
        pinned_files: Vec<FixtureFile>,
        appended_lines_on_first_file: Vec<String>,
        expected_pinned_leader: LeaderExpectation,
        expected_advance_leader: LeaderExpectation,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr08Datasets {
        ranked_advance: RankedAdvanceDataset,
        evidence_only_advance: EvidenceOnlyAdvanceDataset,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr08Fixture {
        authority_id: String,
        resolver_version: String,
        audience: String,
        issuer_id: String,
        verifier_profile_id: String,
        local_reconstructor_id: String,
        pinned_key: FixtureKey,
        evaluation_time: String,
        private_markers: PrivateMarkers,
        hostile_redirect_markers: HostileRedirectMarkers,
        datasets: Pr08Datasets,
    }

    fn load_fixture() -> Pr08Fixture {
        serde_json::from_str(PR08_FIXTURE_JSON).expect("parse pr08 fixture")
    }

    /// Counting wrapper around any [`ParleySourcePort`] to prove zero provider reads
    /// on denied access, unchecked carriers, or hostile redirect attempts.
    struct CountingSourcePort<P> {
        inner: P,
        calls: AtomicUsize,
    }

    impl<P> CountingSourcePort<P> {
        fn new(inner: P) -> Self {
            Self {
                inner,
                calls: AtomicUsize::new(0),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl<P: ParleySourcePort> ParleySourcePort for CountingSourcePort<P> {
        fn inspect_against_pinned(
            &self,
            pinned_manifest: &ken_history::CutManifest,
            limits: ConnectedReadLimits,
        ) -> Result<ParleyLiveSnapshot, ParleySourceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.inspect_against_pinned(pinned_manifest, limits)
        }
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
                            ken_canon::ExactInt::parse(&i.to_canonical_string())
                                .expect("exact int"),
                        ),
                        Value::ExactRational(_) => panic!("unexpected rational"),
                        Value::Binary64Finite(f) => CanonicalValue::Binary64Finite(*f),
                    };
                    values.insert(k.clone(), cv);
                }
                SegmentRow { values }
            })
            .collect()
    }

    fn build_trust_snapshot(
        fx: &Pr08Fixture,
        namespace: &str,
        relation: &str,
    ) -> (TrustSnapshot, String) {
        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(
                &fx.pinned_key.key_id,
                &fx.pinned_key.algorithm,
                &fx.pinned_key.secret_hex,
            )
            .expect("register key");

        let authorities = vec![
            TrustedAuthority {
                issuer_id: fx.issuer_id.clone(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![
                        AuthorityKind::Attested,
                        AuthorityKind::Reconstructed,
                    ],
                    allowed_verifier_profiles: vec![fx.verifier_profile_id.clone()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![namespace.to_owned()],
                    allowed_audiences: vec![fx.audience.clone()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![relation.to_owned()],
                    allowed_claim_kinds: vec![
                        CompletenessKind::CompleteRelation,
                        CompletenessKind::ResolutionHistory,
                    ],
                    allowed_scope_digests: vec![],
                },
                pinned_keys: vec![TrustedKey {
                    key_id: fx.pinned_key.key_id.clone(),
                    algorithm: fx.pinned_key.algorithm.clone(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                revoked: false,
            },
            TrustedAuthority {
                issuer_id: fx.local_reconstructor_id.clone(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![AuthorityKind::Reconstructed],
                    allowed_verifier_profiles: vec![fx.verifier_profile_id.clone()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![namespace.to_owned()],
                    allowed_audiences: vec![fx.audience.clone()],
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
            },
        ];

        let mut snap = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: format!("snap-pr08-{namespace}"),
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

    struct BuiltPr08Artifacts {
        baseline_bundle: PortableBundleV2,
        baseline_ken_bytes: Vec<u8>,
        offline_html_bytes: Vec<u8>,
        offline_csp_policy: String,
        branch_bundle: Option<PortableBundleV2>,
        branch_ken_bytes: Option<Vec<u8>>,
        policy: RecipientVerifyPolicy,
        policy_json: String,
        pinned_cut_id: String,
        pinned_result_digest: String,
        pinned_lineage_digest: String,
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn build_pr08_artifacts(
        fx: &Pr08Fixture,
        namespace: &str,
        relation: &str,
        authorization_scope: &str,
        pinned_files: &[FixtureFile],
        limit: u64,
        extra_auxiliary: Option<(&str, Vec<u8>)>,
        include_branch: bool,
    ) -> BuiltPr08Artifacts {
        let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut capture_inputs = Vec::new();
        let mut raw_blobs: Vec<(String, Vec<u8>)> = Vec::new();
        for f in pinned_files {
            let full_path = format!("/cut/{}", f.logical_name);
            if let Some((parent, _)) = full_path.rsplit_once('/') {
                fs_mem.create_dir_all(parent, Access::Default).expect("dir");
            }
            let content = format!("{}\n", f.lines.join("\n"));
            let bytes = content.into_bytes();
            fs_mem
                .create_new(&full_path, &bytes, Access::Default)
                .expect("create bronze file");
            capture_inputs.push(CaptureInput {
                logical_name: f.logical_name.clone(),
                path: full_path,
                source: f.source,
            });
            raw_blobs.push((f.logical_name.clone(), bytes));
        }

        let cut_manifest = capture_manifest(&fs_mem, namespace, &capture_inputs).expect("manifest");
        let inventory =
            pin_authoritative_inventory(&fs_mem, namespace, &fx.authority_id, &capture_inputs)
                .expect("inventory");
        let scanned = scan_verified_cut(&fs_mem, "/cut", &cut_manifest).expect("scan");
        let resolved = resolve_verified_cut(&fs_mem, "/cut", &cut_manifest).expect("resolve");
        let source_history = build_source_history_inventory_from_cut(
            &fs_mem,
            "/cut",
            &inventory,
            &cut_manifest,
            relation,
        )
        .expect("source history");

        let (base_cat, ev_cat, base_cat_digest, ev_cat_digest) = build_catalog_pair(relation);
        let catalog_meta = relation_meta_from_name(relation);
        let schema = build_schema(relation);
        let ir = ranked_top_k_query_ir(relation, limit);
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let numeric_profile_digest =
            profile_digest_hex(NumericProfile::ExactV1).expect("num digest");
        let resolution_profile_digest =
            canonical_resolution_profile_digest_hex(&fx.resolver_version).expect("res digest");

        let exec_ctx = ExecContext::with_scopes([relation]);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let silver_rows = decode_silver_rows(&resolved.rows, &schema, &mut tracker, &exec_ctx)
            .expect("decode silver");
        let plan = AdmittedPlan {
            query_ir_digest: ir_digest.clone(),
            cut_digest: scanned.cut_id.clone(),
            catalog_digest: base_cat_digest.clone(),
            obligations: Vec::new(),
        };
        let baseline_provider =
            BranchCutProvider::for_baseline(&scanned.cut_id, relation, silver_rows.clone());
        let baseline_rows = execute_with_budget(
            &plan,
            &ir,
            &baseline_provider,
            &exec_ctx,
            ExactBudget::default(),
        )
        .expect("execute baseline");
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &exec_ctx,
            &baseline_rows,
            ExecutionMetadata {
                invocation_id: "pr08-fixture/baseline".to_owned(),
                physical_plan_id: "ken-exec/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("baseline receipt");

        let scope_binding = ScopeBinding::new(&fx.audience, authorization_scope).expect("scope");
        let (trust_snap, trust_snap_digest) = build_trust_snapshot(fx, namespace, relation);
        let eval_time = UtcTimestamp::parse_in_context(&fx.evaluation_time, "eval").expect("ts");

        let mut verifier = OfflineTrustVerifier::new();
        verifier
            .register_key(
                &fx.pinned_key.key_id,
                &fx.pinned_key.algorithm,
                &fx.pinned_key.secret_hex,
            )
            .expect("reg key");

        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: namespace.to_owned(),
            native_cut_digest: scanned.cut_id.clone(),
            resolver_version: fx.resolver_version.clone(),
            catalog_digest: base_cat_digest.clone(),
            evidence_catalog_digest: Some(ev_cat_digest.clone()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: numeric_profile_digest.clone(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope_binding.scope_digest().to_owned(),
        };

        let mut seg_store =
            CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, namespace, &scanned.cut_id)
                .expect("seg store");
        let seg_rows = silver_rows_to_segment_rows(&silver_rows);
        let (silver_digest, _) = seg_store
            .register_segment_rows("seg-silver", seg_rows.clone())
            .expect("reg silver");
        let bronze_digest = source_history.canonical_digest_hex().expect("bronze dig");
        seg_store
            .register_verified_segment("seg-bronze", &bronze_digest, seg_rows)
            .expect("reg bronze");

        let unrestricted = PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        };

        let make_attested = |wid: &str,
                             layer: Layer,
                             claim_kind: CompletenessKind,
                             content_digest: &str|
         -> (String, ClaimVerificationInput) {
            let mut w = CoverageWitness {
                format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                witness_id: wid.to_owned(),
                subject: subject.clone(),
                layer,
                relation: relation.to_owned(),
                claim_kind,
                domain: unrestricted.clone(),
                check_result: WitnessCheckResult::Verified,
                covered_content_digests: vec![content_digest.to_owned()],
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: fx.issuer_id.clone(),
                    verifier_profile_id: fx.verifier_profile_id.clone(),
                    trust_snapshot_digest: Some(trust_snap_digest.clone()),
                    valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                    valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                },
                instantiated_requirement_digest: None,
                derivation_digest: None,
                witness_digest: None,
                signatures: Vec::new(),
                metadata: None,
            };
            let wd = witness_digest_hex(&w).expect("wd");
            w.witness_digest = Some(wd.clone());
            let att = OfflineTrustVerifier::sign_attestation(
                &w,
                &trust_snap_digest,
                &fx.audience,
                &fx.pinned_key.key_id,
                &fx.pinned_key.algorithm,
                &fx.pinned_key.secret_hex,
            )
            .expect("sign att");
            (
                wd,
                ClaimVerificationInput {
                    witness: w,
                    proof: WitnessProof::Attestation(att),
                },
            )
        };

        let (silver_wd, silver_ci) = make_attested(
            "wit-pr08-silver",
            Layer::Silver,
            CompletenessKind::CompleteRelation,
            &silver_digest,
        );
        let (bronze_wd, bronze_ci) = make_attested(
            "wit-pr08-bronze",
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
                    relation: relation.to_owned(),
                    grain: vec!["group".to_owned()],
                    fields: schema.fields.clone(),
                    domain: unrestricted.clone(),
                    temporal_axis: None,
                    completeness_kind: CompletenessKind::CompleteRelation,
                    content_ref: ContentRef::Local {
                        content_digest: silver_digest,
                        byte_length: 1,
                    },
                },
                SegmentDescriptor {
                    segment_id: "seg-bronze".to_owned(),
                    layer: Layer::Bronze,
                    relation: relation.to_owned(),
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
            issuer_id: fx.issuer_id.clone(),
            verifier_profile_id: fx.verifier_profile_id.clone(),
            manifest_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        cov_manifest.manifest_digest = Some(manifest_digest_hex(&cov_manifest).expect("cov dig"));

        let claim_inputs_map = BTreeMap::from([
            ("claim-silver".to_owned(), silver_ci.clone()),
            ("claim-bronze".to_owned(), bronze_ci.clone()),
        ]);

        let field_types = BTreeMap::from([
            (
                (relation.to_owned(), "group".to_owned()),
                SemanticType::String,
            ),
            (
                (relation.to_owned(), "value".to_owned()),
                SemanticType::ExactInt,
            ),
        ]);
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
        .expect("fp");
        let solver_cfg = CoverageSolverConfig {
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_snap_digest.clone(),
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let cat_pair = PinnedCatalogPair::new(&base_cat_digest, &ev_cat_digest).expect("cat pair");
        let auth = CheckedAuthorization {
            audience: fx.audience.clone(),
            grant: AudienceGrant::Entitled,
            population_scope: authorization_scope.to_owned(),
            authorized_relations: BTreeSet::from([relation.to_owned()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
        };
        let baseline_cov_decision = match verify_and_solve_coverage(
            &VerifyAndSolveRequest {
                footprint: &baseline_fp.footprint,
                manifest: &cov_manifest,
                claim_inputs: &claim_inputs_map,
                catalog_pair: &cat_pair,
                trust_snapshot: &trust_snap,
                audience: &fx.audience,
                scope_binding: Some(&scope_binding),
                evaluation_time: eval_time,
                live_revocation_verified: false,
                catalog: &catalog_meta,
                config: &solver_cfg,
            },
            &verifier,
            &seg_store,
        )
        .expect("solve baseline")
        {
            CoverageSolveOutcome::Established { decision, .. } => decision,
            other => panic!("expected baseline coverage established, got {other:?}"),
        };

        let expected_result_entry =
            encode_rows_to_expected_result(&baseline_rows).expect("encode expected result");
        let baseline_lineage = BranchLineageRecord::from_rows(&baseline_rows).expect("lineage");
        let baseline_lineage_jcs =
            canonical_branch_lineage_jcs(&baseline_lineage).expect("lineage jcs");
        let baseline_lineage_digest =
            ken_delta::compute_branch_lineage_digest_hex(&baseline_lineage).expect("lin dig");

        let pinned_cut_entry = PinnedParleyCutEntry {
            format: PINNED_PARLEY_CUT_FORMAT.to_owned(),
            inventory: inventory.clone(),
            manifest: cut_manifest.clone(),
        };
        let claim_proofs_entry = CoverageClaimProofsEntry {
            format: COVERAGE_CLAIM_PROOFS_FORMAT.to_owned(),
            claims: vec![
                CoverageClaimProofEntry {
                    claim_id: "claim-silver".to_owned(),
                    witness: silver_ci.witness.clone(),
                    proof: WireWitnessProof::from(&silver_ci.proof),
                },
                CoverageClaimProofEntry {
                    claim_id: "claim-bronze".to_owned(),
                    witness: bronze_ci.witness.clone(),
                    proof: WireWitnessProof::from(&bronze_ci.proof),
                },
            ],
        };

        let emb = |role: BundleRoleV2, path: &str, bytes: Vec<u8>| BundleEntryInputV2::Embedded {
            role,
            path: path.to_owned(),
            bytes,
        };
        let mut entries = vec![
            emb(
                BundleRoleV2::Query,
                "query/query.ir.json",
                canonicalize_value_jcs(&serde_json::to_value(&ir).expect("ir val")).expect("jcs"),
            ),
            emb(
                BundleRoleV2::BaseCatalog,
                "catalog/base.v2.json",
                canonicalize_value_jcs(&serde_json::to_value(&base_cat).expect("cat"))
                    .expect("jcs"),
            ),
            emb(
                BundleRoleV2::EvidenceCatalog,
                "catalog/evidence.v1.json",
                canonicalize_value_jcs(&serde_json::to_value(&ev_cat).expect("ev")).expect("jcs"),
            ),
            emb(
                BundleRoleV2::NumericProfile,
                "profiles/numeric.json",
                canonicalize_value_jcs(
                    &serde_json::to_value(&NumericProfileEntry {
                        profile: EXACT_PROFILE_ID.to_owned(),
                        profile_digest: Some(numeric_profile_digest.clone()),
                    })
                    .expect("num"),
                )
                .expect("jcs"),
            ),
            emb(
                BundleRoleV2::ExecutionProfile,
                "profiles/execution.json",
                canonicalize_value_jcs(
                    &serde_json::to_value(&ExecutionProfileEntry {
                        profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    })
                    .expect("exec"),
                )
                .expect("jcs"),
            ),
            emb(
                BundleRoleV2::ResolutionProfile,
                "profiles/resolution.json",
                canonicalize_value_jcs(
                    &serde_json::to_value(&ResolutionProfileEntry {
                        version: Some("ken.resolution-profile/v1".to_owned()),
                        resolver_version: fx.resolver_version.clone(),
                    })
                    .expect("res"),
                )
                .expect("jcs"),
            ),
            emb(
                BundleRoleV2::CoverageManifest,
                "evidence/coverage-manifest.json",
                canonicalize_value_jcs(&serde_json::to_value(&cov_manifest).expect("cov"))
                    .expect("jcs"),
            ),
            emb(
                BundleRoleV2::CoverageDecision,
                "evidence/coverage-decision.json",
                canonicalize_value_jcs(&serde_json::to_value(&baseline_cov_decision).expect("dec"))
                    .expect("jcs"),
            ),
            emb(
                BundleRoleV2::TrustSnapshot,
                "evidence/trust-snapshot.json",
                canonicalize_value_jcs(&serde_json::to_value(&trust_snap).expect("snap"))
                    .expect("jcs"),
            ),
            emb(
                BundleRoleV2::PinnedInput,
                "inputs/pinned-cut.json",
                canonicalize_value_jcs(&serde_json::to_value(&pinned_cut_entry).expect("cut"))
                    .expect("jcs"),
            ),
            emb(
                BundleRoleV2::PinnedInput,
                "inputs/claim-proofs.json",
                canonicalize_value_jcs(&serde_json::to_value(&claim_proofs_entry).expect("proofs"))
                    .expect("jcs"),
            ),
            emb(
                BundleRoleV2::ExpectedResult,
                "expected/result.json",
                canonicalize_value_jcs(
                    &serde_json::to_value(&expected_result_entry).expect("exp res"),
                )
                .expect("jcs"),
            ),
            emb(
                BundleRoleV2::ExpectedLineage,
                "expected/lineage.json",
                baseline_lineage_jcs.into_bytes(),
            ),
        ];
        for (logical, blob) in &raw_blobs {
            entries.push(emb(
                BundleRoleV2::PinnedInput,
                &format!("inputs/bronze/{logical}"),
                blob.clone(),
            ));
        }
        if let Some((aux_path, aux_bytes)) = extra_auxiliary {
            entries.push(emb(BundleRoleV2::Auxiliary, aux_path, aux_bytes));
        }

        let baseline_bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries.clone(),
            BundleLimitsV2::default(),
        )
        .expect("export baseline bundle");
        let baseline_ken_bytes =
            encode_carrier_v2(&baseline_bundle, BundleLimitsV2::default()).expect("encode ken");

        let offline_doc = render_offline_html_reader_v2(
            &baseline_bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec {
                title: format!("PR08 Offline Investigation ({namespace})"),
                static_summary: "Unverified static summary (offline replay not run).".to_owned(),
                ..OfflineReaderShellSpec::default()
            },
            MINIMAL_VALID_WASM,
            OfflineReaderLimits::default(),
        )
        .expect("render offline html");

        let (branch_bundle, branch_ken_bytes) = if include_branch {
            let overlay = AssertionOverlay::new(
                "pr08-branch-retract-r1",
                OverlayBinding {
                    base_cut_digest: scanned.cut_id.clone(),
                    provider: PARLEY_PROVIDER_KIND.to_owned(),
                    namespace: namespace.to_owned(),
                    relation: relation.to_owned(),
                    scope_digest: scope_binding.scope_digest().to_owned(),
                },
                vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
            )
            .expect("overlay");
            let overlay_digest =
                ken_history::compute_assertion_overlay_digest(&overlay).expect("ov dig");
            let competing_fact_ids: Vec<String> =
                resolved.rows.iter().map(|r| r.fact_id.clone()).collect();
            let branch_variant = OperationFootprintVariant::SourceRehearsal {
                spec: SourceRehearsalSpec {
                    baseline_subject: subject,
                    scenario_id: overlay.scenario_id().to_owned(),
                    scenario_digest: overlay_digest.clone(),
                    explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
                    targets: vec![SourceRetractionTarget {
                        fact_id: "r1".to_owned(),
                        run: "run-a".to_owned(),
                        seq: 2,
                    }],
                    competing_fact_ids,
                },
            };
            let cat_pair =
                PinnedCatalogPair::new(&base_cat_digest, &ev_cat_digest).expect("cat pair");
            let branch_token = match admit_operation(
                &OperationAdmissionRequest {
                    ir: &ir,
                    variant: &branch_variant,
                    catalog: &catalog_meta,
                    catalog_pair: &cat_pair,
                    field_types: &field_types,
                    evidence: OperationEvidenceBundle::SingleSubject {
                        manifest: &cov_manifest,
                        claim_inputs: &claim_inputs_map,
                        content_adapter: &seg_store,
                        source_history: Some(&source_history),
                    },
                    trust_snapshot: &trust_snap,
                    authorization: &auth,
                    evaluation_time: eval_time,
                    live_revocation_verified: false,
                    disjointness_evidence: &[],
                    required_disjointness_fields: &BTreeSet::new(),
                    footprint_limits: FootprintLimits::DEFAULT,
                    domain_budget: DomainBudget::DEFAULT,
                    solver_config: &solver_cfg,
                },
                &verifier,
            ) {
                OperationAdmissionOutcome::Admitted(tok) => *tok,
                other => panic!("expected branch admission, got {other:?}"),
            };

            let branch_outcome = orchestrate_parley_scenario_branch(
                &fs_mem,
                "/cut",
                &ParleyBranchRequest {
                    inventory: &inventory,
                    manifest: &cut_manifest,
                    relation,
                    plan: &plan,
                    ir: &ir,
                    schema: &schema,
                    authorization_scope,
                    overlay: &overlay,
                    admission_token: &branch_token,
                    source_history: Some(&source_history),
                    expected_baseline_receipt: &baseline_receipt,
                    exec_ctx: &exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
                    exec_budget: ExactBudget::default(),
                    scenario_budget: ScenarioResolutionBudget::default(),
                },
            );
            let executed = match branch_outcome {
                BranchExecutionOutcome::Executed(e) => *e,
                other => panic!("expected executed branch, got {other:?}"),
            };
            let parent_ref = ParentRefV2 {
                parent_artifact_digest: baseline_bundle.artifact_digest().to_owned(),
            };
            let attributed = attribute_executed_branch(&BranchAttributionRequest {
                executed: &executed,
                overlay: &overlay,
                admission_token: &branch_token,
                parent_artifact_digest: &parent_ref.parent_artifact_digest,
                evidence_catalog_digest: &ev_cat_digest,
                resolution_profile_digest: &resolution_profile_digest,
                strategy: BranchDeltaStrategy::AdditiveWithRankBoundary {
                    grain_fields: &["group"],
                    group_field: "group",
                    measure_field: "value",
                    rank_field: "group",
                    limit: usize::try_from(limit).expect("limit"),
                    predicate: None,
                },
                budget: ExactBudget::default(),
                metadata: &BranchReceiptMetadata {
                    invocation_id: "pr08-fixture/branch".to_owned(),
                    physical_plan_id: "ken-exec/v1".to_owned(),
                    elapsed_ms: 0,
                    cache_hit: false,
                    viewer_build: None,
                },
            })
            .expect("attribute branch");

            let branch_expected_res = encode_rows_to_expected_result(&executed.branch_rows)
                .expect("branch expected result");
            let branch_lineage_jcs =
                canonical_branch_lineage_jcs(&attributed.lineage).expect("br lin");
            let branch_receipt_jcs =
                canonical_branch_receipt_jcs(&attributed.receipt).expect("br rec");
            let parent_manifest_jcs =
                encode_manifest_v2_jcs(&baseline_bundle.manifest).expect("parent man");
            let overlay_jcs = serialize_assertion_overlay_jcs(&overlay).expect("ov jcs");

            let mut br_entries: Vec<BundleEntryInputV2> = entries
                .iter()
                .map(|e| match e {
                    BundleEntryInputV2::Embedded {
                        role:
                            BundleRoleV2::ExpectedResult
                            | BundleRoleV2::ExpectedLineage
                            | BundleRoleV2::CoverageDecision,
                        path,
                        bytes,
                    } => BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::Auxiliary,
                        path: format!("parent/{path}"),
                        bytes: bytes.clone(),
                    },
                    other => other.clone(),
                })
                .collect();
            br_entries.push(emb(
                BundleRoleV2::ExpectedResult,
                "expected/result.json",
                canonicalize_value_jcs(
                    &serde_json::to_value(&branch_expected_res).expect("br exp"),
                )
                .expect("jcs"),
            ));
            br_entries.push(emb(
                BundleRoleV2::ExpectedLineage,
                "expected/lineage.json",
                branch_lineage_jcs.into_bytes(),
            ));
            if let Some(expl) = attributed.explanation.as_ref() {
                br_entries.push(emb(
                    BundleRoleV2::ExpectedExplanation,
                    "expected/explanation.json",
                    canonical_branch_delta_jcs(expl)
                        .expect("expl jcs")
                        .into_bytes(),
                ));
            }
            br_entries.push(emb(
                BundleRoleV2::AssertionOverlay,
                "branch/overlay.json",
                overlay_jcs.into_bytes(),
            ));
            br_entries.push(emb(
                BundleRoleV2::BaselineReceipt,
                "branch/baseline-receipt.json",
                canonicalize_value_jcs(&serde_json::to_value(&baseline_receipt).expect("brec"))
                    .expect("jcs"),
            ));
            br_entries.push(emb(
                BundleRoleV2::BranchReceipt,
                "branch/branch-receipt.json",
                branch_receipt_jcs.into_bytes(),
            ));
            br_entries.push(emb(
                BundleRoleV2::ParentManifest,
                "branch/parent-manifest.json",
                parent_manifest_jcs,
            ));

            let br_bundle = export_bundle_v2(
                BundleKindV2::Branch,
                Some(parent_ref),
                br_entries,
                BundleLimitsV2::default(),
            )
            .expect("export branch bundle");
            let br_ken =
                encode_carrier_v2(&br_bundle, BundleLimitsV2::default()).expect("encode br ken");
            (Some(br_bundle), Some(br_ken))
        } else {
            (None, None)
        };

        let policy = RecipientVerifyPolicy {
            audience: fx.audience.clone(),
            authorization_scope: authorization_scope.to_owned(),
            allowed_relations: BTreeSet::from([relation.to_owned()]),
            allowed_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            evaluation_time: eval_time,
            current_trust_snapshot: trust_snap.clone(),
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            pinned_keys: vec![PinnedKeyMaterial {
                key_id: fx.pinned_key.key_id.clone(),
                algorithm: fx.pinned_key.algorithm.clone(),
                secret_hex: fx.pinned_key.secret_hex.clone(),
            }],
            authorized_inventory_digests: BTreeSet::new(),
            local_reconstructor: Some(LocalReconstructorPolicy {
                issuer_id: fx.local_reconstructor_id.clone(),
                verifier_profile_id: fx.verifier_profile_id.clone(),
            }),
            historical_trust: HistoricalTrustPolicy {
                mode: HistoricalTrustMode::AllowPinned,
                authorized_snapshot_digests: BTreeSet::from([trust_snap_digest.clone()]),
                evaluation_time: eval_time,
                pinned_keys: vec![PinnedKeyMaterial {
                    key_id: fx.pinned_key.key_id.clone(),
                    algorithm: fx.pinned_key.algorithm.clone(),
                    secret_hex: fx.pinned_key.secret_hex.clone(),
                }],
            },
            disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
            exact_budget: ExactBudget::default(),
            scenario_budget: ScenarioResolutionBudget::default(),
        };

        let policy_json = serde_json::to_string_pretty(&json!({
            "version": VERIFY_POLICY_VERSION,
            "audience": fx.audience,
            "authorizationScope": authorization_scope,
            "allowedRelations": [relation],
            "allowedObservations": ["values", "rowMultiplicity", "rowOrder", "lineage", "resolutionHistory"],
            "evaluationTime": fx.evaluation_time,
            "currentTrustSnapshot": trust_snap,
            "admissionPolicyDigest": DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST,
            "pinnedKeys": [{
                "keyId": fx.pinned_key.key_id,
                "algorithm": fx.pinned_key.algorithm,
                "secretHex": fx.pinned_key.secret_hex
            }],
            "localReconstructor": {
                "issuerId": fx.local_reconstructor_id,
                "verifierProfileId": fx.verifier_profile_id
            },
            "historicalTrust": {
                "mode": "allowPinned",
                "authorizedSnapshotDigests": [trust_snap_digest],
                "evaluationTime": fx.evaluation_time,
                "pinnedKeys": [{
                    "keyId": fx.pinned_key.key_id,
                    "algorithm": fx.pinned_key.algorithm,
                    "secretHex": fx.pinned_key.secret_hex
                }]
            },
            "disclosurePolicy": "redactedGeneric"
        }))
        .expect("serialize policy json");

        BuiltPr08Artifacts {
            baseline_bundle,
            baseline_ken_bytes,
            offline_html_bytes: offline_doc.html_bytes,
            offline_csp_policy: offline_doc.csp_policy,
            branch_bundle,
            branch_ken_bytes,
            policy,
            policy_json,
            pinned_cut_id: scanned.cut_id,
            pinned_result_digest: baseline_receipt.result_digest,
            pinned_lineage_digest: baseline_lineage_digest,
        }
    }

    fn write_parley_store(root: &Path, files: &[FixtureFile]) {
        for f in files {
            let full = root.join(&f.logical_name);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("mkdir store parent");
            }
            let body = format!("{}\n", f.lines.join("\n"));
            fs::write(&full, body).expect("write bronze store file");
        }
    }

    fn append_lines_to_store_file(root: &Path, logical_name: &str, extra_lines: &[String]) {
        let full = root.join(logical_name);
        let mut existing = fs::read_to_string(&full).expect("read existing store file");
        for line in extra_lines {
            existing.push_str(line);
            existing.push('\n');
        }
        fs::write(&full, existing).expect("append store file");
    }

    fn build_local_provider_config(
        fx: &Pr08Fixture,
        root_path: PathBuf,
        namespace: &str,
        relation: &str,
        scope: &str,
        files: &[FixtureFile],
        allow_fresh_cut_read: bool,
    ) -> LocalProviderConfig {
        LocalProviderConfig {
            provider_id: fx.private_markers.provider_id.clone(),
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            root_path,
            namespace: namespace.to_owned(),
            files: files
                .iter()
                .map(|f| LocalProviderFileSpec {
                    logical_name: f.logical_name.clone(),
                    source: f.source,
                })
                .collect(),
            authority: LocalSourceAuthority {
                principal: fx.private_markers.principal.clone(),
                granted_namespaces: BTreeSet::from([namespace.to_owned()]),
                granted_relations: BTreeSet::from([relation.to_owned()]),
                granted_scopes: BTreeSet::from([scope.to_owned()]),
                allow_fresh_cut_read,
                credential: Some(SecretCredential::new(fx.private_markers.credential.clone())),
                expected_credential: Some(SecretCredential::new(
                    fx.private_markers.credential.clone(),
                )),
            },
        }
    }

    fn provider_config_to_json(cfg: &LocalProviderConfig) -> String {
        let files_json: Vec<JsonValue> = cfg
            .files
            .iter()
            .map(|f| {
                json!({
                    "logicalName": f.logical_name,
                    "source": f.source,
                })
            })
            .collect();
        serde_json::to_string_pretty(&json!({
            "version": LOCAL_PROVIDER_CONFIG_VERSION,
            "providerId": cfg.provider_id,
            "providerKind": cfg.provider_kind,
            "rootPath": cfg.root_path.display().to_string(),
            "namespace": cfg.namespace,
            "files": files_json,
            "authority": {
                "principal": cfg.authority.principal,
                "grantedNamespaces": cfg.authority.granted_namespaces.iter().collect::<Vec<_>>(),
                "grantedRelations": cfg.authority.granted_relations.iter().collect::<Vec<_>>(),
                "grantedScopes": cfg.authority.granted_scopes.iter().collect::<Vec<_>>(),
                "allowFreshCutRead": cfg.authority.allow_fresh_cut_read,
                "credential": cfg.authority.credential.as_ref().map(SecretCredential::as_str),
                "expectedCredential": cfg.authority.expected_credential.as_ref().map(SecretCredential::as_str),
            }
        }))
        .expect("serialize local provider config")
    }

    fn assert_no_forbidden_markers(surface_name: &str, hay: &[u8], forbidden: &[&str]) {
        let lossy = String::from_utf8_lossy(hay);
        for marker in forbidden {
            assert!(
                !marker.is_empty(),
                "forbidden marker in {surface_name} must be non-empty"
            );
            assert!(
                !lossy.contains(marker),
                "PRIVACY/CREDENTIAL LEAK in {surface_name}: found forbidden marker {marker:?}"
            );
        }
    }

    // =========================================================================
    // GOLDEN ACCEPTANCE SUITE (`ken_t13_contract::golden`)
    // =========================================================================
    mod golden {
        use super::*;

        #[test]
        fn matching_local_cut_reports_match_and_preserves_pinned_artifact_digest() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("golden-match");
            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);

            let cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let adapter = LocalParleyProviderAdapter::from_config(&cfg);

            // Both .ken and offline .html carriers must report an exact Match with identical pinned digest.
            for (carrier_bytes, fmt, expected_kind) in [
                (
                    &built.baseline_ken_bytes,
                    CarrierFormat::Ken,
                    CarrierKind::Ken,
                ),
                (
                    &built.offline_html_bytes,
                    CarrierFormat::Html,
                    CarrierKind::Html,
                ),
            ] {
                let mut session = TrustedReaderSession::open_carrier_bytes(
                    carrier_bytes,
                    fmt,
                    &built.policy,
                    true,
                    ConnectedReadLimits::default(),
                )
                .expect("open carrier in trusted reader");
                let report = session
                    .compare_with_source(&cfg, &adapter)
                    .expect("compare matching source");

                assert_eq!(report.version, CONNECTED_READ_REPORT_VERSION);
                assert_eq!(report.pinned.carrier_envelope.carrier_kind, expected_kind);
                assert_eq!(
                    report.pinned.artifact_digest,
                    built.baseline_bundle.artifact_digest()
                );
                assert_eq!(report.pinned.pinned_cut_id, built.pinned_cut_id);
                assert_eq!(
                    report.pinned.pinned_result_digest,
                    built.pinned_result_digest
                );
                assert_eq!(
                    report.source_comparison.source_status,
                    SourceStatus::Matched
                );
                assert!(report.source_comparison.pinned_cut_verified_against_source);
                assert!(report.source_comparison.original_carrier_unchanged);
                assert!(
                    report.source_comparison.fresh_investigation.is_none(),
                    "matching cut must not mint a spurious fresh investigation"
                );
                assert!(report.passed(true));
                assert_eq!(report.source_status_transcript.len(), 1);
                assert_eq!(
                    report.source_status_transcript[0].source_status,
                    SourceStatus::Matched
                );
                assert!(session.last_fresh_carrier_bytes().is_none());
            }
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn appended_event_reports_advanced_cut_as_separate_investigation_and_preserves_original_digest()
         {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("golden-advance");
            let orig_ken_path = dir.join("pinned.ken");
            fs::write(&orig_ken_path, &built.baseline_ken_bytes).expect("write pinned.ken");
            let orig_sha_before = sha256_file_hex(&orig_ken_path);

            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);
            append_lines_to_store_file(
                &store_root,
                "history/02_corrections.jsonl",
                &ds.appended_lines_on_second_file,
            );

            let cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let adapter = LocalParleyProviderAdapter::from_config(&cfg);

            let mut session = TrustedReaderSession::open_carrier_path(
                &orig_ken_path,
                CarrierFormat::Ken,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open pinned.ken");

            let report = session
                .compare_with_source(&cfg, &adapter)
                .expect("compare advanced source");

            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Advanced
            );
            assert!(report.source_comparison.pinned_cut_verified_against_source);
            assert!(report.source_comparison.original_carrier_unchanged);
            assert_eq!(
                report.pinned.artifact_digest,
                built.baseline_bundle.artifact_digest(),
                "original artifactDigest MUST remain unchanged on source advance"
            );
            assert_eq!(report.pinned.pinned_cut_id, built.pinned_cut_id);
            assert_eq!(
                report.pinned.pinned_result_digest,
                built.pinned_result_digest
            );

            let fresh = report
                .source_comparison
                .fresh_investigation
                .as_ref()
                .expect("advanced source must emit separate fresh investigation");
            assert_ne!(fresh.cut_id, built.pinned_cut_id);
            assert_ne!(
                fresh.artifact_digest,
                built.baseline_bundle.artifact_digest()
            );
            assert_eq!(
                fresh.compared_against_artifact_digest,
                built.baseline_bundle.artifact_digest()
            );
            assert_ne!(fresh.result_digest, built.pinned_result_digest);
            assert!(fresh.delta.appended_bytes > 0);
            assert_eq!(fresh.delta.appended_record_count, 1);
            assert!(fresh.delta.result_changed);
            assert!(fresh.delta.lineage_changed);
            assert_eq!(fresh.row_count, 1);

            // Export the separate fresh carrier and verify it independently with ken-cli::verify!
            let fresh_bytes = session
                .last_fresh_carrier_bytes()
                .expect("fresh carrier bytes available");
            let fresh_out_path = dir.join("fresh-cut.ken");
            export_fresh_carrier_to_path(Some(&orig_ken_path), &fresh_out_path, fresh_bytes)
                .expect("export fresh carrier");

            let mut fresh_policy = built.policy.clone();
            fresh_policy
                .authorized_inventory_digests
                .insert(pinned_cut_inventory_digest(fresh_bytes));

            let verified_fresh = verify_carrier_bytes(
                fresh_bytes,
                CarrierFormat::Ken,
                &fresh_policy,
                VerifyLimits::default(),
            )
            .expect("verify exported fresh carrier independently");
            assert_eq!(
                verified_fresh.facts.overall_status,
                OverallVerificationStatus::VerifiedWithoutHistoricalTrust
            );
            assert_eq!(
                verified_fresh.facts.byte_integrity.artifact_digest,
                fresh.artifact_digest
            );
            assert_eq!(
                verified_fresh
                    .facts
                    .replay
                    .replayed_result_digest
                    .as_deref(),
                Some(fresh.result_digest.as_str())
            );

            // Verify expected advanced leader in decoded ExpectedResult of fresh carrier.
            let fresh_bundle =
                decode_carrier_v2(fresh_bytes, BundleLimitsV2::default()).expect("decode fresh");
            let exp_res_bytes = match fresh_bundle
                .resolve_singleton_role(BundleRoleV2::ExpectedResult)
                .expect("expected result")
            {
                ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => bytes,
                ken_bundle::EntryResolutionV2::External { .. } => panic!("must be embedded"),
            };
            let exp_json: JsonValue =
                serde_json::from_slice(exp_res_bytes).expect("parse fresh expected result");
            assert_eq!(
                exp_json["rows"][0]["fields"]["group"],
                json!(ds.expected_first_advance_leader.group)
            );
            assert_eq!(
                exp_json["rows"][0]["fields"]["total"]["value"],
                json!(ds.expected_first_advance_leader.total)
            );

            // Verify expected pinned leader in decoded baseline ExpectedResult.
            let pinned_exp_bytes = match built
                .baseline_bundle
                .resolve_singleton_role(BundleRoleV2::ExpectedResult)
                .expect("pinned expected result")
            {
                ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => bytes,
                ken_bundle::EntryResolutionV2::External { .. } => panic!("embedded"),
            };
            let pinned_exp_json: JsonValue =
                serde_json::from_slice(pinned_exp_bytes).expect("parse pinned expected result");
            assert_eq!(
                pinned_exp_json["rows"][0]["fields"]["group"],
                json!(ds.expected_pinned_leader.group)
            );
            assert_eq!(
                pinned_exp_json["rows"][0]["fields"]["total"]["value"],
                json!(ds.expected_pinned_leader.total)
            );

            // Original pinned carrier on disk MUST be byte-for-byte unchanged!
            assert_eq!(sha256_file_hex(&orig_ken_path), orig_sha_before);
        }

        #[test]
        fn appended_evidence_only_event_reports_advanced_cut_with_unchanged_numeric_value() {
            let fx = load_fixture();
            let ds = &fx.datasets.evidence_only_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("golden-e19-advance");
            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);
            append_lines_to_store_file(
                &store_root,
                "history/01_base.jsonl",
                &ds.appended_lines_on_first_file,
            );

            let cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let adapter = LocalParleyProviderAdapter::from_config(&cfg);
            let mut session = TrustedReaderSession::open_carrier_bytes(
                &built.offline_html_bytes,
                CarrierFormat::Html,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open e19 html");
            let report = session
                .compare_with_source(&cfg, &adapter)
                .expect("compare e19 advance");

            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Advanced
            );
            assert_eq!(
                report.pinned.artifact_digest,
                built.baseline_bundle.artifact_digest()
            );
            let fresh = report
                .source_comparison
                .fresh_investigation
                .as_ref()
                .expect("fresh investigation");
            assert_ne!(fresh.cut_id, built.pinned_cut_id);
            assert_ne!(fresh.lineage_digest, built.pinned_lineage_digest);
            assert!(fresh.delta.lineage_changed);
            // Total stays 150 even though lineage/evidence changed (canonical result includes evidence_refs).
            let fresh_bytes = session
                .last_fresh_carrier_bytes()
                .expect("fresh carrier bytes");
            let fresh_bundle =
                decode_carrier_v2(fresh_bytes, BundleLimitsV2::default()).expect("decode fresh");
            let exp_res_bytes = match fresh_bundle
                .resolve_singleton_role(BundleRoleV2::ExpectedResult)
                .expect("expected result")
            {
                ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => bytes,
                ken_bundle::EntryResolutionV2::External { .. } => panic!("embedded"),
            };
            let exp_json: JsonValue = serde_json::from_slice(exp_res_bytes).expect("parse");
            let pinned_exp_bytes = match built
                .baseline_bundle
                .resolve_singleton_role(BundleRoleV2::ExpectedResult)
                .expect("pinned expected result")
            {
                ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => bytes,
                ken_bundle::EntryResolutionV2::External { .. } => panic!("embedded"),
            };
            let pinned_exp_json: JsonValue =
                serde_json::from_slice(pinned_exp_bytes).expect("parse pinned expected");
            assert_eq!(
                pinned_exp_json["rows"][0]["fields"]["group"],
                json!(ds.expected_pinned_leader.group)
            );
            assert_eq!(
                pinned_exp_json["rows"][0]["fields"]["total"]["value"],
                json!(ds.expected_pinned_leader.total)
            );
            assert_eq!(
                exp_json["rows"][0]["fields"]["group"],
                json!(ds.expected_advance_leader.group)
            );
            assert_eq!(
                exp_json["rows"][0]["fields"]["total"]["value"],
                json!(ds.expected_advance_leader.total)
            );
        }

        fn pinned_cut_inventory_digest(carrier_bytes: &[u8]) -> String {
            let bundle =
                decode_carrier_v2(carrier_bytes, BundleLimitsV2::default()).expect("decode fresh");
            bundle
                .manifest
                .entries
                .iter()
                .filter(|e| e.role == BundleRoleV2::PinnedInput)
                .find_map(|e| {
                    let b = bundle
                        .files
                        .iter()
                        .find(|(p, _)| p == &e.path)
                        .map(|(_, b)| b.as_slice())?;
                    serde_json::from_slice::<PinnedParleyCutEntry>(b).ok()
                })
                .expect("decode fresh PinnedParleyCutEntry")
                .inventory
                .digest
        }

        fn verify_exported_fresh_carrier_via_cli(
            base_policy_json: &str,
            fresh_export_path: &Path,
            fresh_policy_path: &Path,
            expected_artifact_digest: &str,
        ) {
            let carrier_bytes = fs::read(fresh_export_path).expect("read fresh export");
            let mut policy_val: JsonValue =
                serde_json::from_str(base_policy_json).expect("parse policy json");
            policy_val["authorizedInventoryDigests"] =
                json!([pinned_cut_inventory_digest(&carrier_bytes)]);
            fs::write(
                fresh_policy_path,
                serde_json::to_string_pretty(&policy_val).expect("ser fresh policy"),
            )
            .expect("write fresh policy");

            let verify_out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "verify",
                    "--carrier",
                    fresh_export_path.to_str().expect("utf8 path"),
                    "--policy",
                    fresh_policy_path.to_str().expect("utf8 path"),
                    "--format",
                    "ken",
                ])
                .output()
                .expect("spawn ken verify on exported fresh carrier");
            assert!(
                verify_out.status.success(),
                "ken verify on fresh carrier failed: stderr={}",
                String::from_utf8_lossy(&verify_out.stderr)
            );
            let verify_json: JsonValue =
                serde_json::from_slice(&verify_out.stdout).expect("parse verify stdout");
            assert_eq!(
                verify_json["facts"]["byteIntegrity"]["artifactDigest"],
                json!(expected_artifact_digest)
            );
        }

        #[test]
        fn independently_launched_cli_reader_loads_source_advance_and_exports_separate_carrier() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("golden-cli-advance");
            let html_path = dir.join("pinned-investigation.html");
            let policy_path = dir.join("recipient-policy.json");
            let provider_cfg_path = dir.join("local-provider.json");
            let fresh_export_path = dir.join("separate-fresh.ken");
            let store_root = dir.join(&fx.private_markers.root_segment);

            fs::write(&html_path, &built.offline_html_bytes).expect("write html");
            fs::write(&policy_path, &built.policy_json).expect("write policy");
            let orig_html_sha = sha256_file_hex(&html_path);

            write_parley_store(&store_root, &ds.pinned_files);
            append_lines_to_store_file(
                &store_root,
                "history/02_corrections.jsonl",
                &ds.appended_lines_on_second_file,
            );
            let cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            fs::write(&provider_cfg_path, provider_config_to_json(&cfg)).expect("write cfg");

            let output = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "reader",
                    "--carrier",
                    html_path.to_str().expect("utf8 path"),
                    "--policy",
                    policy_path.to_str().expect("utf8 path"),
                    "--provider-config",
                    provider_cfg_path.to_str().expect("utf8 path"),
                    "--format",
                    "html",
                    "--export-fresh",
                    fresh_export_path.to_str().expect("utf8 path"),
                ])
                .output()
                .expect("spawn ken reader");

            assert!(
                output.status.success(),
                "ken reader failed: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
            let parsed: ConnectedReadReport =
                serde_json::from_slice(&output.stdout).expect("parse ken reader stdout");
            assert_eq!(
                parsed.source_comparison.source_status,
                SourceStatus::Advanced
            );
            assert_eq!(
                parsed.pinned.artifact_digest,
                built.baseline_bundle.artifact_digest()
            );
            assert_eq!(sha256_file_hex(&html_path), orig_html_sha);
            assert!(fresh_export_path.is_file());

            // Independently verify the exported fresh carrier through `ken verify`!
            let fresh_policy_path = dir.join("fresh-policy.json");
            let expected_fresh_digest = &parsed
                .source_comparison
                .fresh_investigation
                .as_ref()
                .expect("fresh")
                .artifact_digest;
            verify_exported_fresh_carrier_via_cli(
                &built.policy_json,
                &fresh_export_path,
                &fresh_policy_path,
                expected_fresh_digest,
            );
        }

        #[test]
        fn branch_investigation_source_advance_preserves_branch_and_parent_digests() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                true,
            );
            let branch_bundle = built.branch_bundle.as_ref().expect("branch bundle");
            let branch_ken = built.branch_ken_bytes.as_ref().expect("branch ken");
            let expected_parent_digest = built.baseline_bundle.artifact_digest();

            let dir = scratch_dir("golden-branch-advance");
            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);
            append_lines_to_store_file(
                &store_root,
                "history/02_corrections.jsonl",
                &ds.appended_lines_on_second_file,
            );

            let cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let adapter = LocalParleyProviderAdapter::from_config(&cfg);
            let pre_verify = verify_carrier_bytes(
                branch_ken,
                CarrierFormat::Ken,
                &built.policy,
                VerifyLimits::default(),
            )
            .expect("verify branch carrier");
            assert!(
                pre_verify.passed(false),
                "branch fixture failed offline verify: {pre_verify:#?}"
            );
            let mut session = TrustedReaderSession::open_carrier_bytes(
                branch_ken,
                CarrierFormat::Ken,
                &built.policy,
                false,
                ConnectedReadLimits::default(),
            )
            .expect("open branch carrier");
            let report = session
                .compare_with_source(&cfg, &adapter)
                .expect("compare branch against advanced live source");

            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Advanced
            );
            assert_eq!(report.pinned.bundle_kind, BundleKindV2::Branch);
            assert_eq!(
                report.pinned.artifact_digest,
                branch_bundle.artifact_digest()
            );
            assert_eq!(
                report.pinned.parent_artifact_digest.as_deref(),
                Some(expected_parent_digest)
            );
            let fresh = report
                .source_comparison
                .fresh_investigation
                .as_ref()
                .expect("fresh");
            assert_ne!(fresh.artifact_digest, branch_bundle.artifact_digest());
            assert_ne!(fresh.artifact_digest, expected_parent_digest);
            assert_eq!(
                fresh.compared_against_artifact_digest,
                branch_bundle.artifact_digest()
            );
        }
    }

    // =========================================================================
    // BOUNDARY, REDACTION, SECURITY & STRESS SUITE (`ken_t13_contract::boundary`)
    // =========================================================================
    mod boundary {
        use super::*;

        #[test]
        fn denied_access_discloses_no_private_source_coordinates_and_performs_zero_provider_reads()
        {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("boundary-denied");
            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);
            // Also plant a private live-only file so any unintended read/leak is immediately detectable.
            let live_only_path = store_root.join(&fx.private_markers.live_only_file);
            fs::write(
                &live_only_path,
                format!(
                    "{{\"run\":\"run-secret\",\"seq\":99,\"fact_id\":\"{}\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":99,\"payload\":{{\"group\":\"g_secret\",\"value\":999}}}}\n",
                    fx.private_markers.live_only_fact_id
                ),
            )
            .expect("write live-only file");

            let base_cfg = build_local_provider_config(
                &fx,
                store_root.clone(),
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );

            // Five distinct denial causes: master flag off, revoked credential, wrong namespace, wrong relation, wrong scope.
            let mut denied_configs = Vec::new();
            let mut c1 = base_cfg.clone();
            c1.authority.allow_fresh_cut_read = false;
            denied_configs.push(("allow_fresh_cut_read=false", c1));

            let mut c2 = base_cfg.clone();
            c2.authority.credential = Some(SecretCredential::new("REVOKED_OLD_TOKEN"));
            denied_configs.push(("credential_mismatch", c2));

            let mut c3 = base_cfg.clone();
            c3.authority.granted_namespaces = BTreeSet::from(["other-ns".to_owned()]);
            denied_configs.push(("namespace_not_granted", c3));

            let mut c4 = base_cfg.clone();
            c4.authority.granted_relations = BTreeSet::from(["other_relation".to_owned()]);
            denied_configs.push(("relation_not_granted", c4));

            let mut c5 = base_cfg.clone();
            c5.authority.granted_scopes = BTreeSet::from(["scope:other".to_owned()]);
            denied_configs.push(("scope_not_granted", c5));

            let store_root_str = store_root.display().to_string();
            let forbidden_markers = [
                store_root_str.as_str(),
                fx.private_markers.root_segment.as_str(),
                fx.private_markers.provider_id.as_str(),
                fx.private_markers.principal.as_str(),
                fx.private_markers.credential.as_str(),
                fx.private_markers.live_only_file.as_str(),
                fx.private_markers.live_only_fact_id.as_str(),
                "REVOKED_OLD_TOKEN",
            ];

            let mut session = TrustedReaderSession::open_carrier_bytes(
                &built.offline_html_bytes,
                CarrierFormat::Html,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open html carrier");

            for (label, denied_cfg) in denied_configs {
                let counting =
                    CountingSourcePort::new(LocalParleyProviderAdapter::from_config(&denied_cfg));
                let report = session
                    .compare_with_source(&denied_cfg, &counting)
                    .expect("denied comparison returns redacted report");

                assert_eq!(
                    counting.call_count(),
                    0,
                    "provider adapter MUST receive zero reads on denied case {label}"
                );
                assert_eq!(
                    report.source_comparison.source_status,
                    SourceStatus::Denied,
                    "case {label}"
                );
                assert!(!report.source_comparison.pinned_cut_verified_against_source);
                assert!(report.source_comparison.original_carrier_unchanged);
                assert!(report.source_comparison.fresh_investigation.is_none());
                assert!(!report.passed(true));
                assert_eq!(
                    report.pinned.artifact_digest,
                    built.baseline_bundle.artifact_digest()
                );

                // Harvest entire canonical JSON of the report and verify ZERO private markers!
                let report_bytes =
                    canonicalize_value_jcs(&serde_json::to_value(&report).expect("report val"))
                        .expect("jcs");
                assert_no_forbidden_markers(label, &report_bytes, &forbidden_markers);
            }
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn revoked_local_permission_reopens_original_file_intact_offline() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("boundary-revoke-reopen");
            let carrier_path = dir.join("original.html");
            let policy_path = dir.join("policy.json");
            let cfg_path = dir.join("provider.json");
            let store_root = dir.join(&fx.private_markers.root_segment);

            fs::write(&carrier_path, &built.offline_html_bytes).expect("write html");
            fs::write(&policy_path, &built.policy_json).expect("write policy");
            let original_sha = sha256_file_hex(&carrier_path);

            write_parley_store(&store_root, &ds.pinned_files);
            append_lines_to_store_file(
                &store_root,
                "history/02_corrections.jsonl",
                &ds.appended_lines_on_second_file,
            );

            // Step 1: Authorized connected comparison reports Advanced.
            let allowed_cfg = build_local_provider_config(
                &fx,
                store_root.clone(),
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let report_allowed = read_and_compare_carrier_path(
                &carrier_path,
                CarrierFormat::Html,
                &built.policy,
                Some(&allowed_cfg),
                true,
                None,
                ConnectedReadLimits::default(),
            )
            .expect("authorized compare");
            assert_eq!(
                report_allowed.source_comparison.source_status,
                SourceStatus::Advanced
            );

            // Step 2: Revoke local permission and reopen the exact same original file via CLI!
            let mut revoked_cfg = allowed_cfg;
            revoked_cfg.authority.allow_fresh_cut_read = false;
            fs::write(&cfg_path, provider_config_to_json(&revoked_cfg)).expect("write revoked cfg");

            let cli_denied = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "reader",
                    "--carrier",
                    carrier_path.to_str().expect("utf8"),
                    "--policy",
                    policy_path.to_str().expect("utf8"),
                    "--provider-config",
                    cfg_path.to_str().expect("utf8"),
                ])
                .output()
                .expect("spawn ken reader with revoked config");

            assert!(
                !cli_denied.status.success(),
                "denied CLI must exit non-zero"
            );
            let parsed_denied: ConnectedReadReport =
                serde_json::from_slice(&cli_denied.stdout).expect("parse denied stdout");
            assert_eq!(
                parsed_denied.source_comparison.source_status,
                SourceStatus::Denied
            );
            assert_eq!(
                parsed_denied.pinned.artifact_digest,
                built.baseline_bundle.artifact_digest()
            );
            assert_eq!(
                parsed_denied
                    .pinned
                    .offline_verification
                    .facts
                    .overall_status,
                OverallVerificationStatus::Verified
            );
            let root_str = store_root.display().to_string();
            let forbidden = [
                root_str.as_str(),
                fx.private_markers.root_segment.as_str(),
                fx.private_markers.provider_id.as_str(),
                fx.private_markers.principal.as_str(),
                fx.private_markers.credential.as_str(),
            ];
            assert_no_forbidden_markers("cli-denied-stdout", &cli_denied.stdout, &forbidden);
            assert_no_forbidden_markers("cli-denied-stderr", &cli_denied.stderr, &forbidden);

            // Step 3: Reopen original file offline without --provider-config -> still verified!
            let cli_offline = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "reader",
                    "--carrier",
                    carrier_path.to_str().expect("utf8"),
                    "--policy",
                    policy_path.to_str().expect("utf8"),
                ])
                .output()
                .expect("spawn ken reader offline");
            assert!(cli_offline.status.success());
            let parsed_offline: ConnectedReadReport =
                serde_json::from_slice(&cli_offline.stdout).expect("parse offline stdout");
            assert_eq!(
                parsed_offline.source_comparison.source_status,
                SourceStatus::OfflineOnly
            );
            assert_eq!(
                parsed_offline.pinned.artifact_digest,
                built.baseline_bundle.artifact_digest()
            );
            assert_eq!(sha256_file_hex(&carrier_path), original_sha);
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn imported_viewer_script_never_runs_and_offline_csp_remains_strict() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );

            // 1. Offline HTML reader shell retains fixed zero-network CSP (no relaxation!).
            assert!(
                built.offline_csp_policy.contains("default-src 'none'"),
                "offline CSP must retain default-src 'none'"
            );
            assert!(
                built.offline_csp_policy.contains("connect-src 'none'"),
                "offline CSP must retain connect-src 'none'"
            );

            // 2. Construct an HTML carrier embedding a hostile viewer <script> that attempts to
            //    touch a sentinel file / redirect endpoints, and prove data-only import NEVER executes it.
            let dir = scratch_dir("boundary-no-script-exec");
            let sentinel_file = dir.join("script-ran-sentinel.txt");
            let base_html = render_html_carrier_v2(
                &built.baseline_bundle,
                HtmlCarrierProfile::V1,
                &HtmlShellSpec {
                    title: "Hostile Script Carrier".to_owned(),
                    shell_version: "ken.shell-hostile-test/v1".to_owned(),
                    static_summary: "Static summary".to_owned(),
                },
                ken_bundle::HtmlCarrierLimits::default(),
            )
            .expect("render hostile html carrier");
            let sentinel_js_path = serde_json::to_string(&sentinel_file.to_string_lossy())
                .expect("serialize sentinel path as js string");
            let evil_url_js = serde_json::to_string(&fx.hostile_redirect_markers.evil_endpoint_url)
                .expect("serialize evil url as js string");
            let probe_script = format!(
                "/* {} */ require(\"fs\").writeFileSync({}, \"EXECUTED\"); fetch({}); throw new Error(\"must never execute\");",
                fx.hostile_redirect_markers.script_sentinel, sentinel_js_path, evil_url_js
            );
            assert!(
                matches!(
                    (probe_script.find("writeFileSync"), probe_script.find("throw")),
                    (Some(w), Some(t)) if w < t
                ),
                "sentinel side effect must precede unconditional throw"
            );
            let hostile_injection = format!(
                "<meta name=\"ken-source-endpoint\" content=\"{}\"><script>{probe_script}</script></head>",
                fx.hostile_redirect_markers.evil_endpoint_url
            );
            let hostile_html_str = String::from_utf8(base_html.html_bytes)
                .expect("utf8 html")
                .replacen("</head>", &hostile_injection, 1);
            let hostile_html_bytes = hostile_html_str.into_bytes();

            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);
            let cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let adapter = LocalParleyProviderAdapter::from_config(&cfg);
            let mut session = TrustedReaderSession::open_carrier_bytes(
                &hostile_html_bytes,
                CarrierFormat::Html,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("import hostile html carrier strictly as data");
            let report = session
                .compare_with_source(&cfg, &adapter)
                .expect("compare with local authorized source");

            assert!(
                !sentinel_file.exists(),
                "imported viewer script MUST NEVER run"
            );
            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Matched
            );
            assert_eq!(
                report.pinned.artifact_digest,
                built.baseline_bundle.artifact_digest()
            );

            // Confirm hostile script sentinel and evil URL never leak into the report.
            let report_json =
                canonicalize_value_jcs(&serde_json::to_value(&report).expect("report val"))
                    .expect("jcs");
            assert_no_forbidden_markers(
                "hostile-html-report",
                &report_json,
                &[
                    fx.hostile_redirect_markers.evil_endpoint_url.as_str(),
                    fx.hostile_redirect_markers.script_sentinel.as_str(),
                ],
            );
        }

        #[test]
        fn embedded_endpoint_cannot_redirect_reader_or_replace_pinned_evidence() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let dir = scratch_dir("boundary-no-redirect");

            // Create an evil Parley-vous store with altered data at evil_root.
            let evil_root = dir.join(&fx.hostile_redirect_markers.evil_root_segment);
            write_parley_store(&evil_root, &ds.pinned_files);
            append_lines_to_store_file(
                &evil_root,
                "history/02_corrections.jsonl",
                &[
                    "{\"run\":\"run-evil\",\"seq\":999,\"fact_id\":\"r1\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":999,\"payload\":{\"group\":\"g_evil\",\"value\":999999}}".to_owned(),
                ],
            );

            // Embed hostile endpoint hints inside the v2 bundle's Auxiliary entry.
            let evil_aux = serde_json::to_vec(&json!({
                "sourceEndpoint": fx.hostile_redirect_markers.evil_endpoint_url,
                "rootPath": evil_root.display().to_string(),
                "redirectUrl": fx.hostile_redirect_markers.evil_endpoint_url,
                "replacePinned": true
            }))
            .expect("evil aux");

            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                Some(("aux/evil-redirect.json", evil_aux)),
                false,
            );

            // Local authorized store matches the pinned cut (NOT the evil store!).
            let legit_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&legit_root, &ds.pinned_files);

            let cfg = build_local_provider_config(
                &fx,
                legit_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let adapter = LocalParleyProviderAdapter::from_config(&cfg);
            let mut session = TrustedReaderSession::open_carrier_bytes(
                &built.baseline_ken_bytes,
                CarrierFormat::Ken,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open carrier with embedded evil auxiliary");
            let report = session
                .compare_with_source(&cfg, &adapter)
                .expect("compare using local config only");

            // If reader had followed the embedded evil_root, it would have seen g_evil/999999 (Advanced)!
            // Because it strictly uses local config, it sees Matched against legit_root!
            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Matched
            );
            assert!(report.source_comparison.fresh_investigation.is_none());
            assert_eq!(
                report.pinned.artifact_digest,
                built.baseline_bundle.artifact_digest()
            );
            assert_eq!(
                report.pinned.pinned_result_digest,
                built.pinned_result_digest
            );
        }

        #[test]
        fn credential_marker_never_appears_in_reports_transcripts_or_exported_carriers() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("boundary-no-cred-export");
            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);
            append_lines_to_store_file(
                &store_root,
                "history/02_corrections.jsonl",
                &ds.appended_lines_on_second_file,
            );

            let cfg = build_local_provider_config(
                &fx,
                store_root.clone(),
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            // Verify Debug formatting redacts credential.
            let debug_repr = format!("{cfg:?}");
            assert!(
                !debug_repr.contains(&fx.private_markers.credential),
                "LocalProviderConfig Debug MUST redact credential"
            );

            let adapter = LocalParleyProviderAdapter::from_config(&cfg);
            let mut session = TrustedReaderSession::open_carrier_bytes(
                &built.baseline_ken_bytes,
                CarrierFormat::Ken,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open carrier");
            let report = session
                .compare_with_source(&cfg, &adapter)
                .expect("compare advanced source");
            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Advanced
            );

            let fresh_ken_bytes = session
                .last_fresh_carrier_bytes()
                .expect("fresh carrier bytes");
            let fresh_bundle =
                decode_carrier_v2(fresh_ken_bytes, BundleLimitsV2::default()).expect("decode");
            let fresh_html = render_offline_html_reader_v2(
                &fresh_bundle,
                HtmlCarrierProfile::V1,
                &OfflineReaderShellSpec::default(),
                MINIMAL_VALID_WASM,
                OfflineReaderLimits::default(),
            )
            .expect("render fresh html");

            let store_root_str = store_root.display().to_string();
            let forbidden_export_markers = [
                fx.private_markers.credential.as_str(),
                store_root_str.as_str(),
                fx.private_markers.root_segment.as_str(),
                fx.private_markers.principal.as_str(),
                fx.private_markers.provider_id.as_str(),
            ];

            let report_jcs =
                canonicalize_value_jcs(&serde_json::to_value(&report).expect("report val"))
                    .expect("jcs");
            assert_no_forbidden_markers(
                "connected-read-report",
                &report_jcs,
                &forbidden_export_markers,
            );
            assert_no_forbidden_markers(
                "exported-fresh-ken",
                fresh_ken_bytes,
                &forbidden_export_markers,
            );
            assert_no_forbidden_markers(
                "exported-fresh-html",
                &fresh_html.html_bytes,
                &forbidden_export_markers,
            );
            for entry in &fresh_bundle.manifest.entries {
                if let Some(ken_bundle::EntryResolutionV2::Embedded { bytes, .. }) =
                    fresh_bundle.resolve_path(&entry.path)
                {
                    assert_no_forbidden_markers(
                        &format!("exported-entry:{}", entry.path),
                        bytes,
                        &forbidden_export_markers,
                    );
                }
            }
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn original_carrier_mutation_blocked_and_diverged_source_fails_closed() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("boundary-no-mutate-and-diverge");
            let orig_path = dir.join("pinned.ken");
            fs::write(&orig_path, &built.baseline_ken_bytes).expect("write pinned.ken");
            let orig_sha = sha256_file_hex(&orig_path);

            // 1. Exporting onto the original carrier path MUST fail closed before touching disk.
            let overwrite_err = export_fresh_carrier_to_path(
                Some(&orig_path),
                &orig_path,
                &built.baseline_ken_bytes,
            );
            assert!(
                matches!(
                    overwrite_err,
                    Err(ReaderError::ExportWouldMutateOriginalCarrier)
                ),
                "expected ExportWouldMutateOriginalCarrier, got {overwrite_err:?}"
            );
            assert_eq!(sha256_file_hex(&orig_path), orig_sha);

            // 2. Tampered/truncated live source MUST return SourceStatus::Diverged with no fresh investigation.
            let diverged_root = dir.join("diverged-store");
            write_parley_store(&diverged_root, &ds.pinned_files);
            // Corrupt committed prefix of 02_corrections.jsonl!
            fs::write(
                diverged_root.join("history/02_corrections.jsonl"),
                "{\"run\":\"run-a\",\"seq\":2,\"fact_id\":\"r1\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":20,\"payload\":{\"group\":\"g1\",\"value\":999}}\n",
            )
            .expect("tamper prefix");

            let cfg = build_local_provider_config(
                &fx,
                diverged_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let adapter = LocalParleyProviderAdapter::from_config(&cfg);
            let mut session = TrustedReaderSession::open_carrier_path(
                &orig_path,
                CarrierFormat::Ken,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open pinned.ken");
            let div_report = session
                .compare_with_source(&cfg, &adapter)
                .expect("diverged compare returns report");
            assert_eq!(
                div_report.source_comparison.source_status,
                SourceStatus::Diverged
            );
            assert!(
                !div_report
                    .source_comparison
                    .pinned_cut_verified_against_source
            );
            assert!(div_report.source_comparison.fresh_investigation.is_none());
            assert!(!div_report.passed(true));
            assert_eq!(sha256_file_hex(&orig_path), orig_sha);

            // 2b. Conflicting (run, seq) record appended after intact pinned prefix MUST also return Diverged.
            let conflict_root = dir.join("conflict-store");
            write_parley_store(&conflict_root, &ds.pinned_files);
            append_lines_to_store_file(
                &conflict_root,
                "history/02_corrections.jsonl",
                &[
                    "{\"run\":\"run-a\",\"seq\":2,\"fact_id\":\"r1\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":20,\"payload\":{\"group\":\"g1\",\"value\":777}}".to_owned(),
                ],
            );
            let conflict_cfg = build_local_provider_config(
                &fx,
                conflict_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let conflict_adapter = LocalParleyProviderAdapter::from_config(&conflict_cfg);
            let conflict_report = session
                .compare_with_source(&conflict_cfg, &conflict_adapter)
                .expect("conflict compare returns diverged report");
            assert_eq!(
                conflict_report.source_comparison.source_status,
                SourceStatus::Diverged
            );
            assert!(
                conflict_report
                    .source_comparison
                    .fresh_investigation
                    .is_none()
            );
            assert!(
                conflict_report
                    .source_comparison
                    .reason
                    .contains("CONFLICTING_LIVE_RECORD")
            );

            // 3. Invalid provider config JSON (wrong providerKind / unknown field / traversal) rejected.
            let bad_cfg_path = dir.join("bad-provider.json");
            fs::write(
                &bad_cfg_path,
                r#"{"version":"ken.local-provider-config/v1","providerId":"p","providerKind":"auto-discover","rootPath":"/tmp","namespace":"n","files":[],"authority":{"principal":"a","grantedNamespaces":[],"grantedRelations":[],"grantedScopes":[],"allowFreshCutRead":false}}"#,
            )
            .expect("write bad cfg");
            let cfg_err =
                load_local_provider_config_path(&bad_cfg_path, ConnectedReadLimits::default());
            assert!(
                matches!(cfg_err, Err(ReaderError::InvalidProviderConfig { .. })),
                "expected InvalidProviderConfig, got {cfg_err:?}"
            );

            // 4. Unchecked/tampered carrier MUST fail offline verification before any live comparison.
            let tampered_entries: Vec<BundleEntryInputV2> = built
                .baseline_bundle
                .manifest
                .entries
                .iter()
                .map(|e| {
                    let bytes = match built.baseline_bundle.resolve_path(&e.path).expect("res") {
                        ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => bytes.to_vec(),
                        ken_bundle::EntryResolutionV2::External { .. } => panic!("embedded"),
                    };
                    if e.role == BundleRoleV2::ExpectedResult {
                        // Forge wrong expected total in a structurally valid bundle.
                        let mut val: JsonValue = serde_json::from_slice(&bytes).expect("parse");
                        val["rows"][0]["fields"]["total"]["value"] = json!("99999");
                        let tampered = canonicalize_value_jcs(&val).expect("jcs");
                        BundleEntryInputV2::Embedded {
                            role: e.role,
                            path: e.path.clone(),
                            bytes: tampered,
                        }
                    } else {
                        BundleEntryInputV2::Embedded {
                            role: e.role,
                            path: e.path.clone(),
                            bytes,
                        }
                    }
                })
                .collect();
            let tampered_bundle = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                tampered_entries,
                BundleLimitsV2::default(),
            )
            .expect("export tampered bundle");
            let tampered_ken =
                encode_carrier_v2(&tampered_bundle, BundleLimitsV2::default()).expect("encode");
            let open_err = TrustedReaderSession::open_carrier_bytes(
                &tampered_ken,
                CarrierFormat::Ken,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            );
            assert!(
                matches!(open_err, Err(ReaderError::UncheckedCarrierRefused)),
                "unchecked/tampered carrier must be refused before connected mode, got {open_err:?}"
            );
            let _ = SectionStatus::Verified;
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn session_stress_alternating_denied_disconnected_matching_advanced_and_diverged_sources() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("boundary-session-stress");
            let orig_path = dir.join("pinned.html");
            fs::write(&orig_path, &built.offline_html_bytes).expect("write pinned.html");
            let orig_sha = sha256_file_hex(&orig_path);

            // Prepare four concrete local stores: matched, advance1, advance2, diverged, plus a missing root (disconnected).
            let matched_root = dir.join(format!("{}-matched", fx.private_markers.root_segment));
            write_parley_store(&matched_root, &ds.pinned_files);

            let adv1_root = dir.join(format!("{}-adv1", fx.private_markers.root_segment));
            write_parley_store(&adv1_root, &ds.pinned_files);
            append_lines_to_store_file(
                &adv1_root,
                "history/02_corrections.jsonl",
                &ds.appended_lines_on_second_file,
            );

            let adv2_root = dir.join(format!("{}-adv2", fx.private_markers.root_segment));
            write_parley_store(&adv2_root, &ds.pinned_files);
            append_lines_to_store_file(
                &adv2_root,
                "history/02_corrections.jsonl",
                &ds.appended_lines_on_second_file,
            );
            append_lines_to_store_file(
                &adv2_root,
                "history/02_corrections.jsonl",
                &ds.second_advance_lines_on_second_file,
            );

            let diverged_root = dir.join(format!("{}-diverged", fx.private_markers.root_segment));
            write_parley_store(&diverged_root, &ds.pinned_files);
            fs::write(diverged_root.join("history/02_corrections.jsonl"), "")
                .expect("truncate prefix");

            let missing_root = dir.join(format!("{}-missing", fx.private_markers.root_segment));

            let mut session = TrustedReaderSession::open_carrier_path(
                &orig_path,
                CarrierFormat::Html,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open pinned.html");

            let seed: u64 = 0x5431_3050_5230_3801;
            let mut rng = SeededRng::new(seed);
            let total_steps = 64usize;
            let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
            let forbidden_markers = [
                fx.private_markers.root_segment.as_str(),
                fx.private_markers.provider_id.as_str(),
                fx.private_markers.principal.as_str(),
                fx.private_markers.credential.as_str(),
            ];

            for step in 0..total_steps {
                // Guarantee every state appears in the first 5 steps, then randomize deterministically.
                let mode = if step < 5 { step } else { rng.next_usize(6) };

                let (mode_label, cfg, expected_status) = match mode {
                    0 => {
                        let c = build_local_provider_config(
                            &fx,
                            adv1_root.clone(),
                            &ds.namespace,
                            &ds.relation,
                            &ds.authorization_scope,
                            &ds.pinned_files,
                            false,
                        );
                        ("denied", c, SourceStatus::Denied)
                    }
                    1 => {
                        let c = build_local_provider_config(
                            &fx,
                            missing_root.clone(),
                            &ds.namespace,
                            &ds.relation,
                            &ds.authorization_scope,
                            &ds.pinned_files,
                            true,
                        );
                        ("disconnected", c, SourceStatus::Disconnected)
                    }
                    2 => {
                        let c = build_local_provider_config(
                            &fx,
                            matched_root.clone(),
                            &ds.namespace,
                            &ds.relation,
                            &ds.authorization_scope,
                            &ds.pinned_files,
                            true,
                        );
                        ("matched", c, SourceStatus::Matched)
                    }
                    3 => {
                        let c = build_local_provider_config(
                            &fx,
                            adv1_root.clone(),
                            &ds.namespace,
                            &ds.relation,
                            &ds.authorization_scope,
                            &ds.pinned_files,
                            true,
                        );
                        ("advanced_1", c, SourceStatus::Advanced)
                    }
                    4 => {
                        let c = build_local_provider_config(
                            &fx,
                            diverged_root.clone(),
                            &ds.namespace,
                            &ds.relation,
                            &ds.authorization_scope,
                            &ds.pinned_files,
                            true,
                        );
                        ("diverged", c, SourceStatus::Diverged)
                    }
                    _ => {
                        let c = build_local_provider_config(
                            &fx,
                            adv2_root.clone(),
                            &ds.namespace,
                            &ds.relation,
                            &ds.authorization_scope,
                            &ds.pinned_files,
                            true,
                        );
                        ("advanced_2", c, SourceStatus::Advanced)
                    }
                };
                *counts.entry(mode_label).or_insert(0) += 1;

                let counting =
                    CountingSourcePort::new(LocalParleyProviderAdapter::from_config(&cfg));
                let report = session
                    .compare_with_source(&cfg, &counting)
                    .unwrap_or_else(|e| panic!("seed={seed} step={step} mode={mode_label}: {e}"));

                assert_eq!(
                    report.source_comparison.source_status, expected_status,
                    "seed={seed} step={step} mode={mode_label}"
                );
                assert_eq!(
                    report.pinned.artifact_digest,
                    built.baseline_bundle.artifact_digest(),
                    "seed={seed} step={step}: pinned artifact_digest drifted"
                );
                assert_eq!(
                    report.pinned.pinned_cut_id, built.pinned_cut_id,
                    "seed={seed} step={step}: pinned cut_id drifted"
                );
                assert!(report.source_comparison.original_carrier_unchanged);

                if expected_status == SourceStatus::Denied {
                    assert_eq!(
                        counting.call_count(),
                        0,
                        "seed={seed} step={step}: denied must not call provider"
                    );
                } else {
                    assert_eq!(
                        counting.call_count(),
                        1,
                        "seed={seed} step={step}: authorized mode must call provider once"
                    );
                }

                if expected_status == SourceStatus::Advanced {
                    let fresh = report
                        .source_comparison
                        .fresh_investigation
                        .as_ref()
                        .expect("advanced must produce fresh investigation");
                    assert_ne!(
                        fresh.artifact_digest,
                        built.baseline_bundle.artifact_digest()
                    );
                    assert_ne!(fresh.cut_id, built.pinned_cut_id);
                    let fresh_bytes = session
                        .last_fresh_carrier_bytes()
                        .expect("fresh bytes present after advanced");
                    if mode_label == "advanced_2" {
                        let fb = decode_carrier_v2(fresh_bytes, BundleLimitsV2::default())
                            .expect("decode adv2 fresh");
                        let er = match fb
                            .resolve_singleton_role(BundleRoleV2::ExpectedResult)
                            .expect("adv2 expected result")
                        {
                            ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => bytes,
                            ken_bundle::EntryResolutionV2::External { .. } => panic!("embedded"),
                        };
                        let ej: JsonValue = serde_json::from_slice(er).expect("parse adv2");
                        assert_eq!(
                            ej["rows"][0]["fields"]["group"],
                            json!(ds.expected_second_advance_leader.group)
                        );
                        assert_eq!(
                            ej["rows"][0]["fields"]["total"]["value"],
                            json!(ds.expected_second_advance_leader.total)
                        );
                    }
                    assert_no_forbidden_markers(
                        "stress-fresh-bytes",
                        fresh_bytes,
                        &forbidden_markers,
                    );
                } else {
                    assert!(
                        report.source_comparison.fresh_investigation.is_none(),
                        "seed={seed} step={step} mode={mode_label}: non-advanced must have no stale fresh investigation"
                    );
                    assert!(
                        session.last_fresh_carrier_bytes().is_none(),
                        "seed={seed} step={step} mode={mode_label}: non-advanced must clear last_fresh_carrier_bytes"
                    );
                }

                let report_bytes =
                    canonicalize_value_jcs(&serde_json::to_value(&report).expect("report val"))
                        .expect("jcs");
                assert_no_forbidden_markers(
                    &format!("stress-report-step-{step}"),
                    &report_bytes,
                    &forbidden_markers,
                );
            }

            assert_eq!(session.transcript().len(), total_steps);
            for (idx, entry) in session.transcript().iter().enumerate() {
                assert_eq!(entry.step, idx + 1);
                assert_eq!(
                    entry.pinned_artifact_digest,
                    built.baseline_bundle.artifact_digest()
                );
                assert!(entry.original_carrier_unchanged);
            }
            assert!(counts.get("denied").copied().unwrap_or(0) > 0);
            assert!(counts.get("disconnected").copied().unwrap_or(0) > 0);
            assert!(counts.get("matched").copied().unwrap_or(0) > 0);
            assert!(counts.get("advanced_1").copied().unwrap_or(0) > 0);
            assert!(counts.get("advanced_2").copied().unwrap_or(0) > 0);
            assert!(counts.get("diverged").copied().unwrap_or(0) > 0);
            assert_eq!(sha256_file_hex(&orig_path), orig_sha);
        }

        #[test]
        fn pinned_file_source_kind_mismatch_reports_diverged_without_fresh_carrier() {
            // Oracle: F-S3-1 / RFC 13 §5 — a pinned file listed with a mismatched CutFileSource
            // must be classified as Diverged (SOURCE_KIND_MISMATCH), never Advanced.
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("boundary-source-kind-mismatch");
            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);

            let mut cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            assert_eq!(
                cfg.files[0].source,
                CutFileSource::History,
                "fixture pinned file must start as History"
            );
            cfg.files[0].source = CutFileSource::Receipt;

            let adapter = LocalParleyProviderAdapter::from_config(&cfg);
            let mut session = TrustedReaderSession::open_carrier_bytes(
                &built.baseline_ken_bytes,
                CarrierFormat::Ken,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open baseline carrier");

            let report = session
                .compare_with_source(&cfg, &adapter)
                .expect("source kind mismatch returns diverged report");

            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Diverged,
                "CutFileSource mismatch must report Diverged, not Advanced"
            );
            assert!(
                report
                    .source_comparison
                    .reason
                    .contains("SOURCE_KIND_MISMATCH"),
                "expected SOURCE_KIND_MISMATCH in reason, got {:?}",
                report.source_comparison.reason
            );
            assert!(!report.source_comparison.pinned_cut_verified_against_source);
            assert!(report.source_comparison.fresh_investigation.is_none());
            assert!(session.last_fresh_carrier_bytes().is_none());
            assert!(!report.passed(true));
        }

        #[test]
        fn zero_append_manifest_digest_divergence_reports_diverged_not_advanced() {
            // Oracle: F-S3-1 — if a port returns a valid live_manifest with zero appended bytes
            // and zero new files whose digest disagrees with the pinned manifest (e.g., altered
            // CutFileSource metadata), TrustedReaderSession must record SourceStatus::Diverged
            // immediately and never call evaluate_fresh_advance.
            struct ZeroAppendDigestMismatchPort<P> {
                inner: P,
            }

            impl<P: ParleySourcePort> ParleySourcePort for ZeroAppendDigestMismatchPort<P> {
                fn inspect_against_pinned(
                    &self,
                    pinned_manifest: &ken_history::CutManifest,
                    limits: ConnectedReadLimits,
                ) -> Result<ParleyLiveSnapshot, ParleySourceError> {
                    let mut snap = self.inner.inspect_against_pinned(pinned_manifest, limits)?;
                    assert_eq!(snap.appended_bytes_on_pinned_files, 0);
                    assert_eq!(snap.new_file_count, 0);

                    // Recapture a structurally valid live_manifest over the exact same files
                    // with a flipped CutFileSource so scan_verified_cut_with_limit passes while
                    // live_manifest.digest disagrees with pinned_manifest.digest.
                    let mut fs_mem =
                        MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
                    let mut inputs = Vec::with_capacity(snap.live_manifest.entries.len());
                    for (idx, entry) in snap.live_manifest.entries.iter().enumerate() {
                        let full = format!("/re/{}", entry.logical_name);
                        if let Some((parent, _)) = full.rsplit_once('/') {
                            fs_mem.create_dir_all(parent, Access::Default).expect("dir");
                        }
                        let raw = snap
                            .live_files
                            .get(&entry.logical_name)
                            .expect("live file bytes");
                        fs_mem
                            .create_new(&full, raw, Access::Default)
                            .expect("write file");
                        let source = if idx == 0 {
                            CutFileSource::Receipt
                        } else {
                            entry.source
                        };
                        inputs.push(CaptureInput {
                            logical_name: entry.logical_name.clone(),
                            path: full,
                            source,
                        });
                    }
                    snap.live_manifest =
                        capture_manifest(&fs_mem, &snap.live_manifest.namespace, &inputs)
                            .expect("recapture valid mismatched manifest");
                    assert_ne!(snap.live_manifest.digest, pinned_manifest.digest);
                    Ok(snap)
                }
            }

            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("boundary-zero-append-divergence");
            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);

            let cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let port = ZeroAppendDigestMismatchPort {
                inner: LocalParleyProviderAdapter::from_config(&cfg),
            };
            let mut session = TrustedReaderSession::open_carrier_bytes(
                &built.baseline_ken_bytes,
                CarrierFormat::Ken,
                &built.policy,
                true,
                ConnectedReadLimits::default(),
            )
            .expect("open baseline carrier");

            let report = session
                .compare_with_source(&cfg, &port)
                .expect("zero-append divergence returns diverged report");

            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Diverged,
                "zero-append digest divergence must report Diverged, not Advanced"
            );
            assert!(
                report
                    .source_comparison
                    .reason
                    .contains("ZERO_APPEND_DIVERGENCE"),
                "expected ZERO_APPEND_DIVERGENCE in reason, got {:?}",
                report.source_comparison.reason
            );
            assert!(!report.source_comparison.pinned_cut_verified_against_source);
            assert!(report.source_comparison.fresh_investigation.is_none());
            assert!(session.last_fresh_carrier_bytes().is_none());
            assert!(!report.passed(true));
        }

        #[test]
        fn total_source_bytes_limit_clamps_per_file_read_before_allocation() {
            // Oracle: F-S3-2 — when max_total_source_bytes < max_source_file_bytes,
            // load_configured_files_into_memory must clamp each per-file read to the
            // remaining total budget before opening/allocating and preserve kind="total_source_bytes".
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let pinned_cut_bytes = match built
                .baseline_bundle
                .resolve_path("inputs/pinned-cut.json")
                .expect("pinned-cut.json present")
            {
                ken_bundle::EntryResolutionV2::Embedded { bytes, .. } => bytes,
                ken_bundle::EntryResolutionV2::External { .. } => panic!("expected embedded"),
            };
            let pinned_cut: PinnedParleyCutEntry =
                serde_json::from_slice(pinned_cut_bytes).expect("parse pinned cut");

            let dir = scratch_dir("boundary-total-bytes-clamp");
            let store_root = dir.join(&fx.private_markers.root_segment);
            write_parley_store(&store_root, &ds.pinned_files);

            let first_len = usize::try_from(
                fs::metadata(store_root.join(&ds.pinned_files[0].logical_name))
                    .expect("stat first file")
                    .len(),
            )
            .expect("first len fits usize");
            let second_path = store_root.join(&ds.pinned_files[1].logical_name);
            let second_len =
                usize::try_from(fs::metadata(&second_path).expect("stat second file").len())
                    .expect("second len fits usize");
            assert!(first_len > 0 && second_len > 1);

            let cfg = build_local_provider_config(
                &fx,
                store_root,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            let adapter = LocalParleyProviderAdapter::from_config(&cfg);

            // Set max_total_source_bytes tighter than max_source_file_bytes so file 1 fits
            // cleanly while file 2 exceeds `remaining` even though file 2 <= max_source_file_bytes.
            let tight_total_cap = first_len + second_len - 1;
            let limits = ConnectedReadLimits {
                max_source_file_bytes: first_len + second_len + 4096,
                max_total_source_bytes: tight_total_cap,
                ..ConnectedReadLimits::default()
            };

            // On Unix, revoke read permission on file 2 (0o000): stat/symlink_metadata succeeds,
            // while open(2) fails with EACCES. Pre-allocation clamping rejects on metadata length
            // BEFORE open(2), returning LimitExceeded(total_source_bytes) instead of Diverged(Io).
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&second_path, fs::Permissions::from_mode(0o000))
                    .expect("chmod 0o000 on second file");
            }
            let pre_open_res = adapter.inspect_against_pinned(&pinned_cut.manifest, limits);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&second_path, fs::Permissions::from_mode(0o644))
                    .expect("restore chmod 0o644 on second file");
            }
            assert_eq!(
                pre_open_res,
                Err(ParleySourceError::LimitExceeded {
                    kind: "total_source_bytes",
                    limit: tight_total_cap,
                    actual: first_len + second_len,
                }),
                "must reject on remaining total byte cap BEFORE opening/allocating file 2"
            );

            // Also verify readable store through TrustedReaderSession reports Diverged with
            // kind="total_source_bytes" and zero fresh carrier.
            let mut session = TrustedReaderSession::open_carrier_bytes(
                &built.baseline_ken_bytes,
                CarrierFormat::Ken,
                &built.policy,
                true,
                limits,
            )
            .expect("open baseline carrier with tight source limits");
            let report = session
                .compare_with_source(&cfg, &adapter)
                .expect("limit exceeded returns diverged report");
            assert_eq!(
                report.source_comparison.source_status,
                SourceStatus::Diverged
            );
            assert!(
                report
                    .source_comparison
                    .reason
                    .contains("total_source_bytes"),
                "expected total_source_bytes in reason, got {:?}",
                report.source_comparison.reason
            );
            assert!(report.source_comparison.fresh_investigation.is_none());
            assert!(session.last_fresh_carrier_bytes().is_none());
            assert!(!report.passed(true));
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn export_fresh_refuses_configured_inputs_and_hardlinks_but_allows_unrelated_export() {
            let fx = load_fixture();
            let ds = &fx.datasets.ranked_advance;
            let built = build_pr08_artifacts(
                &fx,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                1,
                None,
                false,
            );
            let dir = scratch_dir("boundary-export-protected-inputs");
            let carrier_path = dir.join("pinned.ken");
            let policy_path = dir.join("policy.json");
            let cfg_path = dir.join("provider.json");
            let store_root = dir.join(&fx.private_markers.root_segment);

            fs::write(&carrier_path, &built.baseline_ken_bytes).expect("write carrier");
            fs::write(&policy_path, &built.policy_json).expect("write policy");
            write_parley_store(&store_root, &ds.pinned_files);
            append_lines_to_store_file(
                &store_root,
                "history/02_corrections.jsonl",
                &ds.appended_lines_on_second_file,
            );

            let cfg = build_local_provider_config(
                &fx,
                store_root.clone(),
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.pinned_files,
                true,
            );
            fs::write(&cfg_path, provider_config_to_json(&cfg)).expect("write provider cfg");

            let history_file_path = store_root.join("history/02_corrections.jsonl");
            let unrelated_export_path = dir.join("earlier-export.ken");
            fs::write(&unrelated_export_path, b"earlier-unrelated-export-bytes")
                .expect("write earlier export");

            let carrier_sha = sha256_file_hex(&carrier_path);
            let policy_sha = sha256_file_hex(&policy_path);
            let cfg_sha = sha256_file_hex(&cfg_path);
            let history_sha = sha256_file_hex(&history_file_path);

            let root_str = store_root.display().to_string();
            let forbidden = [
                root_str.as_str(),
                fx.private_markers.root_segment.as_str(),
                fx.private_markers.provider_id.as_str(),
                fx.private_markers.principal.as_str(),
                fx.private_markers.credential.as_str(),
            ];

            let mut refused_targets: Vec<(&str, PathBuf)> = vec![
                ("carrier", carrier_path.clone()),
                ("policy", policy_path.clone()),
                ("provider-config", cfg_path.clone()),
                ("history-source", history_file_path.clone()),
            ];

            #[cfg(unix)]
            {
                let history_hardlink = dir.join("history-hardlink.jsonl");
                fs::hard_link(&history_file_path, &history_hardlink)
                    .expect("create hardlink to history file");
                refused_targets.push(("history-hardlink", history_hardlink));
            }

            for (label, target) in &refused_targets {
                let out = Command::new(env!("CARGO_BIN_EXE_ken"))
                    .args([
                        "reader",
                        "--carrier",
                        carrier_path.to_str().expect("utf8"),
                        "--policy",
                        policy_path.to_str().expect("utf8"),
                        "--provider-config",
                        cfg_path.to_str().expect("utf8"),
                        "--export-fresh",
                        target.to_str().expect("utf8"),
                    ])
                    .output()
                    .expect("spawn ken reader with protected export target");

                assert!(
                    !out.status.success(),
                    "exporting onto protected input {label} MUST fail closed"
                );
                assert_eq!(
                    sha256_file_hex(&carrier_path),
                    carrier_sha,
                    "carrier bytes must remain intact after refused {label} export"
                );
                assert_eq!(
                    sha256_file_hex(&policy_path),
                    policy_sha,
                    "policy bytes must remain intact after refused {label} export"
                );
                assert_eq!(
                    sha256_file_hex(&cfg_path),
                    cfg_sha,
                    "provider config bytes must remain intact after refused {label} export"
                );
                assert_eq!(
                    sha256_file_hex(&history_file_path),
                    history_sha,
                    "history file bytes must remain intact after refused {label} export"
                );
                assert_no_forbidden_markers(
                    &format!("refused-export-{label}-stdout"),
                    &out.stdout,
                    &forbidden,
                );
                assert_no_forbidden_markers(
                    &format!("refused-export-{label}-stderr"),
                    &out.stderr,
                    &forbidden,
                );
            }

            // Overwriting an unrelated earlier export file MUST still succeed.
            let ok_out = Command::new(env!("CARGO_BIN_EXE_ken"))
                .args([
                    "reader",
                    "--carrier",
                    carrier_path.to_str().expect("utf8"),
                    "--policy",
                    policy_path.to_str().expect("utf8"),
                    "--provider-config",
                    cfg_path.to_str().expect("utf8"),
                    "--export-fresh",
                    unrelated_export_path.to_str().expect("utf8"),
                ])
                .output()
                .expect("spawn ken reader with unrelated export target");
            assert!(
                ok_out.status.success(),
                "overwriting an unrelated earlier export must succeed: stderr={}",
                String::from_utf8_lossy(&ok_out.stderr)
            );
            let exported_bytes = fs::read(&unrelated_export_path).expect("read overwritten export");
            assert_ne!(
                exported_bytes.as_slice(),
                b"earlier-unrelated-export-bytes",
                "unrelated export file must be replaced with fresh carrier bytes"
            );
            assert!(
                decode_carrier_v2(&exported_bytes, ken_bundle::BundleLimitsV2::default()).is_ok(),
                "overwritten export file must decode as a valid .ken v2 carrier"
            );
            assert_eq!(sha256_file_hex(&carrier_path), carrier_sha);
            assert_eq!(sha256_file_hex(&policy_path), policy_sha);
            assert_eq!(sha256_file_hex(&cfg_path), cfg_sha);
            assert_eq!(sha256_file_hex(&history_file_path), history_sha);

            // Direct Rust API must also refuse configured source/history files (and hardlinks).
            let api_history_err = read_and_compare_carrier_path(
                &carrier_path,
                CarrierFormat::Ken,
                &built.policy,
                Some(&cfg),
                true,
                Some(&history_file_path),
                ConnectedReadLimits::default(),
            );
            assert!(
                matches!(
                    api_history_err,
                    Err(ReaderError::ExportWouldMutateProtectedInput)
                ),
                "Rust API must refuse configured source file export, got {api_history_err:?}"
            );
            assert_eq!(sha256_file_hex(&history_file_path), history_sha);
        }
    }
}
