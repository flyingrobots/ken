//! Acceptance contract tests for `Z02` — Compare two local investigations without
//! trusting their viewers (`RFC 13` §4–§5, `PR05` / `PR08`, `RFC 04`, `ADR 0004`,
//! `flyingrobots/ken#130`).
//!
//! Structured into `ken_z02_contract::golden` and `ken_z02_contract::boundary` so:
//! - `cargo test -p ken-cli --test ken_z02_contract`
//! - `cargo test -p ken-cli --test ken_z02_contract ken_z02_contract::golden`
//! - `cargo test -p ken-cli --test ken_z02_contract ken_z02_contract::boundary`
//!
//! These targets execute the exact acceptance probes required by `flyingrobots/ken#130`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_z02_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, HtmlCarrierLimits,
        HtmlCarrierProfile, HtmlShellSpec, OfflineReaderLimits, OfflineReaderShellSpec,
        encode_carrier_v2, export_bundle_v2, render_html_carrier_v2, render_offline_html_reader_v2,
    };
    use ken_canon::canonicalize_value_jcs;
    use ken_catalog::{
        CATALOG_V2_FORMAT, CatalogV2, EVIDENCE_CATALOG_V1_FORMAT, EvidenceCatalogV1, EvidenceRole,
        FieldEvidenceV1, FieldV2, MeasureLaw as CatalogMeasureLaw, RelationEvidenceV1,
        RelationLayer, RelationV2, SemanticProfileId, SemanticTypeV2, catalog_digest_hex,
        evidence_catalog_digest_hex,
    };
    use ken_cli::compare::{
        COMPARISON_REPORT_VERSION, CarrierDropInput, ComparisonMeasureDelta, ComparisonOptions,
        ComparisonSide, ComparisonStatus, POLICY_MAPPING_VERSION, PolicyComparisonMapping,
        SideEvaluationStatus, compare_carriers_bytes, compare_carriers_path,
        compare_dropped_carriers,
    };
    use ken_cli::verify::{
        COVERAGE_CLAIM_PROOFS_FORMAT, CarrierFormat, CarrierKind, CoverageClaimProofEntry,
        CoverageClaimProofsEntry, DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST, ExecutionProfileEntry,
        HistoricalTrustMode, HistoricalTrustPolicy, LocalReconstructorPolicy, NumericProfileEntry,
        PINNED_PARLEY_CUT_FORMAT, PinnedKeyMaterial, PinnedParleyCutEntry, REDACTED_FAILURE_DETAIL,
        RecipientVerifyPolicy, ResolutionProfileEntry, VERIFY_POLICY_VERSION, WireWitnessProof,
        encode_rows_to_expected_result,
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
    use ken_compiler::operations::{OperationFootprintVariant, derive_operation_footprint};
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KeyStatus, OfflineTrustVerifier, PinnedCatalogPair,
        ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority, TrustedKey,
        UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AdmittedPlan, AggregateOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
        DiagnosticDisclosurePolicy, Expr, FieldMeta, GroupKey, Layer, Measure, MeasureLaw,
        NullsOrder, ProjectedField, QueryIr, QueryNode, RelationMeta, RelationRef, SemanticType,
        SortDirection, SortKey, query_ir_digest_hex,
    };
    use ken_delta::{
        BranchLineageRecord, ContributionKind, ContributionReason, TransitionKind,
        canonical_branch_lineage_jcs, explain_silver_delta, reconcile_additive_sum,
    };
    use ken_exec::{
        BranchCutProvider, BranchRelationSchema, DerivationReceipt, ExecContext, ExecutionMetadata,
        Row, Value, decode_silver_rows, emit_derivation_receipt, execute_with_budget,
    };
    use ken_history::{
        CaptureInput, CutFileSource, PARLEY_PROVIDER_KIND, ScenarioResolutionBudget,
        build_source_history_inventory_from_cut, capture_manifest, pin_authoritative_inventory,
        resolve_verified_cut, scan_verified_cut,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBudget, ExactTracker, KEN_BINARY64_PROFILE_ID, NumericProfile,
        profile_digest_hex,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};

    const Z02_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/z02_local_investigation_comparison.json");

    /// Minimal valid WebAssembly module header (`\0asm` version 1) used to construct real
    /// `render_offline_html_reader_v2` executable reader shells for non-execution proofs.
    const MINIMAL_WASM_MODULE: &[u8] = &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ken-z02-contract-{}-{label}-{n}",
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
    struct E19Dataset {
        namespace: String,
        relation: String,
        authorization_scope: String,
        left_files: Vec<FixtureFile>,
        right_files: Vec<FixtureFile>,
        expected_group: String,
        expected_total: String,
        expected_delta: String,
        expected_before_evidence_token: String,
        expected_after_evidence_token: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ExpectedGroupDelta {
        before: Option<String>,
        after: Option<String>,
        delta: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct AdditiveDataset {
        namespace: String,
        relation: String,
        authorization_scope: String,
        left_files: Vec<FixtureFile>,
        right_files: Vec<FixtureFile>,
        expected_group_deltas: BTreeMap<String, ExpectedGroupDelta>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Z02Datasets {
        e19_evidence_only: E19Dataset,
        additive_numeric_delta: AdditiveDataset,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Z02Fixture {
        authority_id: String,
        resolver_version: String,
        audience: String,
        issuer_id: String,
        verifier_profile_id: String,
        local_reconstructor_id: String,
        pinned_key: FixtureKey,
        evaluation_time: String,
        hostile_viewer_sentinel: String,
        datasets: Z02Datasets,
    }

    fn load_fixture() -> Z02Fixture {
        serde_json::from_str(Z02_FIXTURE_JSON).expect("parse z02 fixture")
    }

    #[derive(Clone, Copy)]
    struct BuildCarrierSpec<'a> {
        namespace: &'a str,
        relation: &'a str,
        authorization_scope: &'a str,
        files: &'a [FixtureFile],
        numeric_profile: NumericProfile,
        include_bronze_history_coverage: bool,
        mark_external_dependency: bool,
        tamper_expected_result_rows: Option<&'a [Row]>,
    }

    struct BuiltCarrier {
        entries: Vec<BundleEntryInputV2>,
        ken_bytes: Vec<u8>,
        html_static_bytes: Vec<u8>,
        html_executable_reader_bytes: Vec<u8>,
        silver_rows: Vec<Row>,
        output_rows: Vec<Row>,
        derivation_receipt: DerivationReceipt,
        inventory_digest: String,
    }

    #[allow(clippy::too_many_lines)]
    fn build_catalog_pair(
        relation: &str,
        numeric_profile: NumericProfile,
    ) -> (CatalogV2, EvidenceCatalogV1, String, String) {
        let (profile_id, value_phys_type, law) = match numeric_profile {
            NumericProfile::ExactV1 => (EXACT_PROFILE_ID, "Int64", CatalogMeasureLaw::Sum),
            NumericProfile::Binary64FiniteV1 => {
                (KEN_BINARY64_PROFILE_ID, "Float64", CatalogMeasureLaw::Sum)
            }
        };
        let base = CatalogV2 {
            format: CATALOG_V2_FORMAT.to_owned(),
            semantic_profile: SemanticProfileId::try_from("ken.semantic/v1".to_owned())
                .expect("semantic profile"),
            numeric_profiles: vec![profile_id.to_owned()],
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
                grain: vec!["fact_id".to_owned()],
                fields: vec![
                    FieldV2 {
                        id: "fact_id".to_owned(),
                        physical_type: "String".to_owned(),
                        semantic_type: SemanticTypeV2 {
                            quantity_kind: "FactId".to_owned(),
                            unit: "identifier".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law: CatalogMeasureLaw::NonAdditive,
                            additive_across: vec![],
                            zero_denominator: None,
                        },
                    },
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
                        physical_type: value_phys_type.to_owned(),
                        semantic_type: SemanticTypeV2 {
                            quantity_kind: "MetricValue".to_owned(),
                            unit: "count".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law,
                            additive_across: vec!["fact_id".to_owned()],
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
                            "fact_id".to_owned(),
                            FieldEvidenceV1 {
                                nullable: false,
                                domain: None,
                                roles: vec![EvidenceRole::Public],
                            },
                        ),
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

    fn build_grouped_sum_ir(relation: &str, numeric_profile: NumericProfile) -> QueryIr {
        let (profile_id, val_ty) = match numeric_profile {
            NumericProfile::ExactV1 => (EXACT_PROFILE_ID, SemanticType::ExactInt),
            NumericProfile::Binary64FiniteV1 => {
                (KEN_BINARY64_PROFILE_ID, SemanticType::Binary64Finite)
            }
        };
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
                    semantic_type: val_ty,
                }),
                semantic_type: val_ty,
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
                        semantic_type: val_ty,
                    },
                    semantic_type: val_ty,
                },
            ],
        };
        let sorted = QueryNode::Sort {
            input: Box::new(projected),
            keys: vec![SortKey {
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
                direction: SortDirection::Asc,
                nulls: NullsOrder::Last,
            }],
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: sorted,
            parameters: BTreeMap::new(),
            numeric_profile: profile_id.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        }
    }

    fn build_schema(relation: &str, numeric_profile: NumericProfile) -> BranchRelationSchema {
        let val_ty = match numeric_profile {
            NumericProfile::ExactV1 => SemanticType::ExactInt,
            NumericProfile::Binary64FiniteV1 => SemanticType::Binary64Finite,
        };
        BranchRelationSchema {
            relation: relation.to_owned(),
            fact_id_field: Some("fact_id".to_owned()),
            fields: vec![
                TypedFieldRef {
                    field_id: "fact_id".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: Some("identifier".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: Some("dimension".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "value".to_owned(),
                    semantic_type: val_ty,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
            ],
        }
    }

    fn relation_meta(relation: &str) -> BTreeMap<String, RelationMeta> {
        let mut fields = BTreeMap::new();
        fields.insert(
            "fact_id".to_owned(),
            FieldMeta {
                field_id: "fact_id".to_owned(),
                quantity_kind: "FactId".to_owned(),
                unit: "identifier".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        );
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
                additive_across: BTreeSet::from(["fact_id".to_owned()]),
            },
        );
        BTreeMap::from([(
            relation.to_owned(),
            RelationMeta {
                name: relation.to_owned(),
                grain: vec!["fact_id".to_owned()],
                fields,
            },
        )])
    }

    fn build_trust_snapshot(
        fix: &Z02Fixture,
        namespace: &str,
        relation: &str,
    ) -> (TrustSnapshot, String) {
        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(
                &fix.pinned_key.key_id,
                &fix.pinned_key.algorithm,
                &fix.pinned_key.secret_hex,
            )
            .expect("register key");

        let authorities = vec![
            TrustedAuthority {
                issuer_id: fix.issuer_id.clone(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![
                        AuthorityKind::Attested,
                        AuthorityKind::Reconstructed,
                    ],
                    allowed_verifier_profiles: vec![fix.verifier_profile_id.clone()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![namespace.to_owned()],
                    allowed_audiences: vec![fix.audience.clone()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![relation.to_owned()],
                    allowed_claim_kinds: vec![
                        CompletenessKind::CompleteRelation,
                        CompletenessKind::ResolutionHistory,
                    ],
                    allowed_scope_digests: vec![],
                },
                pinned_keys: vec![TrustedKey {
                    key_id: fix.pinned_key.key_id.clone(),
                    algorithm: fix.pinned_key.algorithm.clone(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                revoked: false,
            },
            TrustedAuthority {
                issuer_id: fix.local_reconstructor_id.clone(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![AuthorityKind::Reconstructed],
                    allowed_verifier_profiles: vec![fix.verifier_profile_id.clone()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![namespace.to_owned()],
                    allowed_audiences: vec![fix.audience.clone()],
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
            snapshot_id: format!("trust-z02-{namespace}"),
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

    fn build_policy(
        fix: &Z02Fixture,
        namespace: &str,
        relation: &str,
        authorization_scope: &str,
        authorized_inventories: &[String],
        disclosure_policy: DiagnosticDisclosurePolicy,
    ) -> RecipientVerifyPolicy {
        let (snap, _) = build_trust_snapshot(fix, namespace, relation);
        let eval_time = UtcTimestamp::parse(&fix.evaluation_time).expect("eval timestamp");
        RecipientVerifyPolicy {
            audience: fix.audience.clone(),
            authorization_scope: authorization_scope.to_owned(),
            allowed_relations: BTreeSet::from([relation.to_owned()]),
            allowed_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::PerGrainExplanation,
                ObservationKind::ResolutionHistory,
            ]),
            evaluation_time: eval_time,
            current_trust_snapshot: snap,
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            pinned_keys: vec![PinnedKeyMaterial {
                key_id: fix.pinned_key.key_id.clone(),
                algorithm: fix.pinned_key.algorithm.clone(),
                secret_hex: fix.pinned_key.secret_hex.clone(),
            }],
            authorized_inventory_digests: authorized_inventories.iter().cloned().collect(),
            local_reconstructor: Some(LocalReconstructorPolicy {
                issuer_id: fix.local_reconstructor_id.clone(),
                verifier_profile_id: fix.verifier_profile_id.clone(),
            }),
            historical_trust: HistoricalTrustPolicy {
                mode: HistoricalTrustMode::Deny,
                authorized_snapshot_digests: BTreeSet::new(),
                evaluation_time: eval_time,
                pinned_keys: vec![],
            },
            disclosure_policy,
            exact_budget: ExactBudget::default(),
            scenario_budget: ScenarioResolutionBudget::default(),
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
                        Value::ExactRational(q) => CanonicalValue::ExactRational(
                            ken_canon::ExactRational::from_i128(
                                q.num_string().parse::<i128>().expect("num"),
                                q.den_string().parse::<i128>().expect("den"),
                            )
                            .expect("exact rational"),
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
    fn build_carrier(fix: &Z02Fixture, spec: BuildCarrierSpec<'_>) -> BuiltCarrier {
        let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut capture_inputs = Vec::new();
        let mut file_blobs: Vec<(String, Vec<u8>)> = Vec::new();
        for f in spec.files {
            let full_path = format!("/src/{}", f.logical_name);
            if let Some((parent, _)) = full_path.rsplit_once('/') {
                fs_mem
                    .create_dir_all(parent, Access::Default)
                    .expect("mkdir");
            }
            let mut content = f.lines.join("\n");
            content.push('\n');
            let bytes = content.into_bytes();
            fs_mem
                .create_new(&full_path, &bytes, Access::Default)
                .expect("write file");
            capture_inputs.push(CaptureInput {
                logical_name: f.logical_name.clone(),
                path: full_path,
                source: f.source,
            });
            file_blobs.push((f.logical_name.clone(), bytes));
        }

        let cut_manifest =
            capture_manifest(&fs_mem, spec.namespace, &capture_inputs).expect("capture");
        let inventory = pin_authoritative_inventory(
            &fs_mem,
            spec.namespace,
            &fix.authority_id,
            &capture_inputs,
        )
        .expect("pin inventory");
        let scanned = scan_verified_cut(&fs_mem, "/src", &cut_manifest).expect("scan");
        let resolved = resolve_verified_cut(&fs_mem, "/src", &cut_manifest).expect("resolve");
        let source_history = build_source_history_inventory_from_cut(
            &fs_mem,
            "/src",
            &inventory,
            &cut_manifest,
            spec.relation,
        )
        .expect("source history");

        let (base_cat, ev_cat, base_cat_digest, ev_cat_digest) =
            build_catalog_pair(spec.relation, spec.numeric_profile);
        let ir = build_grouped_sum_ir(spec.relation, spec.numeric_profile);
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let num_prof_digest = profile_digest_hex(spec.numeric_profile).expect("profile digest");

        let scope_binding =
            ScopeBinding::new(&fix.audience, spec.authorization_scope).expect("scope");
        let exec_ctx = ExecContext::with_scopes([spec.relation]);
        let schema = build_schema(spec.relation, spec.numeric_profile);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let silver_rows =
            decode_silver_rows(&resolved.rows, &schema, &mut tracker, &exec_ctx).expect("silver");

        let plan = AdmittedPlan {
            query_ir_digest: ir_digest.clone(),
            cut_digest: scanned.cut_id.clone(),
            catalog_digest: base_cat_digest.clone(),
            obligations: Vec::new(),
        };
        let provider =
            BranchCutProvider::for_baseline(&scanned.cut_id, spec.relation, silver_rows.clone());
        let output_rows =
            execute_with_budget(&plan, &ir, &provider, &exec_ctx, ExactBudget::default())
                .expect("execute");
        let derivation_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &exec_ctx,
            &output_rows,
            ExecutionMetadata {
                invocation_id: "z02-fixture-builder".to_owned(),
                physical_plan_id: "ken-exec/z02-fixture/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("receipt");

        let (trust_snap, trust_digest) = build_trust_snapshot(fix, spec.namespace, spec.relation);

        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: spec.namespace.to_owned(),
            native_cut_digest: scanned.cut_id.clone(),
            resolver_version: fix.resolver_version.clone(),
            catalog_digest: base_cat_digest.clone(),
            evidence_catalog_digest: Some(ev_cat_digest.clone()),
            numeric_profile_id: ir.numeric_profile.clone(),
            numeric_profile_digest: num_prof_digest.clone(),
            execution_profile: ir.execution_profile.clone(),
            scope_digest: scope_binding.scope_digest().to_owned(),
        };

        let mut seg_store =
            CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, spec.namespace, &scanned.cut_id)
                .expect("store");
        let seg_rows = silver_rows_to_segment_rows(&silver_rows);
        let (silver_digest, silver_byte_len) = seg_store
            .register_segment_rows("seg-silver-all", seg_rows.clone())
            .expect("reg silver");
        let bronze_digest = source_history
            .canonical_digest_hex()
            .expect("bronze digest");
        if spec.include_bronze_history_coverage {
            seg_store
                .register_verified_segment("seg-bronze-history", &bronze_digest, seg_rows)
                .expect("reg bronze");
        }

        let unrestricted = PopulationDomain {
            equalities: vec![],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: true,
        };

        let mut segments = vec![SegmentDescriptor {
            segment_id: "seg-silver-all".to_owned(),
            layer: Layer::Silver,
            relation: spec.relation.to_owned(),
            completeness_kind: CompletenessKind::CompleteRelation,
            domain: unrestricted.clone(),
            grain: vec!["fact_id".to_owned()],
            fields: schema.fields.clone(),
            temporal_axis: None,
            content_ref: ContentRef::Local {
                content_digest: silver_digest.clone(),
                byte_length: silver_byte_len,
            },
        }];

        let mut verifier = OfflineTrustVerifier::new();
        verifier
            .register_key(
                &fix.pinned_key.key_id,
                &fix.pinned_key.algorithm,
                &fix.pinned_key.secret_hex,
            )
            .expect("reg key");

        let make_attested_claim = |claim_id: &str,
                                   seg_id: &str,
                                   layer: Layer,
                                   claim_kind: CompletenessKind,
                                   content_digest: &str| {
            let mut w = CoverageWitness {
                format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                witness_id: format!("wit-{claim_id}"),
                subject: subject.clone(),
                layer,
                relation: spec.relation.to_owned(),
                claim_kind,
                domain: unrestricted.clone(),
                check_result: WitnessCheckResult::Verified,
                covered_content_digests: vec![content_digest.to_owned()],
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: fix.issuer_id.clone(),
                    verifier_profile_id: fix.verifier_profile_id.clone(),
                    trust_snapshot_digest: Some(trust_digest.clone()),
                    valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                    valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                },
                instantiated_requirement_digest: None,
                derivation_digest: None,
                witness_digest: None,
                signatures: Vec::new(),
                metadata: None,
            };
            let wd = witness_digest_hex(&w).expect("witness digest");
            w.witness_digest = Some(wd.clone());
            let att = OfflineTrustVerifier::sign_attestation(
                &w,
                &trust_digest,
                &fix.audience,
                &fix.pinned_key.key_id,
                &fix.pinned_key.algorithm,
                &fix.pinned_key.secret_hex,
            )
            .expect("sign");
            let proof = WitnessProof::Attestation(att);
            let claim = CoverageClaim {
                claim_id: claim_id.to_owned(),
                segment_id: seg_id.to_owned(),
                witness_digest: Some(wd),
                establishment_kind: EstablishmentKind::Attested,
            };
            let wire = CoverageClaimProofEntry {
                claim_id: claim_id.to_owned(),
                witness: w.clone(),
                proof: WireWitnessProof::from(&proof),
            };
            let input = ClaimVerificationInput { witness: w, proof };
            (claim, wire, input)
        };

        let mut claims = Vec::new();
        let mut wire_proofs = Vec::new();
        let mut claim_inputs = BTreeMap::new();

        let (silver_claim, silver_wire, silver_input) = make_attested_claim(
            "claim-silver",
            "seg-silver-all",
            Layer::Silver,
            CompletenessKind::CompleteRelation,
            &silver_digest,
        );
        claims.push(silver_claim);
        wire_proofs.push(silver_wire);
        claim_inputs.insert("claim-silver".to_owned(), silver_input);

        if spec.include_bronze_history_coverage {
            segments.push(SegmentDescriptor {
                segment_id: "seg-bronze-history".to_owned(),
                layer: Layer::Bronze,
                relation: spec.relation.to_owned(),
                completeness_kind: CompletenessKind::ResolutionHistory,
                domain: unrestricted.clone(),
                grain: vec!["fact_id".to_owned()],
                fields: schema.fields.clone(),
                temporal_axis: None,
                content_ref: ContentRef::Local {
                    content_digest: bronze_digest.clone(),
                    byte_length: silver_byte_len,
                },
            });
            let (bronze_claim, bronze_wire, bronze_input) = make_attested_claim(
                "claim-bronze",
                "seg-bronze-history",
                Layer::Bronze,
                CompletenessKind::ResolutionHistory,
                &bronze_digest,
            );
            claims.push(bronze_claim);
            wire_proofs.push(bronze_wire);
            claim_inputs.insert("claim-bronze".to_owned(), bronze_input);
        }

        let mut cov_manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments,
            coverage_claims: claims,
            issuer_id: fix.issuer_id.clone(),
            verifier_profile_id: fix.verifier_profile_id.clone(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        let manifest_digest = manifest_digest_hex(&cov_manifest).expect("manifest digest");
        cov_manifest.manifest_digest = Some(manifest_digest);

        // Sanity-verify our fixture manifest solves cleanly for baseline ValueQuery.
        let variant = OperationFootprintVariant::ValueQuery {
            subject,
            requested_observations: vec![
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ],
        };
        let catalog_meta = relation_meta(spec.relation);
        let field_types = BTreeMap::from([
            (
                (spec.relation.to_owned(), "fact_id".to_owned()),
                SemanticType::String,
            ),
            (
                (spec.relation.to_owned(), "group".to_owned()),
                SemanticType::String,
            ),
            (
                (spec.relation.to_owned(), "value".to_owned()),
                match spec.numeric_profile {
                    NumericProfile::ExactV1 => SemanticType::ExactInt,
                    NumericProfile::Binary64FiniteV1 => SemanticType::Binary64Finite,
                },
            ),
        ]);
        let analysis = derive_operation_footprint(
            &ir,
            &variant,
            &catalog_meta,
            &field_types,
            FootprintLimits::DEFAULT,
            DomainBudget::DEFAULT,
        )
        .expect("footprint");
        let eval_time = UtcTimestamp::parse(&fix.evaluation_time).expect("eval ts");
        let catalog_pair = PinnedCatalogPair::new(&base_cat_digest, &ev_cat_digest).expect("pair");
        let solve_outcome = verify_and_solve_coverage(
            &VerifyAndSolveRequest {
                footprint: &analysis.footprint,
                manifest: &cov_manifest,
                claim_inputs: &claim_inputs,
                trust_snapshot: &trust_snap,
                catalog_pair: &catalog_pair,
                audience: &fix.audience,
                scope_binding: Some(&scope_binding),
                evaluation_time: eval_time,
                live_revocation_verified: false,
                catalog: &catalog_meta,
                config: &CoverageSolverConfig {
                    admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
                    trust_profile_digest: trust_digest,
                    proof_budget: ProofBudget::DEFAULT,
                    evidence_limits: EvidenceLimits::DEFAULT,
                },
            },
            &verifier,
            &seg_store,
        )
        .expect("solve");
        assert!(
            matches!(solve_outcome, CoverageSolveOutcome::Established { .. }),
            "fixture coverage manifest must establish baseline ValueQuery"
        );

        let expected_rows_for_bundle = spec.tamper_expected_result_rows.unwrap_or(&output_rows);
        let expected_result =
            encode_rows_to_expected_result(expected_rows_for_bundle).expect("expected result");
        let expected_lineage =
            BranchLineageRecord::from_rows(expected_rows_for_bundle).expect("lineage");
        let expected_lineage_jcs =
            canonical_branch_lineage_jcs(&expected_lineage).expect("lineage jcs");

        let jcs = |v: &JsonValue| canonicalize_value_jcs(v).expect("jcs");
        let cut_entry = PinnedParleyCutEntry {
            format: PINNED_PARLEY_CUT_FORMAT.to_owned(),
            inventory: inventory.clone(),
            manifest: cut_manifest.clone(),
        };
        let proofs_entry = CoverageClaimProofsEntry {
            format: COVERAGE_CLAIM_PROOFS_FORMAT.to_owned(),
            claims: wire_proofs,
        };
        let num_entry = NumericProfileEntry {
            profile: ir.numeric_profile.clone(),
            profile_digest: Some(num_prof_digest),
        };
        let exec_entry = ExecutionProfileEntry {
            profile: ir.execution_profile.clone(),
        };
        let res_entry = ResolutionProfileEntry {
            version: Some("ken.resolution-profile/v1".to_owned()),
            resolver_version: fix.resolver_version.clone(),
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
                jcs(&serde_json::to_value(&ir).expect("ir json")),
            ),
            emb(
                BundleRoleV2::BaseCatalog,
                "catalog/base.v2.json",
                jcs(&serde_json::to_value(&base_cat).expect("base cat json")),
            ),
            emb(
                BundleRoleV2::EvidenceCatalog,
                "catalog/evidence.v1.json",
                jcs(&serde_json::to_value(&ev_cat).expect("ev cat json")),
            ),
            emb(
                BundleRoleV2::NumericProfile,
                "profiles/numeric.json",
                jcs(&serde_json::to_value(&num_entry).expect("num json")),
            ),
            emb(
                BundleRoleV2::ExecutionProfile,
                "profiles/execution.json",
                jcs(&serde_json::to_value(&exec_entry).expect("exec json")),
            ),
            emb(
                BundleRoleV2::ResolutionProfile,
                "profiles/resolution.json",
                jcs(&serde_json::to_value(&res_entry).expect("res json")),
            ),
            emb(
                BundleRoleV2::CoverageManifest,
                "evidence/coverage.manifest.json",
                jcs(&serde_json::to_value(&cov_manifest).expect("cov manifest json")),
            ),
            emb(
                BundleRoleV2::PinnedInput,
                "inputs/cut.json",
                jcs(&serde_json::to_value(&cut_entry).expect("cut json")),
            ),
            emb(
                BundleRoleV2::PinnedInput,
                "inputs/claim-proofs.json",
                jcs(&serde_json::to_value(&proofs_entry).expect("proofs json")),
            ),
            emb(
                BundleRoleV2::ExpectedResult,
                "expected/result.json",
                jcs(&serde_json::to_value(&expected_result).expect("res json")),
            ),
            emb(
                BundleRoleV2::ExpectedLineage,
                "expected/lineage.json",
                expected_lineage_jcs.into_bytes(),
            ),
        ];

        for (idx, (logical_name, bytes)) in file_blobs.into_iter().enumerate() {
            if spec.mark_external_dependency && idx == 0 {
                let sha = cut_manifest
                    .entries
                    .iter()
                    .find(|e| e.logical_name == logical_name)
                    .expect("entry sha")
                    .sha256
                    .clone();
                entries.push(BundleEntryInputV2::External {
                    role: BundleRoleV2::PinnedInput,
                    path: format!("inputs/blobs/{logical_name}"),
                    size_bytes: u64::try_from(bytes.len()).expect("u64"),
                    sha256: sha,
                    locator: format!("external://missing/{logical_name}"),
                });
            } else {
                entries.push(emb(
                    BundleRoleV2::PinnedInput,
                    &format!("inputs/blobs/{logical_name}"),
                    bytes,
                ));
            }
        }

        let bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries.clone(),
            BundleLimitsV2::default(),
        )
        .expect("export bundle v2");
        let ken_bytes = encode_carrier_v2(&bundle, BundleLimitsV2::default()).expect("encode ken");

        // Static HTML carrier containing a hostile script sentinel in the shell summary/title
        // to prove neither viewer executes and no shell text contaminates comparison facts.
        let html_static = render_html_carrier_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &HtmlShellSpec {
                title: format!("Investigation {}", spec.namespace),
                shell_version: "ken.shell-static/v1".to_owned(),
                static_summary: format!(
                    "Untrusted viewer shell carrying sentinel {}",
                    fix.hostile_viewer_sentinel
                ),
            },
            HtmlCarrierLimits::default(),
        )
        .expect("render static html");

        // Real executable offline HTML reader document (T08/T10 shell with embedded bootstrap JS,
        // Web Worker JS, and WASM engine element) to prove drop-to-compare imports strictly as
        // data without executing either imported viewer.
        let html_exec = render_offline_html_reader_v2(
            &bundle,
            HtmlCarrierProfile::V1,
            &OfflineReaderShellSpec {
                title: format!("Executable Viewer {}", spec.namespace),
                shell_version: "ken.shell-offline-reader/v1".to_owned(),
                static_summary: format!("Executable reader shell {}", fix.hostile_viewer_sentinel),
                auto_replay: true,
            },
            MINIMAL_WASM_MODULE,
            OfflineReaderLimits::default(),
        )
        .expect("render executable html reader");

        BuiltCarrier {
            entries,
            ken_bytes,
            html_static_bytes: html_static.html_bytes,
            html_executable_reader_bytes: html_exec.html_bytes,
            silver_rows,
            output_rows,
            derivation_receipt,
            inventory_digest: inventory.digest,
        }
    }

    fn write_policy_json(policy: &RecipientVerifyPolicy, path: &PathBuf) {
        let keys: Vec<JsonValue> = policy
            .pinned_keys
            .iter()
            .map(|k| {
                json!({
                    "keyId": k.key_id,
                    "algorithm": k.algorithm,
                    "secretHex": k.secret_hex,
                })
            })
            .collect();
        let doc = json!({
            "version": VERIFY_POLICY_VERSION,
            "audience": policy.audience,
            "authorizationScope": policy.authorization_scope,
            "allowedRelations": policy.allowed_relations.iter().collect::<Vec<_>>(),
            "allowedObservations": policy.allowed_observations.iter().collect::<Vec<_>>(),
            "evaluationTime": policy.evaluation_time.to_string(),
            "currentTrustSnapshot": policy.current_trust_snapshot,
            "admissionPolicyDigest": policy.admission_policy_digest,
            "pinnedKeys": keys,
            "authorizedInventoryDigests": policy.authorized_inventory_digests.iter().collect::<Vec<_>>(),
            "localReconstructor": policy.local_reconstructor,
            "historicalTrust": {
                "mode": "deny",
                "authorizedSnapshotDigests": [],
                "evaluationTime": policy.historical_trust.evaluation_time.to_string(),
                "pinnedKeys": []
            },
            "disclosurePolicy": "fullInternal"
        });
        let bytes = canonicalize_value_jcs(&doc).expect("policy jcs");
        fs::write(path, bytes).expect("write policy");
    }

    /// `ken_z02_contract::golden` — A change of evidence from `ev-old` to `ev-new` at 150
    /// records an evidence-only contribution with delta zero, verified against an independent
    /// delta oracle across both `.ken` and executable `.html` carriers with zero expected-output
    /// evaluator reads and zero viewer execution.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn golden() {
        let fix = load_fixture();
        let e19 = &fix.datasets.e19_evidence_only;

        let left = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let right = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.right_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );

        let policy = build_policy(
            &fix,
            &e19.namespace,
            &e19.relation,
            &e19.authorization_scope,
            &[
                left.inventory_digest.clone(),
                right.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );
        let opts = ComparisonOptions::default();

        // Compare all 4 carrier container combinations (.ken vs .ken, .html vs .ken,
        // .ken vs .html, executable .html reader vs executable .html reader).
        let report_ken_ken = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &opts,
        )
        .expect("compare ken vs ken");
        let report_html_ken = compare_carriers_bytes(
            &left.html_executable_reader_bytes,
            CarrierFormat::Html,
            &right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &opts,
        )
        .expect("compare html vs ken");
        let report_ken_html = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &right.html_static_bytes,
            CarrierFormat::Html,
            &policy,
            &opts,
        )
        .expect("compare ken vs html");
        let report_html_html = compare_carriers_bytes(
            &left.html_executable_reader_bytes,
            CarrierFormat::Auto,
            &right.html_executable_reader_bytes,
            CarrierFormat::Auto,
            &policy,
            &opts,
        )
        .expect("compare html vs html");

        assert_eq!(report_ken_ken.version, COMPARISON_REPORT_VERSION);
        assert_eq!(
            report_ken_ken.facts, report_html_ken.facts,
            "carrier-invariant comparison facts must match across .ken and .html"
        );
        assert_eq!(report_ken_ken.facts, report_ken_html.facts);
        assert_eq!(report_ken_ken.facts, report_html_html.facts);

        // Container envelopes stay cleanly separated from carrier-invariant facts.
        assert_eq!(
            report_html_html
                .left
                .carrier_envelope
                .as_ref()
                .expect("left env")
                .carrier_kind,
            CarrierKind::Html
        );
        assert_eq!(
            report_html_html
                .right
                .carrier_envelope
                .as_ref()
                .expect("right env")
                .carrier_kind,
            CarrierKind::Html
        );

        // Neither imported viewer executed; no hostile viewer sentinel leaked into facts.
        assert!(!report_html_html.facts.viewer_executed);
        assert!(report_html_html.facts.is_private);
        assert!(!report_html_html.facts.export_authority_granted);
        let facts_json = serde_json::to_string(&report_html_html.facts).expect("facts json");
        assert!(
            !facts_json.contains(&fix.hostile_viewer_sentinel),
            "hostile HTML viewer text must never leak into comparison facts"
        );

        // Both sides independently verified with zero expected-output reads!
        assert_eq!(report_html_html.left.status, SideEvaluationStatus::Verified);
        assert_eq!(
            report_html_html.right.status,
            SideEvaluationStatus::Verified
        );
        assert!(report_html_html.left.has_verified_resolution_history);
        assert!(report_html_html.right.has_verified_resolution_history);
        assert_eq!(
            report_html_html
                .left
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );
        assert_eq!(
            report_html_html
                .right
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );
        assert_eq!(
            report_html_html
                .left
                .evaluator_access_trace
                .forbidden_attempt_count,
            0
        );
        assert_eq!(
            report_html_html
                .right
                .evaluator_access_trace
                .forbidden_attempt_count,
            0
        );
        assert!(
            !report_html_html
                .left
                .evaluator_access_trace
                .reads_by_role
                .is_empty(),
            "left evaluator must read verified input roles"
        );
        assert!(
            !report_html_html
                .right
                .evaluator_access_trace
                .reads_by_role
                .is_empty(),
            "right evaluator must read verified input roles"
        );

        // Two-sided footprint derived before ken-delta dispatch.
        assert_eq!(
            report_html_html.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        assert!(report_html_html.facts.same_policy_reconciled);
        assert_eq!(report_html_html.facts.refusals, Vec::new());
        let fp = report_html_html
            .facts
            .two_sided_footprint
            .as_ref()
            .expect("two-sided footprint");
        assert_eq!(fp.footprint_digest.len(), 64);
        assert_eq!(fp.token_binding_digest.len(), 64);
        assert!(fp.left_history_verified);
        assert!(fp.right_history_verified);

        // E19 assertion: ev-old -> ev-new at 150 records an evidence-only contribution with delta 0.
        let delta = report_html_html
            .facts
            .same_policy_delta
            .as_ref()
            .expect("same-policy delta");
        assert!(delta.reconciled);
        assert!(
            !delta.is_zero_delta,
            "E19 evidence-only change must NOT be treated as an empty zero-transition diff"
        );
        assert_eq!(delta.transitions.len(), 1);
        assert_eq!(delta.transitions[0].kind, "changed_evidence_only");
        assert!(
            delta.transitions[0]
                .before_evidence
                .iter()
                .any(|e| e.starts_with(&e19.expected_before_evidence_token)),
            "before_evidence must cite ev-old: {:?}",
            delta.transitions[0].before_evidence
        );
        assert!(
            delta.transitions[0]
                .after_evidence
                .iter()
                .any(|e| e.starts_with(&e19.expected_after_evidence_token)),
            "after_evidence must cite ev-new: {:?}",
            delta.transitions[0].after_evidence
        );

        match &delta.measure_delta {
            ComparisonMeasureDelta::AdditiveSum {
                group_field,
                measure_field,
                all_reconciled,
                contributions,
                group_reconciliations,
            } => {
                assert_eq!(group_field, "group");
                assert_eq!(measure_field, "value");
                assert!(*all_reconciled);
                assert_eq!(contributions.len(), 1);
                let c = &contributions[0];
                assert_eq!(c.group_key, e19.expected_group);
                assert_eq!(c.kind, "evidence_only");
                assert_eq!(c.reason, "evidence_changed");
                assert_eq!(c.delta, e19.expected_delta);
                assert!(
                    c.before_evidence
                        .iter()
                        .any(|e| e.starts_with(&e19.expected_before_evidence_token))
                );
                assert!(
                    c.after_evidence
                        .iter()
                        .any(|e| e.starts_with(&e19.expected_after_evidence_token))
                );

                assert_eq!(group_reconciliations.len(), 1);
                let g = &group_reconciliations[0];
                assert_eq!(g.group_key, e19.expected_group);
                assert_eq!(g.before_total.as_deref(), Some(e19.expected_total.as_str()));
                assert_eq!(g.after_total.as_deref(), Some(e19.expected_total.as_str()));
                assert_eq!(g.expected_delta, e19.expected_delta);
                assert_eq!(g.sum_of_contributions, e19.expected_delta);
                assert!(g.reconciled);
            }
            other => panic!("expected AdditiveSum for E19, got {other:?}"),
        }

        // Independent delta oracle check: run ken-delta directly on independently resolved rows.
        let oracle_silver = explain_silver_delta(
            &left.derivation_receipt,
            &left.silver_rows,
            &right.derivation_receipt,
            &right.silver_rows,
            &["fact_id"],
        )
        .expect("oracle silver delta");
        assert_eq!(oracle_silver.transitions.len(), 1);
        assert_eq!(
            oracle_silver.transitions[0].kind,
            TransitionKind::ChangedEvidenceOnly
        );
        assert_eq!(delta.silver_delta_digest, oracle_silver.delta_digest);

        let mut oracle_tracker = ExactTracker::new(ExactBudget::default());
        let oracle_add = reconcile_additive_sum(
            &left.silver_rows,
            &right.silver_rows,
            &["fact_id"],
            "group",
            "value",
            |_| true,
            &mut oracle_tracker,
        )
        .expect("oracle additive");
        assert_eq!(oracle_add.contributions.len(), 1);
        assert_eq!(
            oracle_add.contributions[0].kind,
            ContributionKind::EvidenceOnly
        );
        assert_eq!(
            oracle_add.contributions[0].reason,
            ContributionReason::EvidenceChanged
        );
        assert_eq!(oracle_add.contributions[0].delta.to_canonical_string(), "0");

        // Also validate full numeric additive delta (correction, group move, arrival) against oracle.
        let add_ds = &fix.datasets.additive_numeric_delta;
        let add_left = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &add_ds.namespace,
                relation: &add_ds.relation,
                authorization_scope: &add_ds.authorization_scope,
                files: &add_ds.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let add_right = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &add_ds.namespace,
                relation: &add_ds.relation,
                authorization_scope: &add_ds.authorization_scope,
                files: &add_ds.right_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let add_policy = build_policy(
            &fix,
            &add_ds.namespace,
            &add_ds.relation,
            &add_ds.authorization_scope,
            &[
                add_left.inventory_digest.clone(),
                add_right.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );
        let add_report = compare_carriers_bytes(
            &add_left.html_executable_reader_bytes,
            CarrierFormat::Html,
            &add_right.html_executable_reader_bytes,
            CarrierFormat::Html,
            &add_policy,
            &opts,
        )
        .expect("compare additive delta");
        assert_eq!(
            add_report.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        let add_delta = add_report
            .facts
            .same_policy_delta
            .as_ref()
            .expect("additive delta");
        match &add_delta.measure_delta {
            ComparisonMeasureDelta::AdditiveSum {
                all_reconciled,
                group_reconciliations,
                ..
            } => {
                assert!(*all_reconciled);
                assert_eq!(
                    group_reconciliations.len(),
                    add_ds.expected_group_deltas.len()
                );
                for gr in group_reconciliations {
                    let exp = add_ds
                        .expected_group_deltas
                        .get(&gr.group_key)
                        .expect("expected group");
                    assert_eq!(gr.before_total, exp.before);
                    assert_eq!(gr.after_total, exp.after);
                    assert_eq!(gr.expected_delta, exp.delta);
                    assert_eq!(gr.sum_of_contributions, exp.delta);
                    assert!(gr.reconciled);
                }
            }
            other => panic!("expected AdditiveSum, got {other:?}"),
        }

        // Same-artifact comparison identifies same_artifact == true and zero delta.
        let same_report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &left.html_executable_reader_bytes,
            CarrierFormat::Html,
            &policy,
            &opts,
        )
        .expect("compare same object");
        let compat = same_report.facts.compatibility.as_ref().expect("compat");
        assert!(compat.same_artifact);
        assert!(compat.same_cut);
        assert!(
            same_report
                .facts
                .same_policy_delta
                .as_ref()
                .expect("delta")
                .is_zero_delta
        );
    }

    /// `ken_z02_contract::boundary` — Unmatched profiles, missing left history, and an
    /// unapproved policy comparison never yield a reconciled result. Neither imported viewer
    /// executes. Valid originals are preserved with separate refusals per unavailable comparison,
    /// and cached-digest false attribution is caught via isolated replay.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn boundary() {
        let fix = load_fixture();
        let e19 = &fix.datasets.e19_evidence_only;

        let left_exact = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let right_exact = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.right_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let right_binary64 = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.right_files,
                numeric_profile: NumericProfile::Binary64FiniteV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let left_missing_history_silver_only = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: false,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let left_missing_history_external = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: true,
                tamper_expected_result_rows: None,
            },
        );
        // Known failure mode: Right carries ev-new in Bronze, but its cached expectedResult
        // claims Left's ev-old output (same cached digest as Left!).
        let right_tampered_cached_digest = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.right_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: Some(&left_exact.output_rows),
            },
        );

        let policy = build_policy(
            &fix,
            &e19.namespace,
            &e19.relation,
            &e19.authorization_scope,
            &[
                left_exact.inventory_digest.clone(),
                right_exact.inventory_digest.clone(),
                right_binary64.inventory_digest.clone(),
                left_missing_history_silver_only.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        // 1. Unmatched numeric profiles (bunny.exact/v1 vs ken.binary64.finite/v1),
        //    both wrapped in executable HTML reader documents -> refused, never reconciled,
        //    both valid originals retained, neither imported viewer executes!
        let unmatched = compare_carriers_bytes(
            &left_exact.html_executable_reader_bytes,
            CarrierFormat::Html,
            &right_binary64.html_executable_reader_bytes,
            CarrierFormat::Html,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("unmatched profile comparison returns structured refusal");
        assert!(!unmatched.facts.viewer_executed);
        assert!(!unmatched.facts.same_policy_reconciled);
        assert!(unmatched.facts.same_policy_delta.is_none());
        assert!(unmatched.facts.cross_policy_delta.is_none());
        assert_eq!(
            unmatched.facts.comparison_status,
            ComparisonStatus::PolicyMappingRequired
        );
        assert_eq!(unmatched.left.status, SideEvaluationStatus::Verified);
        assert_eq!(unmatched.right.status, SideEvaluationStatus::Verified);
        assert_eq!(
            unmatched
                .left
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );
        assert_eq!(
            unmatched
                .right
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );
        assert!(
            unmatched
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "UNMATCHED_NUMERIC_PROFILE"),
            "must report UNMATCHED_NUMERIC_PROFILE: {:?}",
            unmatched.facts.refusals
        );
        assert!(
            unmatched
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "UNAPPROVED_POLICY_COMPARISON"),
            "must report UNAPPROVED_POLICY_COMPARISON: {:?}",
            unmatched.facts.refusals
        );

        // 2. Missing left history (Case A: valid Silver-only left carrier without Bronze
        //    ResolutionHistory) -> BOTH originals remain Verified, comparison refuses with
        //    MISSING_LEFT_HISTORY and never yields a reconciled result!
        let missing_left_hist = compare_carriers_bytes(
            &left_missing_history_silver_only.html_executable_reader_bytes,
            CarrierFormat::Html,
            &right_exact.html_executable_reader_bytes,
            CarrierFormat::Html,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("missing left history returns structured refusal");
        assert!(!missing_left_hist.facts.viewer_executed);
        assert!(!missing_left_hist.facts.same_policy_reconciled);
        assert!(missing_left_hist.facts.same_policy_delta.is_none());
        assert_eq!(
            missing_left_hist.facts.comparison_status,
            ComparisonStatus::RequiresEvidence
        );
        assert_eq!(
            missing_left_hist.left.status,
            SideEvaluationStatus::Verified,
            "valid Silver-only left original must NOT be discarded"
        );
        assert!(!missing_left_hist.left.has_verified_resolution_history);
        assert_eq!(
            missing_left_hist.right.status,
            SideEvaluationStatus::Verified,
            "valid complete-history right original must NOT be discarded"
        );
        assert!(missing_left_hist.right.has_verified_resolution_history);
        assert!(
            missing_left_hist
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "MISSING_LEFT_HISTORY" && r.side == Some(ComparisonSide::Left)),
            "expected MISSING_LEFT_HISTORY refusal: {:?}",
            missing_left_hist.facts.refusals
        );

        // 2b. Missing left history (Case B: offline-incomplete left carrier with external
        //     missing dependency) -> left fails verification, right stays Verified, comparison
        //     refuses without discarding valid right original!
        let missing_left_ext = compare_carriers_bytes(
            &left_missing_history_external.html_static_bytes,
            CarrierFormat::Html,
            &right_exact.html_executable_reader_bytes,
            CarrierFormat::Html,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("offline-incomplete left returns structured refusal");
        assert!(!missing_left_ext.facts.viewer_executed);
        assert!(!missing_left_ext.facts.same_policy_reconciled);
        assert!(missing_left_ext.facts.same_policy_delta.is_none());
        assert_eq!(missing_left_ext.left.status, SideEvaluationStatus::Failed);
        assert_eq!(
            missing_left_ext.right.status,
            SideEvaluationStatus::Verified,
            "valid right original must survive an unavailable left carrier"
        );
        assert!(
            missing_left_ext
                .facts
                .refusals
                .iter()
                .any(|r| r.side == Some(ComparisonSide::Left))
        );

        // 2c. Both sides missing history -> TWO separate refusals emitted (Left and Right),
        //     neither valid original discarded!
        let both_missing_hist = compare_carriers_bytes(
            &left_missing_history_silver_only.ken_bytes,
            CarrierFormat::Ken,
            &left_missing_history_silver_only.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("both missing history returns separate refusals");
        assert!(!both_missing_hist.facts.same_policy_reconciled);
        assert!(
            both_missing_hist
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "MISSING_LEFT_HISTORY")
        );
        assert!(
            both_missing_hist
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "MISSING_RIGHT_HISTORY")
        );

        // 3. Unapproved policy comparison mapping (`approved: false`) -> refused, never reconciled!
        let unapproved_mapping = PolicyComparisonMapping {
            version: POLICY_MAPPING_VERSION.to_owned(),
            mapping_id: "map-unapproved-01".to_owned(),
            approved: false,
            rationale: "pending review".to_owned(),
            expected_left_numeric_profile_id: Some(EXACT_PROFILE_ID.to_owned()),
            expected_right_numeric_profile_id: Some(KEN_BINARY64_PROFILE_ID.to_owned()),
            allow_query_ir_change: true,
            allow_catalog_change: true,
            allow_numeric_profile_change: true,
            allow_execution_profile_change: false,
            allow_scope_change: false,
        };
        let unapproved_res = compare_carriers_bytes(
            &left_exact.html_executable_reader_bytes,
            CarrierFormat::Html,
            &right_binary64.html_executable_reader_bytes,
            CarrierFormat::Html,
            &policy,
            &ComparisonOptions {
                policy_mapping: Some(unapproved_mapping),
                ..ComparisonOptions::default()
            },
        )
        .expect("unapproved policy mapping refused");
        assert!(!unapproved_res.facts.same_policy_reconciled);
        assert!(unapproved_res.facts.same_policy_delta.is_none());
        assert!(unapproved_res.facts.cross_policy_delta.is_none());
        assert_eq!(
            unapproved_res.facts.comparison_status,
            ComparisonStatus::PolicyMappingRequired
        );
        assert!(
            unapproved_res
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "UNAPPROVED_POLICY_COMPARISON")
        );

        // 3b. Explicitly approved mapping with mismatched expected profile -> refused!
        let wrong_target_mapping = PolicyComparisonMapping {
            version: POLICY_MAPPING_VERSION.to_owned(),
            mapping_id: "map-wrong-target-02".to_owned(),
            approved: true,
            rationale: "wrong left profile declared".to_owned(),
            expected_left_numeric_profile_id: Some(KEN_BINARY64_PROFILE_ID.to_owned()),
            expected_right_numeric_profile_id: Some(KEN_BINARY64_PROFILE_ID.to_owned()),
            allow_query_ir_change: true,
            allow_catalog_change: true,
            allow_numeric_profile_change: true,
            allow_execution_profile_change: false,
            allow_scope_change: false,
        };
        let wrong_target_res = compare_carriers_bytes(
            &left_exact.ken_bytes,
            CarrierFormat::Ken,
            &right_binary64.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions {
                policy_mapping: Some(wrong_target_mapping),
                ..ComparisonOptions::default()
            },
        )
        .expect("mismatched mapping refused");
        assert!(!wrong_target_res.facts.same_policy_reconciled);
        assert!(wrong_target_res.facts.cross_policy_delta.is_none());
        assert!(
            wrong_target_res
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "POLICY_MAPPING_MISMATCH")
        );

        // 3c. Explicitly approved, matching policy mapping -> produces separate cross-policy
        //     comparison retaining BOTH separate policy identities (NOT same_policy_reconciled!).
        let approved_mapping = PolicyComparisonMapping {
            version: POLICY_MAPPING_VERSION.to_owned(),
            mapping_id: "map-exact-to-binary64-v1".to_owned(),
            approved: true,
            rationale: "Explicitly mapped exact-to-binary64 profile comparison".to_owned(),
            expected_left_numeric_profile_id: Some(EXACT_PROFILE_ID.to_owned()),
            expected_right_numeric_profile_id: Some(KEN_BINARY64_PROFILE_ID.to_owned()),
            allow_query_ir_change: true,
            allow_catalog_change: true,
            allow_numeric_profile_change: true,
            allow_execution_profile_change: false,
            allow_scope_change: false,
        };
        let mapped_res = compare_carriers_bytes(
            &left_exact.html_executable_reader_bytes,
            CarrierFormat::Html,
            &right_binary64.html_executable_reader_bytes,
            CarrierFormat::Html,
            &policy,
            &ComparisonOptions {
                policy_mapping: Some(approved_mapping),
                ..ComparisonOptions::default()
            },
        )
        .expect("approved policy mapping succeeds as CrossPolicyMapped");
        assert!(!mapped_res.facts.viewer_executed);
        assert_eq!(
            mapped_res.facts.comparison_status,
            ComparisonStatus::CrossPolicyMapped
        );
        assert!(
            !mapped_res.facts.same_policy_reconciled,
            "cross-policy comparison must remain distinct from same-policy reconciliation"
        );
        assert!(mapped_res.facts.same_policy_delta.is_none());
        let cp = mapped_res
            .facts
            .cross_policy_delta
            .as_ref()
            .expect("cross-policy view");
        assert_eq!(cp.mapping_id, "map-exact-to-binary64-v1");
        assert_eq!(cp.left_policy_identity.numeric_profile_id, EXACT_PROFILE_ID);
        assert_eq!(
            cp.right_policy_identity.numeric_profile_id,
            KEN_BINARY64_PROFILE_ID
        );
        assert!(cp.has_numeric_profile_change);

        // 4. Known failure mode: comparing only cached digests misses false attribution.
        //    Right has tampered expectedResult claiming Left's cached output digest ->
        //    isolated replay catches the mismatch and refuses without discarding Left!
        let cached_tamper = compare_carriers_bytes(
            &left_exact.ken_bytes,
            CarrierFormat::Ken,
            &right_tampered_cached_digest.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("tampered right caught by isolated replay");
        assert!(!cached_tamper.facts.same_policy_reconciled);
        assert!(cached_tamper.facts.same_policy_delta.is_none());
        assert_eq!(cached_tamper.left.status, SideEvaluationStatus::Verified);
        assert_eq!(cached_tamper.right.status, SideEvaluationStatus::Failed);
        assert_eq!(
            cached_tamper
                .right
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );
        assert!(
            cached_tamper
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "RIGHT_VERIFICATION_FAILED")
        );

        // 5. RedactedGeneric disclosure policy redacts internal refusal details while
        //    preserving safe machine-readable refusal codes and valid originals.
        let redacted_policy = build_policy(
            &fix,
            &e19.namespace,
            &e19.relation,
            &e19.authorization_scope,
            &[
                left_missing_history_silver_only.inventory_digest.clone(),
                right_exact.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::RedactedGeneric,
        );
        let redacted_res = compare_carriers_bytes(
            &left_missing_history_silver_only.ken_bytes,
            CarrierFormat::Ken,
            &right_exact.ken_bytes,
            CarrierFormat::Ken,
            &redacted_policy,
            &ComparisonOptions::default(),
        )
        .expect("redacted missing history");
        assert!(!redacted_res.facts.same_policy_reconciled);
        assert!(
            redacted_res
                .facts
                .refusals
                .iter()
                .all(|r| r.detail == REDACTED_FAILURE_DETAIL),
            "RedactedGeneric must redact refusal detail strings: {:?}",
            redacted_res.facts.refusals
        );

        // 6. Hostile / malformed HTML on left side (corrupt payload + script tag) fails
        //    extraction cleanly without executing scripts AND preserves the valid right original!
        let hostile_html = format!(
            "<!DOCTYPE html><html><head><script>throw new Error({:?});</script></head><body>corrupt</body></html>",
            fix.hostile_viewer_sentinel
        );
        let hostile_res = compare_carriers_bytes(
            hostile_html.as_bytes(),
            CarrierFormat::Html,
            &right_exact.html_executable_reader_bytes,
            CarrierFormat::Html,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("hostile html left returns structured refusal");
        assert!(!hostile_res.facts.viewer_executed);
        assert!(!hostile_res.facts.same_policy_reconciled);
        assert_eq!(hostile_res.left.status, SideEvaluationStatus::Failed);
        assert_eq!(hostile_res.right.status, SideEvaluationStatus::Verified);
        assert!(
            hostile_res
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "LEFT_CARRIER_EXTRACTION_FAILED")
        );
    }

    /// Fuzz & stress test: swaps carriers, permutes attachment/entry order inside both
    /// carriers, and drops dependencies while counting evaluator input-role reads.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn fuzz_and_stress_swap_carriers_attachment_order_and_missing_deps() {
        let fix = load_fixture();
        let add_ds = &fix.datasets.additive_numeric_delta;
        let e19 = &fix.datasets.e19_evidence_only;

        let e19_left = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let e19_right = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.right_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let e19_silver_only = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: false,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let e19_policy = build_policy(
            &fix,
            &e19.namespace,
            &e19.relation,
            &e19.authorization_scope,
            &[
                e19_left.inventory_digest.clone(),
                e19_right.inventory_digest.clone(),
                e19_silver_only.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        // Baseline reference report for E19.
        let baseline_e19 = compare_carriers_bytes(
            &e19_left.ken_bytes,
            CarrierFormat::Ken,
            &e19_right.ken_bytes,
            CarrierFormat::Ken,
            &e19_policy,
            &ComparisonOptions::default(),
        )
        .expect("baseline e19");
        let expected_left_reads = baseline_e19
            .left
            .evaluator_access_trace
            .reads_by_role
            .clone();
        let expected_right_reads = baseline_e19
            .right
            .evaluator_access_trace
            .reads_by_role
            .clone();

        // Seeded entry/attachment order permutations across 12 iterations.
        let seed = 0x5A02_C0DE_1300_0001u64;
        let mut rng = SeededRng::new(seed);
        for iter in 0..12 {
            let mut left_perm = e19_left.entries.clone();
            let mut right_perm = e19_right.entries.clone();
            for i in (1..left_perm.len()).rev() {
                let j = rng.next_usize(i + 1);
                left_perm.swap(i, j);
            }
            for i in (1..right_perm.len()).rev() {
                let j = rng.next_usize(i + 1);
                right_perm.swap(i, j);
            }
            let lb = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                left_perm,
                BundleLimitsV2::default(),
            )
            .expect("perm left bundle");
            let rb = export_bundle_v2(
                BundleKindV2::Baseline,
                None,
                right_perm,
                BundleLimitsV2::default(),
            )
            .expect("perm right bundle");
            let lbytes = encode_carrier_v2(&lb, BundleLimitsV2::default()).expect("lbytes");
            let rbytes = encode_carrier_v2(&rb, BundleLimitsV2::default()).expect("rbytes");

            let rep = compare_carriers_bytes(
                &lbytes,
                CarrierFormat::Ken,
                &rbytes,
                CarrierFormat::Ken,
                &e19_policy,
                &ComparisonOptions::default(),
            )
            .expect("permuted compare");
            assert_eq!(
                rep.facts, baseline_e19.facts,
                "seed={seed:#x} iter={iter}: attachment permutation must preserve ComparisonFacts"
            );
            assert_eq!(
                rep.left.evaluator_access_trace.reads_by_role, expected_left_reads,
                "seed={seed:#x} iter={iter}: left input-role counts must remain invariant"
            );
            assert_eq!(
                rep.right.evaluator_access_trace.reads_by_role, expected_right_reads,
                "seed={seed:#x} iter={iter}: right input-role counts must remain invariant"
            );
            assert_eq!(
                rep.left.evaluator_access_trace.expected_output_read_count,
                0
            );
            assert_eq!(
                rep.right.evaluator_access_trace.expected_output_read_count,
                0
            );
        }

        // Swap carriers (Left <-> Right) on E19, additive numeric delta, and missing history.
        let swapped_e19 = compare_carriers_bytes(
            &e19_right.ken_bytes,
            CarrierFormat::Ken,
            &e19_left.ken_bytes,
            CarrierFormat::Ken,
            &e19_policy,
            &ComparisonOptions::default(),
        )
        .expect("swapped e19");
        assert_eq!(
            swapped_e19.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        let sw_delta = swapped_e19
            .facts
            .same_policy_delta
            .as_ref()
            .expect("swapped delta");
        assert_eq!(sw_delta.transitions.len(), 1);
        assert_eq!(sw_delta.transitions[0].kind, "changed_evidence_only");
        assert!(
            sw_delta.transitions[0]
                .before_evidence
                .iter()
                .any(|e| e.starts_with(&e19.expected_after_evidence_token))
        );
        assert!(
            sw_delta.transitions[0]
                .after_evidence
                .iter()
                .any(|e| e.starts_with(&e19.expected_before_evidence_token))
        );

        // Swap missing-history side: (silver_only, complete) vs (complete, silver_only).
        let miss_left = compare_carriers_bytes(
            &e19_silver_only.ken_bytes,
            CarrierFormat::Ken,
            &e19_right.ken_bytes,
            CarrierFormat::Ken,
            &e19_policy,
            &ComparisonOptions::default(),
        )
        .expect("miss left");
        let miss_right = compare_carriers_bytes(
            &e19_right.ken_bytes,
            CarrierFormat::Ken,
            &e19_silver_only.ken_bytes,
            CarrierFormat::Ken,
            &e19_policy,
            &ComparisonOptions::default(),
        )
        .expect("miss right");
        assert!(
            miss_left
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "MISSING_LEFT_HISTORY")
        );
        assert!(
            miss_right
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "MISSING_RIGHT_HISTORY")
        );
        assert_eq!(
            miss_left
                .left
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );
        assert_eq!(
            miss_right
                .right
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );

        // Swap additive numeric delta: verify exact sign negation across every group!
        let add_left = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &add_ds.namespace,
                relation: &add_ds.relation,
                authorization_scope: &add_ds.authorization_scope,
                files: &add_ds.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let add_right = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &add_ds.namespace,
                relation: &add_ds.relation,
                authorization_scope: &add_ds.authorization_scope,
                files: &add_ds.right_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let add_policy = build_policy(
            &fix,
            &add_ds.namespace,
            &add_ds.relation,
            &add_ds.authorization_scope,
            &[
                add_left.inventory_digest.clone(),
                add_right.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );
        let fwd = compare_carriers_bytes(
            &add_left.ken_bytes,
            CarrierFormat::Ken,
            &add_right.ken_bytes,
            CarrierFormat::Ken,
            &add_policy,
            &ComparisonOptions::default(),
        )
        .expect("fwd additive");
        let rev = compare_carriers_bytes(
            &add_right.ken_bytes,
            CarrierFormat::Ken,
            &add_left.ken_bytes,
            CarrierFormat::Ken,
            &add_policy,
            &ComparisonOptions::default(),
        )
        .expect("rev additive");
        let (
            ComparisonMeasureDelta::AdditiveSum {
                group_reconciliations: fwd_groups,
                ..
            },
            ComparisonMeasureDelta::AdditiveSum {
                group_reconciliations: rev_groups,
                ..
            },
        ) = (
            &fwd.facts
                .same_policy_delta
                .as_ref()
                .expect("fwd")
                .measure_delta,
            &rev.facts
                .same_policy_delta
                .as_ref()
                .expect("rev")
                .measure_delta,
        )
        else {
            panic!("expected AdditiveSum on both directions");
        };
        assert_eq!(fwd_groups.len(), rev_groups.len());
        for (fg, rg) in fwd_groups.iter().zip(rev_groups.iter()) {
            assert_eq!(fg.group_key, rg.group_key);
            let f_num: i64 = fg.expected_delta.parse().expect("i64");
            let r_num: i64 = rg.expected_delta.parse().expect("i64");
            assert_eq!(
                f_num, -r_num,
                "swapped delta must negate exactly for {}",
                fg.group_key
            );
        }
    }

    /// CLI end-to-end verification of `ken compare` for `--help`, golden E19,
    /// unmatched profiles, missing left history, unapproved mapping, and approved mapping.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cli_compare_golden_boundary_and_help() {
        let fix = load_fixture();
        let e19 = &fix.datasets.e19_evidence_only;
        let dir = scratch_dir("cli");

        let left_exact = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let right_exact = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.right_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let right_binary64 = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.right_files,
                numeric_profile: NumericProfile::Binary64FiniteV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );
        let left_silver_only = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &e19.namespace,
                relation: &e19.relation,
                authorization_scope: &e19.authorization_scope,
                files: &e19.left_files,
                numeric_profile: NumericProfile::ExactV1,
                include_bronze_history_coverage: false,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );

        let policy = build_policy(
            &fix,
            &e19.namespace,
            &e19.relation,
            &e19.authorization_scope,
            &[
                left_exact.inventory_digest.clone(),
                right_exact.inventory_digest.clone(),
                right_binary64.inventory_digest.clone(),
                left_silver_only.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        let left_html = dir.join("left_e19.html");
        let right_html = dir.join("right_e19.html");
        let right_b64_html = dir.join("right_b64.html");
        let left_silver_ken = dir.join("left_silver_only.ken");
        let policy_path = dir.join("policy.json");
        let mapping_path = dir.join("mapping.json");

        fs::write(&left_html, &left_exact.html_executable_reader_bytes).expect("write left");
        fs::write(&right_html, &right_exact.html_executable_reader_bytes).expect("write right");
        fs::write(
            &right_b64_html,
            &right_binary64.html_executable_reader_bytes,
        )
        .expect("write right b64");
        fs::write(&left_silver_ken, &left_silver_only.ken_bytes).expect("write silver");
        write_policy_json(&policy, &policy_path);

        let approved_mapping = PolicyComparisonMapping {
            version: POLICY_MAPPING_VERSION.to_owned(),
            mapping_id: "cli-map-exact-b64".to_owned(),
            approved: true,
            rationale: "explicitly approved CLI policy mapping".to_owned(),
            expected_left_numeric_profile_id: Some(EXACT_PROFILE_ID.to_owned()),
            expected_right_numeric_profile_id: Some(KEN_BINARY64_PROFILE_ID.to_owned()),
            allow_query_ir_change: true,
            allow_catalog_change: true,
            allow_numeric_profile_change: true,
            allow_execution_profile_change: false,
            allow_scope_change: false,
        };
        fs::write(
            &mapping_path,
            canonicalize_value_jcs(&serde_json::to_value(&approved_mapping).expect("val"))
                .expect("jcs"),
        )
        .expect("write mapping");

        // Also test library path-based entrypoints.
        let path_rep = compare_carriers_path(
            &left_html,
            CarrierFormat::Auto,
            &right_html,
            CarrierFormat::Auto,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("compare_carriers_path");
        assert_eq!(
            path_rep.facts.comparison_status,
            ComparisonStatus::Reconciled
        );

        let drop_rep = compare_dropped_carriers(
            CarrierDropInput::Path {
                path: &left_html,
                format: CarrierFormat::Html,
            },
            CarrierDropInput::Bytes {
                bytes: &right_exact.ken_bytes,
                format: CarrierFormat::Ken,
            },
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("compare_dropped_carriers");
        assert_eq!(drop_rep.facts, path_rep.facts);

        let bin = env!("CARGO_BIN_EXE_ken");

        // 1. `ken compare --help`
        let help_out = Command::new(bin)
            .args(["compare", "--help"])
            .output()
            .expect("run help");
        assert!(help_out.status.success());
        let help_json: JsonValue =
            serde_json::from_slice(&help_out.stdout).expect("parse help json");
        assert_eq!(help_json["command"], "compare");
        assert_eq!(help_json["reportVersion"], COMPARISON_REPORT_VERSION);

        // 2. Golden E19 via CLI (both executable HTML readers!)
        let golden_out = Command::new(bin)
            .args([
                "compare",
                "--left",
                left_html.to_str().expect("str"),
                "--right",
                right_html.to_str().expect("str"),
                "--policy",
                policy_path.to_str().expect("str"),
            ])
            .output()
            .expect("run golden");
        assert!(
            golden_out.status.success(),
            "golden compare failed: stderr={}",
            String::from_utf8_lossy(&golden_out.stderr)
        );
        let golden_json: JsonValue =
            serde_json::from_slice(&golden_out.stdout).expect("parse golden json");
        assert_eq!(golden_json["facts"]["comparisonStatus"], "reconciled");
        assert_eq!(golden_json["facts"]["viewerExecuted"], false);
        assert_eq!(
            golden_json["facts"]["samePolicyDelta"]["measureDelta"]["contributions"][0]["kind"],
            "evidence_only"
        );
        assert_eq!(
            golden_json["facts"]["samePolicyDelta"]["measureDelta"]["contributions"][0]["delta"],
            "0"
        );

        // 3. Missing left history via CLI -> exits non-zero, still prints structured JSON preserving originals.
        let miss_out = Command::new(bin)
            .args([
                "compare",
                "--left",
                left_silver_ken.to_str().expect("str"),
                "--right",
                right_html.to_str().expect("str"),
                "--policy",
                policy_path.to_str().expect("str"),
            ])
            .output()
            .expect("run missing left history");
        assert!(!miss_out.status.success());
        let miss_json: JsonValue =
            serde_json::from_slice(&miss_out.stdout).expect("parse miss json");
        assert_eq!(miss_json["facts"]["comparisonStatus"], "requires_evidence");
        assert_eq!(miss_json["left"]["status"], "verified");
        assert_eq!(miss_json["right"]["status"], "verified");

        // 4. Approved explicit policy mapping via CLI -> exits 0 with cross_policy_mapped.
        let map_out = Command::new(bin)
            .args([
                "compare",
                "--left",
                left_html.to_str().expect("str"),
                "--right",
                right_b64_html.to_str().expect("str"),
                "--policy",
                policy_path.to_str().expect("str"),
                "--policy-mapping",
                mapping_path.to_str().expect("str"),
            ])
            .output()
            .expect("run mapped");
        assert!(
            map_out.status.success(),
            "mapped compare failed: stderr={}",
            String::from_utf8_lossy(&map_out.stderr)
        );
        let map_json: JsonValue = serde_json::from_slice(&map_out.stdout).expect("parse map json");
        assert_eq!(map_json["facts"]["comparisonStatus"], "cross_policy_mapped");
        assert_eq!(map_json["facts"]["samePolicyReconciled"], false);
        assert_eq!(
            map_json["facts"]["crossPolicyDelta"]["leftPolicyIdentity"]["numericProfileId"],
            EXACT_PROFILE_ID
        );
        assert_eq!(
            map_json["facts"]["crossPolicyDelta"]["rightPolicyIdentity"]["numericProfileId"],
            KEN_BINARY64_PROFILE_ID
        );
    }
}
