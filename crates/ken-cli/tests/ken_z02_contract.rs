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
        ParentRefV2, encode_carrier_v2, encode_manifest_v2_jcs, export_bundle_v2,
        render_html_carrier_v2, render_offline_html_reader_v2,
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
        CODE_DECOMPOSITION_UNSUPPORTED, ContributionKind, ContributionReason,
        RESOLUTION_PROFILE_DOMAIN, TransitionKind, attribute_executed_branch,
        canonical_branch_delta_jcs, canonical_branch_lineage_jcs, canonical_branch_receipt_jcs,
        canonical_resolution_profile_digest_hex, explain_silver_delta, reconcile_additive_sum,
    };
    use ken_exec::{
        BranchCutProvider, BranchExecutionOutcome, BranchRelationSchema, DerivationReceipt,
        ExecContext, ExecutionMetadata, ParleyBranchRequest, Row, Value, decode_silver_rows,
        emit_derivation_receipt, execute_with_budget, orchestrate_parley_scenario_branch,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, CaptureInput, CutFileSource, OverlayBinding,
        PARLEY_PROVIDER_KIND, ScenarioResolutionBudget, build_source_history_inventory_from_cut,
        capture_manifest, compute_assertion_overlay_digest, pin_authoritative_inventory,
        resolve_verified_cut, scan_verified_cut, serialize_assertion_overlay_jcs,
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
        build_catalog_pair_with_nullability(relation, numeric_profile, false)
    }

    #[allow(clippy::too_many_lines)]
    fn build_catalog_pair_with_nullability(
        relation: &str,
        numeric_profile: NumericProfile,
        nullable_value: bool,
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
                                nullable: nullable_value,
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
        build_carrier_with_ir(fix, spec, None, false)
    }

    #[allow(clippy::too_many_lines)]
    fn build_carrier_with_ir(
        fix: &Z02Fixture,
        spec: BuildCarrierSpec<'_>,
        custom_ir: Option<QueryIr>,
        nullable_value: bool,
    ) -> BuiltCarrier {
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
            build_catalog_pair_with_nullability(
                spec.relation,
                spec.numeric_profile,
                nullable_value,
            );
        let ir =
            custom_ir.unwrap_or_else(|| build_grouped_sum_ir(spec.relation, spec.numeric_profile));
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
        assert_eq!(
            fp.observed_values_equal,
            report_html_html.left.replayed_result_digest
                == report_html_html.right.replayed_result_digest,
            "observed_values_equal must reflect active replayed result digest equality"
        );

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
                .two_sided_footprint
                .as_ref()
                .expect("fp")
                .observed_values_equal,
            "same-artifact comparison must report observed_values_equal == true"
        );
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

    fn build_single_agg_ir(
        relation: &str,
        grouped: bool,
        op: AggregateOp,
        measure_alias: &str,
        measure_expr: Option<Expr>,
        measure_ty: SemanticType,
        limit: Option<u64>,
    ) -> QueryIr {
        let scan = QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: relation.to_owned(),
                schema_digest: None,
            },
        };
        let keys = if grouped {
            vec![GroupKey {
                alias: "group".to_owned(),
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
            }]
        } else {
            vec![]
        };
        let group_node = QueryNode::Group {
            input: Box::new(scan),
            keys,
            measures: vec![Measure {
                alias: measure_alias.to_owned(),
                op,
                expr: measure_expr,
                semantic_type: measure_ty,
            }],
        };
        let mut proj_fields = Vec::new();
        if grouped {
            proj_fields.push(ProjectedField {
                alias: "group".to_owned(),
                expr: Expr::Field {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::String,
                },
                semantic_type: SemanticType::String,
            });
        }
        proj_fields.push(ProjectedField {
            alias: measure_alias.to_owned(),
            expr: Expr::AggregateRef {
                alias: measure_alias.to_owned(),
                agg: op,
                semantic_type: measure_ty,
            },
            semantic_type: measure_ty,
        });
        let projected = QueryNode::Project {
            input: Box::new(group_node),
            fields: proj_fields,
        };
        let ordered = if grouped {
            QueryNode::Sort {
                input: Box::new(projected),
                keys: vec![SortKey {
                    expr: Expr::Field {
                        field_id: "group".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    direction: SortDirection::Asc,
                    nulls: NullsOrder::Last,
                }],
            }
        } else {
            projected
        };
        let root = match limit {
            Some(count) => QueryNode::Limit {
                input: Box::new(ordered),
                count,
            },
            None => ordered,
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root,
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        }
    }

    fn assert_unsupported_decomposition_preserves_originals(
        report: &ken_cli::compare::ComparisonReport,
        expected_measure: &str,
    ) -> String {
        assert_eq!(
            report.facts.comparison_status,
            ComparisonStatus::UnsupportedDecomposition,
            "expected UnsupportedDecomposition, got {:?}",
            report.facts.comparison_status
        );
        assert!(!report.facts.same_policy_reconciled);
        assert_eq!(
            report.left.status,
            SideEvaluationStatus::Verified,
            "left failed: {:?}",
            report.left.verification_report
        );
        assert_eq!(
            report.right.status,
            SideEvaluationStatus::Verified,
            "right failed: {:?}",
            report.right.verification_report
        );
        assert!(report.left.replayed_result_digest.is_some());
        assert!(report.right.replayed_result_digest.is_some());
        assert_eq!(
            report
                .left
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );
        assert_eq!(
            report
                .right
                .evaluator_access_trace
                .expected_output_read_count,
            0
        );
        let delta = report
            .facts
            .same_policy_delta
            .as_ref()
            .expect("same_policy_delta present on UnsupportedDecomposition");
        assert!(!delta.reconciled);
        match &delta.measure_delta {
            ComparisonMeasureDelta::UnsupportedDecomposition {
                code,
                measure,
                reason,
            } => {
                assert_eq!(code, CODE_DECOMPOSITION_UNSUPPORTED);
                assert_eq!(measure, expected_measure);
                reason.clone()
            }
            other => panic!("expected UnsupportedDecomposition, got {other:?}"),
        }
    }

    #[derive(Clone, Copy)]
    struct RetractedBranchSpec<'a> {
        namespace: &'a str,
        relation: &'a str,
        authorization_scope: &'a str,
        files: &'a [FixtureFile],
        retract_fact_id: &'a str,
        retract_run: &'a str,
        retract_seq: u64,
    }

    fn build_exact_pair_with_ir(
        fix: &Z02Fixture,
        spec: BuildCarrierSpec<'_>,
        right_files: &[FixtureFile],
        ir: &QueryIr,
        nullable_value: bool,
    ) -> (BuiltCarrier, BuiltCarrier) {
        let left = build_carrier_with_ir(fix, spec, Some(ir.clone()), nullable_value);
        let right = build_carrier_with_ir(
            fix,
            BuildCarrierSpec {
                files: right_files,
                ..spec
            },
            Some(ir.clone()),
            nullable_value,
        );
        (left, right)
    }

    /// Builds a paired observed baseline `.ken` carrier and a verified counterfactual
    /// `BundleKindV2::Branch` `.ken` carrier retracting `(fact_id, run, seq)` so the branch
    /// output total differs from its parent baseline while sharing the same `baseline_receipt`.
    fn build_baseline_and_retracted_branch_carriers(
        fix: &Z02Fixture,
        spec: RetractedBranchSpec<'_>,
    ) -> (Vec<u8>, Vec<u8>, String) {
        build_baseline_and_retracted_branch_carriers_with_scenario(fix, spec, None)
    }

    #[allow(clippy::too_many_lines)]
    fn build_baseline_and_retracted_branch_carriers_with_scenario(
        fix: &Z02Fixture,
        spec: RetractedBranchSpec<'_>,
        scenario_id_override: Option<&str>,
    ) -> (Vec<u8>, Vec<u8>, String) {
        let RetractedBranchSpec {
            namespace,
            relation,
            authorization_scope,
            files,
            retract_fact_id,
            retract_run,
            retract_seq,
        } = spec;
        let mut fs_mem = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut capture_inputs = Vec::new();
        let mut file_blobs: Vec<(String, Vec<u8>)> = Vec::new();
        for f in files {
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

        let cut_manifest = capture_manifest(&fs_mem, namespace, &capture_inputs).expect("capture");
        let inventory =
            pin_authoritative_inventory(&fs_mem, namespace, &fix.authority_id, &capture_inputs)
                .expect("pin inventory");
        let scanned = scan_verified_cut(&fs_mem, "/src", &cut_manifest).expect("scan");
        let resolved = resolve_verified_cut(&fs_mem, "/src", &cut_manifest).expect("resolve");
        let source_history = build_source_history_inventory_from_cut(
            &fs_mem,
            "/src",
            &inventory,
            &cut_manifest,
            relation,
        )
        .expect("source history");

        let (base_cat, ev_cat, base_cat_digest, ev_cat_digest) =
            build_catalog_pair(relation, NumericProfile::ExactV1);
        let ir = build_grouped_sum_ir(relation, NumericProfile::ExactV1);
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let num_prof_digest = profile_digest_hex(NumericProfile::ExactV1).expect("profile digest");
        let res_profile_digest = canonical_resolution_profile_digest_hex(&fix.resolver_version)
            .expect("resolution profile digest");

        let scope_binding = ScopeBinding::new(&fix.audience, authorization_scope).expect("scope");
        let exec_ctx = ExecContext::with_scopes([relation]);
        let schema = build_schema(relation, NumericProfile::ExactV1);
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let silver_rows =
            decode_silver_rows(&resolved.rows, &schema, &mut tracker, &exec_ctx).expect("silver");

        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: scanned.cut_id.clone(),
            catalog_digest: base_cat_digest.clone(),
            obligations: Vec::new(),
        };
        let provider =
            BranchCutProvider::for_baseline(&scanned.cut_id, relation, silver_rows.clone());
        let baseline_rows =
            execute_with_budget(&plan, &ir, &provider, &exec_ctx, ExactBudget::default())
                .expect("execute baseline");
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &exec_ctx,
            &baseline_rows,
            ExecutionMetadata {
                invocation_id: "z02-branch-builder".to_owned(),
                physical_plan_id: "ken-exec/z02-fixture/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("baseline receipt");

        let (trust_snap, trust_digest) = build_trust_snapshot(fix, namespace, relation);
        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: namespace.to_owned(),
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
            CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, namespace, &scanned.cut_id)
                .expect("store");
        let seg_rows = silver_rows_to_segment_rows(&silver_rows);
        let (silver_digest, silver_byte_len) = seg_store
            .register_segment_rows("seg-silver-all", seg_rows.clone())
            .expect("reg silver");
        let bronze_digest = source_history
            .canonical_digest_hex()
            .expect("bronze digest");
        seg_store
            .register_verified_segment("seg-bronze-history", &bronze_digest, seg_rows)
            .expect("reg bronze");

        let unrestricted = PopulationDomain {
            equalities: vec![],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: true,
        };
        let segments = vec![
            SegmentDescriptor {
                segment_id: "seg-silver-all".to_owned(),
                layer: Layer::Silver,
                relation: relation.to_owned(),
                completeness_kind: CompletenessKind::CompleteRelation,
                domain: unrestricted.clone(),
                grain: vec!["fact_id".to_owned()],
                fields: schema.fields.clone(),
                temporal_axis: None,
                content_ref: ContentRef::Local {
                    content_digest: silver_digest.clone(),
                    byte_length: silver_byte_len,
                },
            },
            SegmentDescriptor {
                segment_id: "seg-bronze-history".to_owned(),
                layer: Layer::Bronze,
                relation: relation.to_owned(),
                completeness_kind: CompletenessKind::ResolutionHistory,
                domain: unrestricted.clone(),
                grain: vec!["fact_id".to_owned()],
                fields: schema.fields.clone(),
                temporal_axis: None,
                content_ref: ContentRef::Local {
                    content_digest: bronze_digest.clone(),
                    byte_length: silver_byte_len,
                },
            },
        ];

        let mut verifier = OfflineTrustVerifier::new();
        verifier
            .register_key(
                &fix.pinned_key.key_id,
                &fix.pinned_key.algorithm,
                &fix.pinned_key.secret_hex,
            )
            .expect("reg key");

        let make_claim = |claim_id: &str,
                          seg_id: &str,
                          layer: Layer,
                          claim_kind: CompletenessKind,
                          content_digest: &str| {
            let mut w = CoverageWitness {
                format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                witness_id: format!("wit-{claim_id}"),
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
            let wd = witness_digest_hex(&w).expect("wd");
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
            (claim, wire, ClaimVerificationInput { witness: w, proof })
        };

        let (sc, sw, si) = make_claim(
            "claim-silver",
            "seg-silver-all",
            Layer::Silver,
            CompletenessKind::CompleteRelation,
            &silver_digest,
        );
        let (bc, bw, bi) = make_claim(
            "claim-bronze",
            "seg-bronze-history",
            Layer::Bronze,
            CompletenessKind::ResolutionHistory,
            &bronze_digest,
        );
        let claim_inputs = BTreeMap::from([
            ("claim-silver".to_owned(), si),
            ("claim-bronze".to_owned(), bi),
        ]);
        let mut cov_manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments,
            coverage_claims: vec![sc, bc],
            issuer_id: fix.issuer_id.clone(),
            verifier_profile_id: fix.verifier_profile_id.clone(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        let md = manifest_digest_hex(&cov_manifest).expect("manifest digest");
        cov_manifest.manifest_digest = Some(md);

        let jcs = |v: &JsonValue| canonicalize_value_jcs(v).expect("jcs");
        let emb = |role: BundleRoleV2, path: &str, bytes: Vec<u8>| BundleEntryInputV2::Embedded {
            role,
            path: path.to_owned(),
            bytes,
        };

        let cut_entry = PinnedParleyCutEntry {
            format: PINNED_PARLEY_CUT_FORMAT.to_owned(),
            inventory: inventory.clone(),
            manifest: cut_manifest.clone(),
        };
        let proofs_entry = CoverageClaimProofsEntry {
            format: COVERAGE_CLAIM_PROOFS_FORMAT.to_owned(),
            claims: vec![sw, bw],
        };
        let num_entry = NumericProfileEntry {
            profile: ir.numeric_profile.clone(),
            profile_digest: Some(num_prof_digest),
        };
        let exec_entry = ExecutionProfileEntry {
            profile: ir.execution_profile.clone(),
        };
        let res_entry = ResolutionProfileEntry {
            version: Some(RESOLUTION_PROFILE_DOMAIN.to_owned()),
            resolver_version: fix.resolver_version.clone(),
        };

        let baseline_expected_res =
            encode_rows_to_expected_result(&baseline_rows).expect("baseline expected result");
        let baseline_lineage = BranchLineageRecord::from_rows(&baseline_rows).expect("lineage");
        let baseline_lineage_jcs =
            canonical_branch_lineage_jcs(&baseline_lineage).expect("lineage jcs");

        let mut base_entries = vec![
            emb(
                BundleRoleV2::Query,
                "query/query.ir.json",
                jcs(&serde_json::to_value(&ir).expect("ir json")),
            ),
            emb(
                BundleRoleV2::BaseCatalog,
                "catalog/base.v2.json",
                jcs(&serde_json::to_value(&base_cat).expect("base cat")),
            ),
            emb(
                BundleRoleV2::EvidenceCatalog,
                "catalog/evidence.v1.json",
                jcs(&serde_json::to_value(&ev_cat).expect("ev cat")),
            ),
            emb(
                BundleRoleV2::NumericProfile,
                "profiles/numeric.json",
                jcs(&serde_json::to_value(&num_entry).expect("num")),
            ),
            emb(
                BundleRoleV2::ExecutionProfile,
                "profiles/execution.json",
                jcs(&serde_json::to_value(&exec_entry).expect("exec")),
            ),
            emb(
                BundleRoleV2::ResolutionProfile,
                "profiles/resolution.json",
                jcs(&serde_json::to_value(&res_entry).expect("res")),
            ),
            emb(
                BundleRoleV2::CoverageManifest,
                "evidence/coverage.manifest.json",
                jcs(&serde_json::to_value(&cov_manifest).expect("cov")),
            ),
            emb(
                BundleRoleV2::PinnedInput,
                "inputs/cut.json",
                jcs(&serde_json::to_value(&cut_entry).expect("cut")),
            ),
            emb(
                BundleRoleV2::PinnedInput,
                "inputs/claim-proofs.json",
                jcs(&serde_json::to_value(&proofs_entry).expect("proofs")),
            ),
            emb(
                BundleRoleV2::ExpectedResult,
                "expected/result.json",
                jcs(&serde_json::to_value(&baseline_expected_res).expect("exp res")),
            ),
            emb(
                BundleRoleV2::ExpectedLineage,
                "expected/lineage.json",
                baseline_lineage_jcs.into_bytes(),
            ),
        ];
        for (logical_name, bytes) in file_blobs {
            base_entries.push(emb(
                BundleRoleV2::PinnedInput,
                &format!("inputs/blobs/{logical_name}"),
                bytes,
            ));
        }

        let baseline_bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            base_entries.clone(),
            BundleLimitsV2::default(),
        )
        .expect("export baseline");
        let baseline_ken =
            encode_carrier_v2(&baseline_bundle, BundleLimitsV2::default()).expect("encode base");

        // Build counterfactual branch carrier retracting the requested fact.
        let scenario_id = scenario_id_override.map_or_else(
            || format!("z02-branch-retract-{retract_fact_id}"),
            str::to_owned,
        );
        let overlay = AssertionOverlay::new(
            scenario_id,
            OverlayBinding {
                base_cut_digest: scanned.cut_id.clone(),
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: namespace.to_owned(),
                relation: relation.to_owned(),
                scope_digest: scope_binding.scope_digest().to_owned(),
            },
            vec![
                AssertionOverlayTarget::new(retract_fact_id, retract_run, retract_seq)
                    .expect("target"),
            ],
        )
        .expect("overlay");
        let overlay_digest = compute_assertion_overlay_digest(&overlay).expect("overlay digest");
        let competing_fact_ids: Vec<String> =
            resolved.rows.iter().map(|r| r.fact_id.clone()).collect();
        let branch_variant = OperationFootprintVariant::SourceRehearsal {
            spec: SourceRehearsalSpec {
                baseline_subject: subject,
                scenario_id: overlay.scenario_id().to_owned(),
                scenario_digest: overlay_digest,
                explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
                targets: vec![SourceRetractionTarget {
                    fact_id: retract_fact_id.to_owned(),
                    run: retract_run.to_owned(),
                    seq: retract_seq,
                }],
                competing_fact_ids,
            },
        };
        let catalog_meta = relation_meta(relation);
        let field_types = BTreeMap::from([
            (
                (relation.to_owned(), "fact_id".to_owned()),
                SemanticType::String,
            ),
            (
                (relation.to_owned(), "group".to_owned()),
                SemanticType::String,
            ),
            (
                (relation.to_owned(), "value".to_owned()),
                SemanticType::ExactInt,
            ),
        ]);
        let cat_pair = PinnedCatalogPair::new(&base_cat_digest, &ev_cat_digest).expect("pair");
        let eval_time = UtcTimestamp::parse(&fix.evaluation_time).expect("eval ts");
        let auth = CheckedAuthorization {
            audience: fix.audience.clone(),
            grant: AudienceGrant::Entitled,
            population_scope: authorization_scope.to_owned(),
            authorized_relations: BTreeSet::from([relation.to_owned()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::PerGrainExplanation,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        };
        let solver_cfg = CoverageSolverConfig {
            admission_policy_digest: DEFAULT_VERIFY_ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_digest,
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let branch_token = match admit_operation(
            &OperationAdmissionRequest {
                ir: &ir,
                variant: &branch_variant,
                catalog: &catalog_meta,
                catalog_pair: &cat_pair,
                field_types: &field_types,
                evidence: OperationEvidenceBundle::SingleSubject {
                    manifest: &cov_manifest,
                    claim_inputs: &claim_inputs,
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

        let executed = match orchestrate_parley_scenario_branch(
            &fs_mem,
            "/src",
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
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                exec_budget: ExactBudget::default(),
                scenario_budget: ScenarioResolutionBudget::default(),
            },
        ) {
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
            resolution_profile_digest: &res_profile_digest,
            strategy: BranchDeltaStrategy::AdditiveSum {
                grain_fields: &["fact_id"],
                group_field: "group",
                measure_field: "value",
                predicate: None,
            },
            budget: ExactBudget::default(),
            metadata: &BranchReceiptMetadata {
                invocation_id: "z02-branch-builder".to_owned(),
                physical_plan_id: "ken-exec/z02-fixture/v1".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
                viewer_build: None,
            },
        })
        .expect("attribute branch");

        let branch_expected_res =
            encode_rows_to_expected_result(&executed.branch_rows).expect("branch expected result");
        let branch_lineage_jcs =
            canonical_branch_lineage_jcs(&attributed.lineage).expect("branch lineage");
        let branch_receipt_jcs =
            canonical_branch_receipt_jcs(&attributed.receipt).expect("branch receipt");
        let parent_manifest_jcs =
            encode_manifest_v2_jcs(&baseline_bundle.manifest).expect("parent manifest");
        let overlay_jcs = serialize_assertion_overlay_jcs(&overlay).expect("overlay jcs");

        let mut br_entries: Vec<BundleEntryInputV2> = base_entries
            .into_iter()
            .map(|e| match e {
                BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::ExpectedResult | BundleRoleV2::ExpectedLineage,
                    path,
                    bytes,
                } => BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::Auxiliary,
                    path: format!("parent/{path}"),
                    bytes,
                },
                other => other,
            })
            .collect();
        br_entries.push(emb(
            BundleRoleV2::ExpectedResult,
            "expected/result.json",
            jcs(&serde_json::to_value(&branch_expected_res).expect("br exp res")),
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
            jcs(&serde_json::to_value(&baseline_receipt).expect("base rec")),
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

        let branch_bundle = export_bundle_v2(
            BundleKindV2::Branch,
            Some(parent_ref),
            br_entries,
            BundleLimitsV2::default(),
        )
        .expect("export branch bundle");
        let branch_ken =
            encode_carrier_v2(&branch_bundle, BundleLimitsV2::default()).expect("encode branch");

        (baseline_ken, branch_ken, inventory.digest)
    }

    /// Regression test (`F-3`): grouped `AVG` (and limited ungrouped `AVG`) must fail closed to
    /// `UnsupportedDecomposition` instead of silently computing an ungrouped global average and
    /// marking the comparison `Reconciled`, while preserving both verified originals intact.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn grouped_avg_returns_unsupported_decomposition_preserving_verified_originals() {
        let fix = load_fixture();
        let add_ds = &fix.datasets.additive_numeric_delta;

        let grouped_avg_ir = build_single_agg_ir(
            &add_ds.relation,
            true,
            AggregateOp::Avg,
            "avg_val",
            Some(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            SemanticType::ExactRational,
            None,
        );
        let left = build_carrier_with_ir(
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
            Some(grouped_avg_ir.clone()),
            false,
        );
        let right = build_carrier_with_ir(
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
            Some(grouped_avg_ir),
            false,
        );
        let policy = build_policy(
            &fix,
            &add_ds.namespace,
            &add_ds.relation,
            &add_ds.authorization_scope,
            &[
                left.inventory_digest.clone(),
                right.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        let report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("grouped AVG comparison returns structured report");
        let reason = assert_unsupported_decomposition_preserves_originals(&report, "avg_val");
        assert!(
            !reason.is_empty() && reason != REDACTED_FAILURE_DETAIL,
            "FullInternal should preserve diagnostic reason, got {reason:?}"
        );

        // Ungrouped, unlimited AVG must still reconcile cleanly.
        let ungrouped_avg_ir = build_single_agg_ir(
            &add_ds.relation,
            false,
            AggregateOp::Avg,
            "avg_val",
            Some(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            SemanticType::ExactRational,
            None,
        );
        let ug_left = build_carrier_with_ir(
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
            Some(ungrouped_avg_ir.clone()),
            false,
        );
        let ug_right = build_carrier_with_ir(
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
            Some(ungrouped_avg_ir),
            false,
        );
        let ug_report = compare_carriers_bytes(
            &ug_left.ken_bytes,
            CarrierFormat::Ken,
            &ug_right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("ungrouped AVG compares");
        assert_eq!(
            ug_report.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        assert!(matches!(
            ug_report
                .facts
                .same_policy_delta
                .as_ref()
                .expect("delta")
                .measure_delta,
            ComparisonMeasureDelta::Avg { .. }
        ));

        // Ungrouped AVG with LIMIT must fail closed to UnsupportedDecomposition.
        let lim_avg_ir = build_single_agg_ir(
            &add_ds.relation,
            false,
            AggregateOp::Avg,
            "avg_val",
            Some(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            SemanticType::ExactRational,
            Some(1),
        );
        let lim_left = build_carrier_with_ir(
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
            Some(lim_avg_ir.clone()),
            false,
        );
        let lim_right = build_carrier_with_ir(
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
            Some(lim_avg_ir),
            false,
        );
        let lim_report = compare_carriers_bytes(
            &lim_left.ken_bytes,
            CarrierFormat::Ken,
            &lim_right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("limited AVG returns structured report");
        assert_unsupported_decomposition_preserves_originals(&lim_report, "avg_val");
    }

    /// Regression test (`F-3`): grouped `MIN`, `MAX`, and `MEDIAN` must fail closed to
    /// `UnsupportedDecomposition` preserving both verified originals intact, while ungrouped
    /// unlimited order-stats continue to succeed.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn grouped_order_stats_return_unsupported_decomposition_preserving_verified_originals() {
        let fix = load_fixture();
        let add_ds = &fix.datasets.additive_numeric_delta;

        for (op, alias, ty) in [
            (AggregateOp::Min, "min_val", SemanticType::ExactInt),
            (AggregateOp::Max, "max_val", SemanticType::ExactInt),
            (AggregateOp::Median, "med_val", SemanticType::ExactRational),
        ] {
            let grouped_ir = build_single_agg_ir(
                &add_ds.relation,
                true,
                op,
                alias,
                Some(Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                ty,
                None,
            );
            let left = build_carrier_with_ir(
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
                Some(grouped_ir.clone()),
                false,
            );
            let right = build_carrier_with_ir(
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
                Some(grouped_ir),
                false,
            );
            let policy = build_policy(
                &fix,
                &add_ds.namespace,
                &add_ds.relation,
                &add_ds.authorization_scope,
                &[
                    left.inventory_digest.clone(),
                    right.inventory_digest.clone(),
                ],
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let report = compare_carriers_bytes(
                &left.ken_bytes,
                CarrierFormat::Ken,
                &right.ken_bytes,
                CarrierFormat::Ken,
                &policy,
                &ComparisonOptions::default(),
            )
            .expect("grouped order-stat returns structured report");
            assert_unsupported_decomposition_preserves_originals(&report, alias);
        }

        // Ungrouped, unlimited MAX continues to work; ungrouped MAX with LIMIT fails closed.
        let ug_max_ir = build_single_agg_ir(
            &add_ds.relation,
            false,
            AggregateOp::Max,
            "max_val",
            Some(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            SemanticType::ExactInt,
            None,
        );
        let lim_max_ir = build_single_agg_ir(
            &add_ds.relation,
            false,
            AggregateOp::Max,
            "max_val",
            Some(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            SemanticType::ExactInt,
            Some(1),
        );
        let ug_left = build_carrier_with_ir(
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
            Some(ug_max_ir.clone()),
            false,
        );
        let ug_right = build_carrier_with_ir(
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
            Some(ug_max_ir),
            false,
        );
        let lim_left = build_carrier_with_ir(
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
            Some(lim_max_ir.clone()),
            false,
        );
        let lim_right = build_carrier_with_ir(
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
            Some(lim_max_ir),
            false,
        );
        let policy = build_policy(
            &fix,
            &add_ds.namespace,
            &add_ds.relation,
            &add_ds.authorization_scope,
            &[
                ug_left.inventory_digest.clone(),
                ug_right.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );
        let ug_report = compare_carriers_bytes(
            &ug_left.ken_bytes,
            CarrierFormat::Ken,
            &ug_right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("ungrouped MAX compares");
        assert_eq!(
            ug_report.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        assert!(matches!(
            ug_report
                .facts
                .same_policy_delta
                .as_ref()
                .expect("delta")
                .measure_delta,
            ComparisonMeasureDelta::OrderStat { .. }
        ));

        let lim_report = compare_carriers_bytes(
            &lim_left.ken_bytes,
            CarrierFormat::Ken,
            &lim_right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("limited MAX returns structured report");
        assert_unsupported_decomposition_preserves_originals(&lim_report, "max_val");
    }

    /// Regression test (`F-3`): `COUNT(nullable_col)` and limited `COUNT(*)` must fail closed to
    /// `UnsupportedDecomposition` preserving both verified originals intact, while unlimited
    /// grouped `COUNT(*)` continues to reconcile additively.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn count_expr_and_limited_count_return_unsupported_decomposition_preserving_originals() {
        let fix = load_fixture();
        let namespace = "z02-count-nullable";
        let relation = "metrics";
        let scope = "scope:z02:count-nullable";

        let left_files = vec![FixtureFile {
            logical_name: "history/01_before.jsonl".to_owned(),
            source: CutFileSource::History,
            lines: vec![
                r#"{"run":"r-before","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                r#"{"run":"r-before","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":null}}"#.to_owned(),
                r#"{"run":"r-before","seq":3,"fact_id":"f3","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":20}}"#.to_owned(),
            ],
        }];
        let right_files = vec![
            FixtureFile {
                logical_name: "history/01_before.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"r-before","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                    r#"{"run":"r-before","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":null}}"#.to_owned(),
                    r#"{"run":"r-before","seq":3,"fact_id":"f3","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":20}}"#.to_owned(),
                ],
            },
            FixtureFile {
                logical_name: "history/02_after.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"r-after","seq":4,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":20,"payload":{"group":"g1","value":42}}"#.to_owned(),
                ],
            },
        ];

        // 1. COUNT(value) over a nullable column: f2 changed from NULL -> 42 (non-null count rises
        //    from 1 to 2 while COUNT(*) stays 2). Must fail closed to UnsupportedDecomposition!
        let count_expr_ir = build_single_agg_ir(
            relation,
            true,
            AggregateOp::Count,
            "cnt_val",
            Some(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            SemanticType::ExactInt,
            None,
        );
        let base_spec = BuildCarrierSpec {
            namespace,
            relation,
            authorization_scope: scope,
            files: &left_files,
            numeric_profile: NumericProfile::ExactV1,
            include_bronze_history_coverage: true,
            mark_external_dependency: false,
            tamper_expected_result_rows: None,
        };
        let (expr_left, expr_right) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &count_expr_ir, true);
        let policy = build_policy(
            &fix,
            namespace,
            relation,
            scope,
            &[
                expr_left.inventory_digest.clone(),
                expr_right.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        let expr_report = compare_carriers_bytes(
            &expr_left.ken_bytes,
            CarrierFormat::Ken,
            &expr_right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("COUNT(nullable_col) returns structured report");
        assert_unsupported_decomposition_preserves_originals(&expr_report, "cnt_val");

        // 2. Grouped COUNT(*) with LIMIT 1 must fail closed to UnsupportedDecomposition.
        let limited_count_ir = build_single_agg_ir(
            relation,
            true,
            AggregateOp::Count,
            "cnt_star",
            None,
            SemanticType::ExactInt,
            Some(1),
        );
        let (limited_left, limited_right) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &limited_count_ir, true);
        let limited_report = compare_carriers_bytes(
            &limited_left.ken_bytes,
            CarrierFormat::Ken,
            &limited_right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("limited COUNT(*) returns structured report");
        assert_unsupported_decomposition_preserves_originals(&limited_report, "cnt_star");

        // 3. Unlimited grouped COUNT(*) continues to reconcile additively.
        let count_star_ir = build_single_agg_ir(
            relation,
            true,
            AggregateOp::Count,
            "cnt_star",
            None,
            SemanticType::ExactInt,
            None,
        );
        let (star_left, star_right) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &count_star_ir, true);
        let star_report = compare_carriers_bytes(
            &star_left.ken_bytes,
            CarrierFormat::Ken,
            &star_right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("unlimited COUNT(*) reconciles");
        assert_eq!(
            star_report.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        assert!(matches!(
            star_report
                .facts
                .same_policy_delta
                .as_ref()
                .expect("delta")
                .measure_delta,
            ComparisonMeasureDelta::AdditiveCount {
                all_reconciled: true,
                ..
            }
        ));
    }

    /// Regression test (`F-4` part 1): comparing an observed baseline carrier against its own
    /// counterfactual branch carrier whose retracted fact changes the output total must compute
    /// `observed_values_equal == false` (using active branch output digest, not parent
    /// `baseline_receipt.result_digest`).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn counterfactual_branch_comparison_reports_observed_values_equal_false() {
        let fix = load_fixture();
        let add_ds = &fix.datasets.additive_numeric_delta;

        let (baseline_ken, branch_ken, inventory_digest) =
            build_baseline_and_retracted_branch_carriers(
                &fix,
                RetractedBranchSpec {
                    namespace: &add_ds.namespace,
                    relation: &add_ds.relation,
                    authorization_scope: &add_ds.authorization_scope,
                    files: &add_ds.left_files,
                    retract_fact_id: "r1",
                    retract_run: "run-before",
                    retract_seq: 1,
                },
            );
        let policy = build_policy(
            &fix,
            &add_ds.namespace,
            &add_ds.relation,
            &add_ds.authorization_scope,
            &[inventory_digest],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        let report = compare_dropped_carriers(
            CarrierDropInput::Bytes {
                bytes: &baseline_ken,
                format: CarrierFormat::Ken,
            },
            CarrierDropInput::Bytes {
                bytes: &branch_ken,
                format: CarrierFormat::Ken,
            },
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("baseline vs counterfactual branch comparison");

        assert_eq!(
            report.left.status,
            SideEvaluationStatus::Verified,
            "left failed: {:?}",
            report.left.verification_report
        );
        assert_eq!(
            report.right.status,
            SideEvaluationStatus::Verified,
            "right failed: {:?}",
            report.right.verification_report
        );
        assert!(!report.left.is_counterfactual);
        assert!(report.right.is_counterfactual);
        assert!(report.facts.contains_counterfactual);
        assert_eq!(report.facts.comparison_status, ComparisonStatus::Reconciled);
        assert_ne!(
            report.left.replayed_result_digest, report.right.replayed_result_digest,
            "retracting r1 changes g1 total from 15 to absent, so active result digests must differ"
        );

        let fp = report
            .facts
            .two_sided_footprint
            .as_ref()
            .expect("two-sided footprint");
        assert!(
            !fp.observed_values_equal,
            "comparing baseline against counterfactual branch with different output must report observed_values_equal == false"
        );

        // Verify the counterfactual delta actually reconciles the retracted -15 on g1.
        let delta = report
            .facts
            .same_policy_delta
            .as_ref()
            .expect("same_policy_delta");
        assert!(!delta.is_zero_delta);
        match &delta.measure_delta {
            ComparisonMeasureDelta::AdditiveSum {
                all_reconciled,
                group_reconciliations,
                ..
            } => {
                assert!(*all_reconciled);
                let g1 = group_reconciliations
                    .iter()
                    .find(|g| g.group_key == "g1")
                    .expect("g1 group reconciliation");
                assert_eq!(g1.before_total.as_deref(), Some("15"));
                assert_eq!(g1.after_total, None);
                assert_eq!(g1.expected_delta, "-15");
                assert_eq!(g1.sum_of_contributions, "-15");
                assert!(g1.reconciled);
            }
            other => panic!("expected AdditiveSum, got {other:?}"),
        }

        // Comparing the counterfactual branch against itself reports observed_values_equal == true.
        let same_branch = compare_dropped_carriers(
            CarrierDropInput::Bytes {
                bytes: &branch_ken,
                format: CarrierFormat::Ken,
            },
            CarrierDropInput::Bytes {
                bytes: &branch_ken,
                format: CarrierFormat::Ken,
            },
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("branch vs itself comparison");
        assert!(
            same_branch
                .facts
                .two_sided_footprint
                .as_ref()
                .expect("fp")
                .observed_values_equal
        );
    }

    /// Regression test (`F-4` part 2): `compare_dropped_carriers` under
    /// `DiagnosticDisclosurePolicy::RedactedGeneric` on an `UnsupportedDecomposition` case
    /// must redact `same_policy_delta.measure_delta.reason` to `REDACTED_FAILURE_DETAIL`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn redacted_generic_redacts_unsupported_decomposition_reason() {
        let fix = load_fixture();
        let add_ds = &fix.datasets.additive_numeric_delta;

        // Case 1: Multi-measure grouped query (triggers UnsupportedDecomposition directly).
        let multi_ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Group {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: add_ds.relation.clone(),
                        schema_digest: None,
                    },
                }),
                keys: vec![GroupKey {
                    alias: "group".to_owned(),
                    expr: Expr::Field {
                        field_id: "group".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![
                    Measure {
                        alias: "total".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(Expr::Field {
                            field_id: "value".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    },
                    Measure {
                        alias: "cnt".to_owned(),
                        op: AggregateOp::Count,
                        expr: None,
                        semantic_type: SemanticType::ExactInt,
                    },
                ],
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        };
        let multi_left = build_carrier_with_ir(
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
            Some(multi_ir.clone()),
            false,
        );
        let multi_right = build_carrier_with_ir(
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
            Some(multi_ir),
            false,
        );
        let redacted_policy = build_policy(
            &fix,
            &add_ds.namespace,
            &add_ds.relation,
            &add_ds.authorization_scope,
            &[
                multi_left.inventory_digest.clone(),
                multi_right.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::RedactedGeneric,
        );

        let multi_report = compare_dropped_carriers(
            CarrierDropInput::Bytes {
                bytes: &multi_left.ken_bytes,
                format: CarrierFormat::Ken,
            },
            CarrierDropInput::Bytes {
                bytes: &multi_right.ken_bytes,
                format: CarrierFormat::Ken,
            },
            &redacted_policy,
            &ComparisonOptions::default(),
        )
        .expect("redacted multi-measure comparison");
        let multi_reason =
            assert_unsupported_decomposition_preserves_originals(&multi_report, "multi_measure");
        assert_eq!(
            multi_reason, REDACTED_FAILURE_DETAIL,
            "RedactedGeneric must redact UnsupportedDecomposition.reason to REDACTED_FAILURE_DETAIL"
        );

        // Case 2: Grouped AVG under RedactedGeneric also redacts UnsupportedDecomposition.reason.
        let grouped_avg_ir = build_single_agg_ir(
            &add_ds.relation,
            true,
            AggregateOp::Avg,
            "avg_val",
            Some(Expr::Field {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
            }),
            SemanticType::ExactRational,
            None,
        );
        let left = build_carrier_with_ir(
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
            Some(grouped_avg_ir.clone()),
            false,
        );
        let right = build_carrier_with_ir(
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
            Some(grouped_avg_ir),
            false,
        );

        let report = compare_dropped_carriers(
            CarrierDropInput::Bytes {
                bytes: &left.ken_bytes,
                format: CarrierFormat::Ken,
            },
            CarrierDropInput::Bytes {
                bytes: &right.ken_bytes,
                format: CarrierFormat::Ken,
            },
            &redacted_policy,
            &ComparisonOptions::default(),
        )
        .expect("redacted unsupported decomposition comparison");

        let reason = assert_unsupported_decomposition_preserves_originals(&report, "avg_val");
        assert_eq!(
            reason, REDACTED_FAILURE_DETAIL,
            "RedactedGeneric must redact UnsupportedDecomposition.reason to REDACTED_FAILURE_DETAIL"
        );
        let multi_json = serde_json::to_string(&multi_report).expect("serialize multi_report");
        assert!(
            !multi_json.contains("multi-measure group queries"),
            "serialized RedactedGeneric report must not leak internal multi-measure reason"
        );
        let avg_json = serde_json::to_string(&report).expect("serialize avg report");
        assert!(
            !avg_json.contains("ungrouped, unlimited"),
            "serialized RedactedGeneric report must not leak internal AVG reason"
        );
    }

    fn rewrite_bronze_claim_in_carrier(
        carrier: &BuiltCarrier,
        mutate_bronze: impl FnOnce(&mut CoverageClaimProofEntry),
    ) -> Vec<u8> {
        let mut manifest: CoverageManifest = serde_json::from_slice(
            carrier
                .entries
                .iter()
                .find_map(|e| match e {
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::CoverageManifest,
                        bytes,
                        ..
                    } => Some(bytes.as_slice()),
                    _ => None,
                })
                .expect("coverage manifest entry"),
        )
        .expect("parse coverage manifest");
        let mut proofs: CoverageClaimProofsEntry = serde_json::from_slice(
            carrier
                .entries
                .iter()
                .find_map(|e| match e {
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::PinnedInput,
                        path,
                        bytes,
                    } if path == "inputs/claim-proofs.json" => Some(bytes.as_slice()),
                    _ => None,
                })
                .expect("claim proofs entry"),
        )
        .expect("parse claim proofs");

        let bronze_entry = proofs
            .claims
            .iter_mut()
            .find(|c| c.claim_id == "claim-bronze")
            .expect("bronze claim proof entry");
        mutate_bronze(bronze_entry);

        let new_bronze_wd = witness_digest_hex(&bronze_entry.witness).expect("bronze wd");
        bronze_entry.witness.witness_digest = Some(new_bronze_wd.clone());

        let bronze_claim = manifest
            .coverage_claims
            .iter_mut()
            .find(|c| c.claim_id == "claim-bronze")
            .expect("bronze coverage claim");
        bronze_claim.witness_digest = Some(new_bronze_wd);
        manifest.manifest_digest = None;
        manifest.manifest_digest = Some(manifest_digest_hex(&manifest).expect("manifest digest"));

        let manifest_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&manifest).expect("manifest json"))
                .expect("manifest jcs");
        let proofs_bytes =
            canonicalize_value_jcs(&serde_json::to_value(&proofs).expect("proofs json"))
                .expect("proofs jcs");

        let entries: Vec<BundleEntryInputV2> = carrier
            .entries
            .iter()
            .cloned()
            .map(|e| match e {
                BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::CoverageManifest,
                    path,
                    ..
                } => BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::CoverageManifest,
                    path,
                    bytes: manifest_bytes.clone(),
                },
                BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::PinnedInput,
                    path,
                    ..
                } if path == "inputs/claim-proofs.json" => BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::PinnedInput,
                    path,
                    bytes: proofs_bytes.clone(),
                },
                other => other,
            })
            .collect();

        let bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries,
            BundleLimitsV2::default(),
        )
        .expect("re-export tampered bundle");
        encode_carrier_v2(&bundle, BundleLimitsV2::default()).expect("encode tampered ken")
    }

    fn assert_right_bronze_rejected_never_reconciled(
        report: &ken_cli::compare::ComparisonReport,
        case: &str,
    ) {
        assert_eq!(
            report.left.status,
            SideEvaluationStatus::Verified,
            "{case}: left side must remain Verified"
        );
        assert!(
            report.left.has_verified_resolution_history,
            "{case}: left side must retain verified Bronze history"
        );
        assert!(
            !report.right.has_verified_resolution_history,
            "{case}: invalid Bronze witness must NOT be upgraded to has_verified_resolution_history=true"
        );
        assert_ne!(
            report.facts.comparison_status,
            ComparisonStatus::Reconciled,
            "{case}: invalid Bronze witness must NEVER produce Reconciled"
        );
        assert!(
            !report.facts.same_policy_reconciled,
            "{case}: same_policy_reconciled must be false"
        );
        assert!(
            !report.facts.refusals.is_empty(),
            "{case}: expected non-empty refusals"
        );
    }

    fn assert_right_bronze_history_rejected(
        report: &ken_cli::compare::ComparisonReport,
        case: &str,
    ) {
        assert_right_bronze_rejected_never_reconciled(report, case);
        assert_eq!(
            report.right.status,
            SideEvaluationStatus::Verified,
            "{case}: right side Silver verification must pass independently so Bronze gate is exercised; refusals={:?}",
            report.facts.refusals
        );
        assert_eq!(
            report.facts.comparison_status,
            ComparisonStatus::RequiresEvidence,
            "{case}: expected RequiresEvidence when only Bronze history fails, got {:?}",
            report.facts.comparison_status
        );
        assert!(
            report
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "MISSING_RIGHT_HISTORY" && r.side == Some(ComparisonSide::Right)),
            "{case}: expected MISSING_RIGHT_HISTORY refusal, got {:?}",
            report.facts.refusals
        );
    }

    /// Regression test (`F-1`): forged, revoked, expired, and wrong-audience Bronze witnesses
    /// MUST be rejected (never upgraded via local reconstruction) even when the recipient
    /// authorizes `local_reconstructor` and pins the carrier's inventory digest.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn forged_revoked_expired_wrong_audience_bronze_witnesses_rejected_under_local_reconstructor() {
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
        let base_policy = build_policy(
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
        assert!(base_policy.local_reconstructor.is_some());
        assert!(
            base_policy
                .authorized_inventory_digests
                .contains(&right.inventory_digest)
        );
        let current_trust_digest =
            trust_snapshot_digest_hex(&base_policy.current_trust_snapshot).expect("trust digest");

        // 1. Forged Bronze attestation signature under current trust snapshot.
        let forged_right_ken = rewrite_bronze_claim_in_carrier(&right, |entry| {
            let WireWitnessProof::Attestation { attestation } = &mut entry.proof else {
                panic!("expected attestation proof");
            };
            let flipped = if attestation.signature.starts_with('0') {
                '1'
            } else {
                '0'
            };
            attestation
                .signature
                .replace_range(0..1, &flipped.to_string());
        });
        let forged_report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &forged_right_ken,
            CarrierFormat::Ken,
            &base_policy,
            &ComparisonOptions::default(),
        )
        .expect("compare with forged bronze");
        assert_right_bronze_rejected_never_reconciled(&forged_report, "forged-bronze");

        // 2. Revoked Bronze signing key (separate key registered and revoked in current trust;
        //    also tested with a rotated trust_snapshot_digest so revocation beats rotation!).
        let revoked_key_id = "k-z02-bronze-revoked";
        let revoked_secret_hex = "9999999999999999999999999999999999999999999999999999999999999999";
        let mut revoked_policy = base_policy.clone();
        let mut tmp_verifier = OfflineTrustVerifier::new();
        let revoked_key_digest = tmp_verifier
            .register_key(
                revoked_key_id,
                &fix.pinned_key.algorithm,
                revoked_secret_hex,
            )
            .expect("register revoked key");
        revoked_policy.pinned_keys.push(PinnedKeyMaterial {
            key_id: revoked_key_id.to_owned(),
            algorithm: fix.pinned_key.algorithm.clone(),
            secret_hex: revoked_secret_hex.to_owned(),
        });
        revoked_policy.current_trust_snapshot.authorities[0]
            .pinned_keys
            .push(TrustedKey {
                key_id: revoked_key_id.to_owned(),
                algorithm: fix.pinned_key.algorithm.clone(),
                key_digest: revoked_key_digest,
                status: KeyStatus::Revoked,
            });
        revoked_policy
            .current_trust_snapshot
            .revoked_key_ids
            .push(revoked_key_id.to_owned());
        revoked_policy.current_trust_snapshot.snapshot_digest = None;
        let revoked_trust_digest =
            trust_snapshot_digest_hex(&revoked_policy.current_trust_snapshot)
                .expect("revoked trust digest");
        revoked_policy.current_trust_snapshot.snapshot_digest = Some(revoked_trust_digest.clone());

        let revoked_bronze_right_ken = rewrite_bronze_claim_in_carrier(&right, |entry| {
            entry.witness.witness_digest = None;
            let wd = witness_digest_hex(&entry.witness).expect("wd");
            entry.witness.witness_digest = Some(wd);
            let att = OfflineTrustVerifier::sign_attestation(
                &entry.witness,
                &current_trust_digest,
                &fix.audience,
                revoked_key_id,
                &fix.pinned_key.algorithm,
                revoked_secret_hex,
            )
            .expect("sign with revoked key");
            entry.proof = WireWitnessProof::Attestation { attestation: att };
        });
        let revoked_report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &revoked_bronze_right_ken,
            CarrierFormat::Ken,
            &revoked_policy,
            &ComparisonOptions::default(),
        )
        .expect("compare with revoked bronze");
        assert_right_bronze_rejected_never_reconciled(&revoked_report, "revoked-bronze");

        // 3. Expired Bronze witness under current trust snapshot (passes T09 Silver check,
        //    so Gate 3a/3b in verify_side_resolution_history MUST reject without falling back!).
        let expired_right_ken = rewrite_bronze_claim_in_carrier(&right, |entry| {
            entry.witness.authority_ref.valid_until = Some("2026-01-02T00:00:00Z".to_owned());
            entry.witness.witness_digest = None;
            let wd = witness_digest_hex(&entry.witness).expect("wd");
            entry.witness.witness_digest = Some(wd);
            let att = OfflineTrustVerifier::sign_attestation(
                &entry.witness,
                &current_trust_digest,
                &fix.audience,
                &fix.pinned_key.key_id,
                &fix.pinned_key.algorithm,
                &fix.pinned_key.secret_hex,
            )
            .expect("sign expired bronze");
            entry.proof = WireWitnessProof::Attestation { attestation: att };
        });
        let expired_report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &expired_right_ken,
            CarrierFormat::Ken,
            &base_policy,
            &ComparisonOptions::default(),
        )
        .expect("compare with expired bronze");
        assert_right_bronze_history_rejected(&expired_report, "expired-bronze");

        // 4. Wrong-audience Bronze attestation under current trust snapshot.
        let wrong_aud_right_ken = rewrite_bronze_claim_in_carrier(&right, |entry| {
            entry.witness.witness_digest = None;
            let wd = witness_digest_hex(&entry.witness).expect("wd");
            entry.witness.witness_digest = Some(wd);
            let att = OfflineTrustVerifier::sign_attestation(
                &entry.witness,
                &current_trust_digest,
                "aud:wrong-recipient",
                &fix.pinned_key.key_id,
                &fix.pinned_key.algorithm,
                &fix.pinned_key.secret_hex,
            )
            .expect("sign wrong-audience bronze");
            entry.proof = WireWitnessProof::Attestation { attestation: att };
        });
        let wrong_aud_report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &wrong_aud_right_ken,
            CarrierFormat::Ken,
            &base_policy,
            &ComparisonOptions::default(),
        )
        .expect("compare with wrong-audience bronze");
        assert_right_bronze_rejected_never_reconciled(&wrong_aud_report, "wrong-audience-bronze");

        // 5. Missing-proof Bronze claim under current trust snapshot (passes T09 Silver check,
        //    so Gate 3a/3b MUST reject instead of reconstructing from inventory).
        let missing_proof_right_ken = rewrite_bronze_claim_in_carrier(&right, |entry| {
            entry.proof = WireWitnessProof::None;
        });
        let missing_proof_report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &missing_proof_right_ken,
            CarrierFormat::Ken,
            &base_policy,
            &ComparisonOptions::default(),
        )
        .expect("compare with missing-proof bronze");
        assert_right_bronze_history_rejected(&missing_proof_report, "missing-proof-bronze");
    }

    /// Regression test (`F-1`): genuine pure trust-snapshot rotation with an authorized
    /// `local_reconstructor` and pinned inventory digests MUST still verify Bronze
    /// `ResolutionHistory` via local reconstruction and reconcile cleanly, while disabling
    /// `local_reconstructor` fails closed.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn pure_trust_rotation_bronze_history_reconciles_via_authorized_local_reconstructor() {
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

        let rotated_key_id = "k-z02-rotated-active";
        let rotated_secret_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut rotated_verifier = OfflineTrustVerifier::new();
        let rotated_key_digest = rotated_verifier
            .register_key(
                rotated_key_id,
                &fix.pinned_key.algorithm,
                rotated_secret_hex,
            )
            .expect("register rotated key");

        let mut rotated_policy = build_policy(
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
        rotated_policy.current_trust_snapshot.snapshot_id =
            format!("trust-z02-{}-rotated", e19.namespace);
        rotated_policy.current_trust_snapshot.authorities[0].pinned_keys = vec![TrustedKey {
            key_id: rotated_key_id.to_owned(),
            algorithm: fix.pinned_key.algorithm.clone(),
            key_digest: rotated_key_digest,
            status: KeyStatus::Active,
        }];
        rotated_policy.current_trust_snapshot.snapshot_digest = None;
        let rotated_digest =
            trust_snapshot_digest_hex(&rotated_policy.current_trust_snapshot).expect("digest");
        rotated_policy.current_trust_snapshot.snapshot_digest = Some(rotated_digest);
        rotated_policy.pinned_keys = vec![PinnedKeyMaterial {
            key_id: rotated_key_id.to_owned(),
            algorithm: fix.pinned_key.algorithm.clone(),
            secret_hex: rotated_secret_hex.to_owned(),
        }];

        let rotated_report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &right.ken_bytes,
            CarrierFormat::Ken,
            &rotated_policy,
            &ComparisonOptions::default(),
        )
        .expect("compare under genuine trust rotation");
        assert_eq!(rotated_report.left.status, SideEvaluationStatus::Verified);
        assert_eq!(rotated_report.right.status, SideEvaluationStatus::Verified);
        assert!(rotated_report.left.has_verified_resolution_history);
        assert!(rotated_report.right.has_verified_resolution_history);
        assert_eq!(
            rotated_report.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        assert!(rotated_report.facts.same_policy_reconciled);
        assert_eq!(rotated_report.facts.refusals, Vec::new());

        // Without local_reconstructor, rotated trust must fail closed.
        let mut no_rec_policy = rotated_policy;
        no_rec_policy.local_reconstructor = None;
        let no_rec_report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &right.ken_bytes,
            CarrierFormat::Ken,
            &no_rec_policy,
            &ComparisonOptions::default(),
        )
        .expect("compare without local reconstructor");
        assert_eq!(
            no_rec_report.facts.comparison_status,
            ComparisonStatus::SideVerificationFailed
        );
        assert!(!no_rec_report.facts.same_policy_reconciled);
    }

    /// Regression test (`F-2`): grouped `SUM` with `LIMIT 1` that aliases its group key
    /// (`SELECT group AS grp, SUM(value) AS total ... GROUP BY group ORDER BY total DESC LIMIT 1`,
    /// and via `GroupKey.alias` + enclosing `Project`) MUST populate `rank_boundary` `entrants`,
    /// `departures`, `before_top_k`, and `after_top_k` accurately on a leader flip.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn aliased_grouped_sum_limit_leader_flip_populates_rank_boundary() {
        let fix = load_fixture();
        let namespace = "z02-aliased-rank-flip";
        let relation = "metrics";
        let scope = "scope:z02:aliased-rank-flip";

        // Left: g1=10, g2=25 -> leader is g2.
        // Right: g1=40, g2=25 -> leader flips to g1!
        let left_files = vec![FixtureFile {
            logical_name: "history/01_before.jsonl".to_owned(),
            source: CutFileSource::History,
            lines: vec![
                r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                r#"{"run":"r1","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":25}}"#.to_owned(),
            ],
        }];
        let right_files = vec![
            FixtureFile {
                logical_name: "history/01_before.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                    r#"{"run":"r1","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":25}}"#.to_owned(),
                ],
            },
            FixtureFile {
                logical_name: "history/02_after.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"r2","seq":3,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":20,"payload":{"group":"g1","value":40}}"#.to_owned(),
                ],
            },
        ];

        // Case A: SELECT group AS grp, SUM(value) AS total FROM metrics GROUP BY group ORDER BY total DESC LIMIT 1
        let project_aliased_ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Limit {
                count: 1,
                input: Box::new(QueryNode::Sort {
                    keys: vec![SortKey {
                        expr: Expr::Field {
                            field_id: "total".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    }],
                    input: Box::new(QueryNode::Project {
                        fields: vec![
                            ProjectedField {
                                alias: "grp".to_owned(),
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
                        input: Box::new(QueryNode::Group {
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
                            input: Box::new(QueryNode::Scan {
                                relation: RelationRef {
                                    layer: Layer::Silver,
                                    name: relation.to_owned(),
                                    schema_digest: None,
                                },
                            }),
                        }),
                    }),
                }),
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        };

        let base_spec = BuildCarrierSpec {
            namespace,
            relation,
            authorization_scope: scope,
            files: &left_files,
            numeric_profile: NumericProfile::ExactV1,
            include_bronze_history_coverage: true,
            mark_external_dependency: false,
            tamper_expected_result_rows: None,
        };
        let (left_a, right_a) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &project_aliased_ir, false);
        let policy = build_policy(
            &fix,
            namespace,
            relation,
            scope,
            &[
                left_a.inventory_digest.clone(),
                right_a.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        let report_a = compare_carriers_bytes(
            &left_a.ken_bytes,
            CarrierFormat::Ken,
            &right_a.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("compare project-aliased grouped LIMIT");
        assert_eq!(
            report_a.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        assert!(report_a.facts.same_policy_reconciled);
        let delta_a = report_a
            .facts
            .same_policy_delta
            .as_ref()
            .expect("same_policy_delta");
        match &delta_a.measure_delta {
            ComparisonMeasureDelta::AdditiveWithRankBoundary {
                group_field,
                measure_field,
                all_reconciled,
                rank_boundary,
                ..
            } => {
                assert_eq!(group_field, "group");
                assert_eq!(measure_field, "value");
                assert!(*all_reconciled);
                assert_eq!(rank_boundary.rank_field, "grp");
                assert_eq!(rank_boundary.limit, 1);
                assert_eq!(rank_boundary.before_top_k, vec!["g2".to_owned()]);
                assert_eq!(rank_boundary.after_top_k, vec!["g1".to_owned()]);
                assert_eq!(rank_boundary.entrants, vec!["g1".to_owned()]);
                assert_eq!(rank_boundary.departures, vec!["g2".to_owned()]);
            }
            other => panic!("expected AdditiveWithRankBoundary, got {other:?}"),
        }

        // Case B: GroupKey alias ("g_key") chained through outer Project alias ("leader_grp").
        let chained_aliased_ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Limit {
                count: 1,
                input: Box::new(QueryNode::Sort {
                    keys: vec![SortKey {
                        expr: Expr::Field {
                            field_id: "total".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        direction: SortDirection::Desc,
                        nulls: NullsOrder::Last,
                    }],
                    input: Box::new(QueryNode::Project {
                        fields: vec![
                            ProjectedField {
                                alias: "leader_grp".to_owned(),
                                expr: Expr::Field {
                                    field_id: "g_key".to_owned(),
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
                        input: Box::new(QueryNode::Group {
                            keys: vec![GroupKey {
                                alias: "g_key".to_owned(),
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
                            input: Box::new(QueryNode::Scan {
                                relation: RelationRef {
                                    layer: Layer::Silver,
                                    name: relation.to_owned(),
                                    schema_digest: None,
                                },
                            }),
                        }),
                    }),
                }),
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        };

        let (left_b, right_b) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &chained_aliased_ir, false);
        let report_b = compare_carriers_bytes(
            &left_b.ken_bytes,
            CarrierFormat::Ken,
            &right_b.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("compare chained-aliased grouped LIMIT");
        assert_eq!(
            report_b.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        match &report_b
            .facts
            .same_policy_delta
            .as_ref()
            .expect("delta")
            .measure_delta
        {
            ComparisonMeasureDelta::AdditiveWithRankBoundary { rank_boundary, .. } => {
                assert_eq!(rank_boundary.rank_field, "leader_grp");
                assert_eq!(rank_boundary.before_top_k, vec!["g2".to_owned()]);
                assert_eq!(rank_boundary.after_top_k, vec!["g1".to_owned()]);
                assert_eq!(rank_boundary.entrants, vec!["g1".to_owned()]);
                assert_eq!(rank_boundary.departures, vec!["g2".to_owned()]);
            }
            other => panic!("expected AdditiveWithRankBoundary, got {other:?}"),
        }
    }

    /// Regression test (`F-2`): grouped `SUM` with `LIMIT 1` whose enclosing `Project` drops
    /// the group key MUST fail closed to `UnsupportedDecomposition` (never emitting an empty
    /// rank boundary under `ComparisonStatus::Reconciled`) while preserving both verified originals.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn dropped_group_key_grouped_sum_limit_fails_closed_to_unsupported_decomposition() {
        let fix = load_fixture();
        let namespace = "z02-dropped-group-rank";
        let relation = "metrics";
        let scope = "scope:z02:dropped-group-rank";

        let left_files = vec![FixtureFile {
            logical_name: "history/01_before.jsonl".to_owned(),
            source: CutFileSource::History,
            lines: vec![
                r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                r#"{"run":"r1","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":25}}"#.to_owned(),
            ],
        }];
        let right_files = vec![
            FixtureFile {
                logical_name: "history/01_before.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                    r#"{"run":"r1","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":25}}"#.to_owned(),
                ],
            },
            FixtureFile {
                logical_name: "history/02_after.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"r2","seq":3,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":20,"payload":{"group":"g1","value":40}}"#.to_owned(),
                ],
            },
        ];

        // Outer Project drops the group key AFTER deterministic Sort(total DESC, group ASC) + LIMIT 1.
        let dropped_group_ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Project {
                fields: vec![ProjectedField {
                    alias: "total".to_owned(),
                    expr: Expr::Field {
                        field_id: "total".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                }],
                input: Box::new(QueryNode::Limit {
                    count: 1,
                    input: Box::new(QueryNode::Sort {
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
                        input: Box::new(QueryNode::Group {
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
                            input: Box::new(QueryNode::Scan {
                                relation: RelationRef {
                                    layer: Layer::Silver,
                                    name: relation.to_owned(),
                                    schema_digest: None,
                                },
                            }),
                        }),
                    }),
                }),
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        };

        let base_spec = BuildCarrierSpec {
            namespace,
            relation,
            authorization_scope: scope,
            files: &left_files,
            numeric_profile: NumericProfile::ExactV1,
            include_bronze_history_coverage: true,
            mark_external_dependency: false,
            tamper_expected_result_rows: None,
        };
        let (left, right) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &dropped_group_ir, false);
        let policy = build_policy(
            &fix,
            namespace,
            relation,
            scope,
            &[
                left.inventory_digest.clone(),
                right.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        let report = compare_carriers_bytes(
            &left.ken_bytes,
            CarrierFormat::Ken,
            &right.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("compare dropped-group-key grouped LIMIT");
        assert_eq!(
            report.left.status,
            SideEvaluationStatus::Verified,
            "left failed: {:?}",
            report.facts.refusals
        );
        assert_eq!(
            report.right.status,
            SideEvaluationStatus::Verified,
            "right failed: {:?}",
            report.facts.refusals
        );
        assert_unsupported_decomposition_preserves_originals(&report, "total");
    }

    /// Regression test (`CR-11`): cross-policy comparison MUST check that the recipient policy's
    /// `allowed_observations` permits `ObservationKind::PerGrainExplanation` and refuse cleanly
    /// (preserving both independently verified originals) when it is omitted.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cross_policy_comparison_refuses_when_per_grain_explanation_not_allowed() {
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
        let right_b64 = build_carrier(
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

        let approved_mapping = PolicyComparisonMapping {
            version: POLICY_MAPPING_VERSION.to_owned(),
            mapping_id: "map-cr11-obs-check".to_owned(),
            approved: true,
            rationale: "explicit exact-to-binary64 mapping for CR-11 observation gate test"
                .to_owned(),
            expected_left_numeric_profile_id: Some(EXACT_PROFILE_ID.to_owned()),
            expected_right_numeric_profile_id: Some(KEN_BINARY64_PROFILE_ID.to_owned()),
            allow_query_ir_change: true,
            allow_catalog_change: true,
            allow_numeric_profile_change: true,
            allow_execution_profile_change: false,
            allow_scope_change: false,
        };
        let opts = ComparisonOptions {
            policy_mapping: Some(approved_mapping),
            ..ComparisonOptions::default()
        };

        let mut denied_policy = build_policy(
            &fix,
            &e19.namespace,
            &e19.relation,
            &e19.authorization_scope,
            &[
                left_exact.inventory_digest.clone(),
                right_b64.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );
        denied_policy
            .allowed_observations
            .remove(&ObservationKind::PerGrainExplanation);

        let refused = compare_carriers_bytes(
            &left_exact.ken_bytes,
            CarrierFormat::Ken,
            &right_b64.ken_bytes,
            CarrierFormat::Ken,
            &denied_policy,
            &opts,
        )
        .expect("cross-policy comparison without PerGrainExplanation returns structured refusal");
        assert_eq!(refused.left.status, SideEvaluationStatus::Verified);
        assert_eq!(refused.right.status, SideEvaluationStatus::Verified);
        assert_eq!(
            refused.facts.comparison_status,
            ComparisonStatus::Incompatible,
            "missing PerGrainExplanation must refuse cross-policy comparison, got {:?}",
            refused.facts.comparison_status
        );
        assert!(!refused.facts.same_policy_reconciled);
        assert!(refused.facts.cross_policy_delta.is_none());
        assert!(
            refused.facts.refusals.iter().any(
                |r| r.code == "ACCESS_DENIED" && r.dimension.as_deref() == Some("observations")
            ),
            "expected ACCESS_DENIED refusal on observations, got {:?}",
            refused.facts.refusals
        );

        // Under RedactedGeneric, refusal detail is redacted while preserving the code.
        let mut redacted_denied_policy = denied_policy.clone();
        redacted_denied_policy.disclosure_policy = DiagnosticDisclosurePolicy::RedactedGeneric;
        let redacted_refused = compare_carriers_bytes(
            &left_exact.ken_bytes,
            CarrierFormat::Ken,
            &right_b64.ken_bytes,
            CarrierFormat::Ken,
            &redacted_denied_policy,
            &opts,
        )
        .expect("redacted observation refusal");
        assert_eq!(
            redacted_refused.facts.comparison_status,
            ComparisonStatus::Incompatible
        );
        assert_eq!(
            redacted_refused.facts.refusals[0].detail,
            REDACTED_FAILURE_DETAIL
        );

        // Re-enabling PerGrainExplanation permits the approved cross-policy comparison.
        let mut allowed_policy = denied_policy;
        allowed_policy
            .allowed_observations
            .insert(ObservationKind::PerGrainExplanation);
        let mapped = compare_carriers_bytes(
            &left_exact.ken_bytes,
            CarrierFormat::Ken,
            &right_b64.ken_bytes,
            CarrierFormat::Ken,
            &allowed_policy,
            &opts,
        )
        .expect("cross-policy comparison with PerGrainExplanation succeeds");
        assert_eq!(
            mapped.facts.comparison_status,
            ComparisonStatus::CrossPolicyMapped
        );
        assert!(mapped.facts.cross_policy_delta.is_some());
    }

    /// Regression test (`CR-12`): an ungrouped `SELECT ... ORDER BY ... LIMIT k` query MUST
    /// dispatch to `ComparisonMeasureDelta::RankBoundary` reporting entrants, departures, and
    /// reordered keys (both unaliased and projected-aliased), and fail closed to
    /// `UnsupportedDecomposition` when an outer `Project` drops the grain key.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn ungrouped_limit_query_emits_rank_boundary_entrants_and_departures() {
        let fix = load_fixture();
        let namespace = "z02-ungrouped-rank-limit";
        let relation = "metrics";
        let scope = "scope:z02:ungrouped-rank-limit";

        // Left: f1=10, f2=30, f3=20 -> top 2 by value DESC, fact_id ASC is ["f2", "f3"].
        // Right: f1=40, f2=30, f3=20 -> top 2 flips to ["f1", "f2"] (entrant f1, departure f3, reordered f2).
        let left_files = vec![FixtureFile {
            logical_name: "history/01_before.jsonl".to_owned(),
            source: CutFileSource::History,
            lines: vec![
                r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                r#"{"run":"r1","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":30}}"#.to_owned(),
                r#"{"run":"r1","seq":3,"fact_id":"f3","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g3","value":20}}"#.to_owned(),
            ],
        }];
        let right_files = vec![
            FixtureFile {
                logical_name: "history/01_before.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"r1","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                    r#"{"run":"r1","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":30}}"#.to_owned(),
                    r#"{"run":"r1","seq":3,"fact_id":"f3","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g3","value":20}}"#.to_owned(),
                ],
            },
            FixtureFile {
                logical_name: "history/02_after.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"r2","seq":4,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":20,"payload":{"group":"g1","value":40}}"#.to_owned(),
                ],
            },
        ];

        let base_spec = BuildCarrierSpec {
            namespace,
            relation,
            authorization_scope: scope,
            files: &left_files,
            numeric_profile: NumericProfile::ExactV1,
            include_bronze_history_coverage: true,
            mark_external_dependency: false,
            tamper_expected_result_rows: None,
        };

        // Case A: Direct ungrouped SELECT fact_id, value FROM metrics ORDER BY value DESC, fact_id ASC LIMIT 2
        let ungrouped_limit_ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Limit {
                count: 2,
                input: Box::new(QueryNode::Sort {
                    keys: vec![
                        SortKey {
                            expr: Expr::Field {
                                field_id: "value".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            direction: SortDirection::Desc,
                            nulls: NullsOrder::Last,
                        },
                        SortKey {
                            expr: Expr::Field {
                                field_id: "fact_id".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            direction: SortDirection::Asc,
                            nulls: NullsOrder::Last,
                        },
                    ],
                    input: Box::new(QueryNode::Project {
                        fields: vec![
                            ProjectedField {
                                alias: "fact_id".to_owned(),
                                expr: Expr::Field {
                                    field_id: "fact_id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedField {
                                alias: "value".to_owned(),
                                expr: Expr::Field {
                                    field_id: "value".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: relation.to_owned(),
                                schema_digest: None,
                            },
                        }),
                    }),
                }),
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        };

        let (left_a, right_a) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &ungrouped_limit_ir, false);
        let policy = build_policy(
            &fix,
            namespace,
            relation,
            scope,
            &[
                left_a.inventory_digest.clone(),
                right_a.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        let report_a = compare_carriers_bytes(
            &left_a.ken_bytes,
            CarrierFormat::Ken,
            &right_a.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("compare ungrouped LIMIT");
        assert_eq!(
            report_a.facts.comparison_status,
            ComparisonStatus::Reconciled,
            "ungrouped LIMIT should reconcile via RankBoundary, got {:?}",
            report_a.facts
        );
        assert!(report_a.facts.same_policy_reconciled);
        match &report_a
            .facts
            .same_policy_delta
            .as_ref()
            .expect("delta")
            .measure_delta
        {
            ComparisonMeasureDelta::RankBoundary { rank_boundary } => {
                assert_eq!(rank_boundary.rank_field, "fact_id");
                assert_eq!(rank_boundary.limit, 2);
                assert_eq!(
                    rank_boundary.before_top_k,
                    vec!["f2".to_owned(), "f3".to_owned()]
                );
                assert_eq!(
                    rank_boundary.after_top_k,
                    vec!["f1".to_owned(), "f2".to_owned()]
                );
                assert_eq!(rank_boundary.entrants, vec!["f1".to_owned()]);
                assert_eq!(rank_boundary.departures, vec!["f3".to_owned()]);
                assert_eq!(rank_boundary.reordered, vec!["f2".to_owned()]);
            }
            other => panic!("expected RankBoundary, got {other:?}"),
        }

        // Case B: Aliased grain key (SELECT fact_id AS row_id, value ... LIMIT 2)
        let aliased_ungrouped_ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Project {
                fields: vec![
                    ProjectedField {
                        alias: "row_id".to_owned(),
                        expr: Expr::Field {
                            field_id: "fact_id".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    },
                    ProjectedField {
                        alias: "value".to_owned(),
                        expr: Expr::Field {
                            field_id: "value".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        },
                        semantic_type: SemanticType::ExactInt,
                    },
                ],
                input: Box::new(QueryNode::Limit {
                    count: 2,
                    input: Box::new(QueryNode::Sort {
                        keys: vec![
                            SortKey {
                                expr: Expr::Field {
                                    field_id: "value".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                direction: SortDirection::Desc,
                                nulls: NullsOrder::Last,
                            },
                            SortKey {
                                expr: Expr::Field {
                                    field_id: "fact_id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                direction: SortDirection::Asc,
                                nulls: NullsOrder::Last,
                            },
                        ],
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: relation.to_owned(),
                                schema_digest: None,
                            },
                        }),
                    }),
                }),
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        };
        let (left_b, right_b) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &aliased_ungrouped_ir, false);
        let report_b = compare_carriers_bytes(
            &left_b.ken_bytes,
            CarrierFormat::Ken,
            &right_b.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("compare aliased ungrouped LIMIT");
        assert_eq!(
            report_b.facts.comparison_status,
            ComparisonStatus::Reconciled
        );
        match &report_b
            .facts
            .same_policy_delta
            .as_ref()
            .expect("delta")
            .measure_delta
        {
            ComparisonMeasureDelta::RankBoundary { rank_boundary } => {
                assert_eq!(rank_boundary.rank_field, "row_id");
                assert_eq!(rank_boundary.entrants, vec!["f1".to_owned()]);
                assert_eq!(rank_boundary.departures, vec!["f3".to_owned()]);
                assert_eq!(rank_boundary.reordered, vec!["f2".to_owned()]);
            }
            other => panic!("expected RankBoundary, got {other:?}"),
        }

        // Case C: Outer Project drops the grain key -> fails closed to UnsupportedDecomposition.
        let dropped_grain_ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Project {
                fields: vec![ProjectedField {
                    alias: "value".to_owned(),
                    expr: Expr::Field {
                        field_id: "value".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                    semantic_type: SemanticType::ExactInt,
                }],
                input: Box::new(QueryNode::Limit {
                    count: 2,
                    input: Box::new(QueryNode::Sort {
                        keys: vec![
                            SortKey {
                                expr: Expr::Field {
                                    field_id: "value".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                direction: SortDirection::Desc,
                                nulls: NullsOrder::Last,
                            },
                            SortKey {
                                expr: Expr::Field {
                                    field_id: "fact_id".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                direction: SortDirection::Asc,
                                nulls: NullsOrder::Last,
                            },
                        ],
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: relation.to_owned(),
                                schema_digest: None,
                            },
                        }),
                    }),
                }),
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        };
        let (left_c, right_c) =
            build_exact_pair_with_ir(&fix, base_spec, &right_files, &dropped_grain_ir, false);
        let report_c = compare_carriers_bytes(
            &left_c.ken_bytes,
            CarrierFormat::Ken,
            &right_c.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("compare dropped-grain ungrouped LIMIT");
        assert_unsupported_decomposition_preserves_originals(&report_c, "rank_boundary");
    }

    /// Regression test (`CR-14`): cross-policy comparison involving a counterfactual branch MUST
    /// bind BOTH `left.scenario_digest` and `right.scenario_digest` into the cross-policy
    /// comparison delta identity so changing only a branch scenario ID (with identical baseline
    /// receipts and resolved Silver rows) produces a distinct `cross_policy_delta.delta_digest`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cross_policy_branch_comparison_binds_scenario_digest_in_delta_identity() {
        let fix = load_fixture();
        let add_ds = &fix.datasets.additive_numeric_delta;

        // Left: observed Binary64FiniteV1 baseline carrier.
        let left_b64 = build_carrier(
            &fix,
            BuildCarrierSpec {
                namespace: &add_ds.namespace,
                relation: &add_ds.relation,
                authorization_scope: &add_ds.authorization_scope,
                files: &add_ds.left_files,
                numeric_profile: NumericProfile::Binary64FiniteV1,
                include_bronze_history_coverage: true,
                mark_external_dependency: false,
                tamper_expected_result_rows: None,
            },
        );

        // Right A & B: two ExactV1 counterfactual branches over the EXACT SAME baseline cut
        // retracting the EXACT SAME assertion (identical baseline receipt & resolved Silver rows),
        // differing ONLY in `scenario_id` -> `scenario_digest`.
        let branch_spec = RetractedBranchSpec {
            namespace: &add_ds.namespace,
            relation: &add_ds.relation,
            authorization_scope: &add_ds.authorization_scope,
            files: &add_ds.left_files,
            retract_fact_id: "r1",
            retract_run: "run-before",
            retract_seq: 1,
        };
        let (_, branch_alpha_ken, branch_inv) =
            build_baseline_and_retracted_branch_carriers_with_scenario(
                &fix,
                branch_spec,
                Some("z02-cr14-scenario-alpha"),
            );
        let (_, branch_beta_ken, _) = build_baseline_and_retracted_branch_carriers_with_scenario(
            &fix,
            branch_spec,
            Some("z02-cr14-scenario-beta"),
        );

        let policy = build_policy(
            &fix,
            &add_ds.namespace,
            &add_ds.relation,
            &add_ds.authorization_scope,
            &[left_b64.inventory_digest.clone(), branch_inv],
            DiagnosticDisclosurePolicy::FullInternal,
        );
        let mapping = PolicyComparisonMapping {
            version: POLICY_MAPPING_VERSION.to_owned(),
            mapping_id: "map-cr14-b64-to-exact-branch".to_owned(),
            approved: true,
            rationale: "explicit cross-policy comparison against counterfactual branch".to_owned(),
            expected_left_numeric_profile_id: Some(KEN_BINARY64_PROFILE_ID.to_owned()),
            expected_right_numeric_profile_id: Some(EXACT_PROFILE_ID.to_owned()),
            allow_query_ir_change: true,
            allow_catalog_change: true,
            allow_numeric_profile_change: true,
            allow_execution_profile_change: false,
            allow_scope_change: false,
        };
        let opts = ComparisonOptions {
            policy_mapping: Some(mapping),
            ..ComparisonOptions::default()
        };

        let rep_alpha = compare_carriers_bytes(
            &left_b64.ken_bytes,
            CarrierFormat::Ken,
            &branch_alpha_ken,
            CarrierFormat::Ken,
            &policy,
            &opts,
        )
        .expect("compare left vs branch alpha");
        let rep_beta = compare_carriers_bytes(
            &left_b64.ken_bytes,
            CarrierFormat::Ken,
            &branch_beta_ken,
            CarrierFormat::Ken,
            &policy,
            &opts,
        )
        .expect("compare left vs branch beta");

        assert_eq!(
            rep_alpha.facts.comparison_status,
            ComparisonStatus::CrossPolicyMapped
        );
        assert_eq!(
            rep_beta.facts.comparison_status,
            ComparisonStatus::CrossPolicyMapped
        );
        assert!(rep_alpha.facts.contains_counterfactual);
        assert!(rep_beta.facts.contains_counterfactual);
        assert_ne!(
            rep_alpha.right.scenario_digest, rep_beta.right.scenario_digest,
            "distinct scenario IDs must yield distinct scenario digests"
        );
        assert_eq!(
            rep_alpha.right.replayed_result_digest, rep_beta.right.replayed_result_digest,
            "both branches retract the same target and have identical resolved rows/output"
        );

        let cp_alpha = rep_alpha
            .facts
            .cross_policy_delta
            .as_ref()
            .expect("alpha cross-policy delta");
        let cp_beta = rep_beta
            .facts
            .cross_policy_delta
            .as_ref()
            .expect("beta cross-policy delta");
        assert_ne!(
            cp_alpha.delta_digest, cp_beta.delta_digest,
            "changing only branch scenario ID must change cross-policy comparison delta_digest"
        );
    }

    /// Regression test (`CR-15`): when two verified carriers share identical base catalog,
    /// query IR, observed cut, and rows, but differ in their verified companion
    /// `ken.evidence-catalog/v1` under an approved `allow_catalog_change` mapping, cross-policy
    /// comparison MUST record `evidenceCatalogDigest` in `policy_changes`, set
    /// `has_definition_change = true` and `is_zero_delta = false`, include `"definition_change"`
    /// in `attributions`, and reflect the difference in `delta_digest`, while rejecting any
    /// unverified/tampered companion evidence catalog.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cross_policy_companion_evidence_catalog_diff_sets_definition_change_and_nonzero_delta() {
        let fix = load_fixture();
        let e19 = &fix.datasets.e19_evidence_only;

        let spec = BuildCarrierSpec {
            namespace: &e19.namespace,
            relation: &e19.relation,
            authorization_scope: &e19.authorization_scope,
            files: &e19.left_files,
            numeric_profile: NumericProfile::ExactV1,
            include_bronze_history_coverage: true,
            mark_external_dependency: false,
            tamper_expected_result_rows: None,
        };
        let left_non_null = build_carrier_with_ir(&fix, spec, None, false);
        let right_nullable = build_carrier_with_ir(&fix, spec, None, true);

        let policy = build_policy(
            &fix,
            &e19.namespace,
            &e19.relation,
            &e19.authorization_scope,
            &[
                left_non_null.inventory_digest.clone(),
                right_nullable.inventory_digest.clone(),
            ],
            DiagnosticDisclosurePolicy::FullInternal,
        );

        // 1. Without a mapping, differing companion evidence catalog fails closed.
        let unmapped = compare_carriers_bytes(
            &left_non_null.ken_bytes,
            CarrierFormat::Ken,
            &right_nullable.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions::default(),
        )
        .expect("unmapped evidence-catalog diff returns refusal");
        assert_eq!(
            unmapped.facts.comparison_status,
            ComparisonStatus::PolicyMappingRequired
        );
        assert!(
            unmapped
                .facts
                .refusals
                .iter()
                .any(|r| r.code == "INCOMPATIBLE_EVIDENCE_CATALOG")
        );

        // 2. With approved allow_catalog_change mapping, cross-policy view MUST reflect the
        //    companion evidence-catalog change as a non-zero definition change!
        let catalog_mapping = PolicyComparisonMapping {
            version: POLICY_MAPPING_VERSION.to_owned(),
            mapping_id: "map-cr15-evidence-catalog".to_owned(),
            approved: true,
            rationale: "explicit mapping for nullable companion evidence-catalog update".to_owned(),
            expected_left_numeric_profile_id: Some(EXACT_PROFILE_ID.to_owned()),
            expected_right_numeric_profile_id: Some(EXACT_PROFILE_ID.to_owned()),
            allow_query_ir_change: false,
            allow_catalog_change: true,
            allow_numeric_profile_change: false,
            allow_execution_profile_change: false,
            allow_scope_change: false,
        };
        let mapped = compare_carriers_bytes(
            &left_non_null.ken_bytes,
            CarrierFormat::Ken,
            &right_nullable.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions {
                policy_mapping: Some(catalog_mapping.clone()),
                ..ComparisonOptions::default()
            },
        )
        .expect("mapped evidence-catalog comparison");
        assert_eq!(
            mapped.facts.comparison_status,
            ComparisonStatus::CrossPolicyMapped
        );
        let cp = mapped
            .facts
            .cross_policy_delta
            .as_ref()
            .expect("cross_policy_delta");
        assert_eq!(
            cp.left_policy_identity.catalog_digest, cp.right_policy_identity.catalog_digest,
            "base catalog digest must be identical"
        );
        assert_ne!(
            cp.left_policy_identity.evidence_catalog_digest,
            cp.right_policy_identity.evidence_catalog_digest,
            "companion evidence catalog digest must differ"
        );
        assert!(
            !cp.is_zero_delta,
            "accepted companion evidence-catalog difference must set is_zero_delta = false"
        );
        assert!(
            cp.has_definition_change,
            "accepted companion evidence-catalog difference must set has_definition_change = true"
        );
        assert!(!cp.has_observation_delta);
        assert!(
            cp.attributions.iter().any(|a| a == "definition_change"),
            "attributions must include definition_change, got {:?}",
            cp.attributions
        );
        assert!(
            cp.policy_changes.iter().any(|c| {
                c.dimension == "evidenceCatalogDigest"
                    && c.category == "definition_change"
                    && c.from == cp.left_policy_identity.evidence_catalog_digest
                    && c.to == cp.right_policy_identity.evidence_catalog_digest
            }),
            "policy_changes must record evidenceCatalogDigest difference, got {:?}",
            cp.policy_changes
        );

        // Comparing in reverse direction must yield a distinct delta_digest (binding from/to).
        let mapped_rev = compare_carriers_bytes(
            &right_nullable.ken_bytes,
            CarrierFormat::Ken,
            &left_non_null.ken_bytes,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions {
                policy_mapping: Some(catalog_mapping.clone()),
                ..ComparisonOptions::default()
            },
        )
        .expect("reverse mapped evidence-catalog comparison");
        assert_ne!(
            cp.delta_digest,
            mapped_rev
                .facts
                .cross_policy_delta
                .as_ref()
                .expect("rev cp")
                .delta_digest,
            "evidenceCatalogDigest change direction must be bound in cross-policy delta_digest"
        );

        // 3. Unverified/tampered companion evidence catalog MUST fail side verification and never
        //    be accepted as a mapped catalog difference.
        let tampered_entries: Vec<BundleEntryInputV2> = right_nullable
            .entries
            .iter()
            .cloned()
            .map(|e| match e {
                BundleEntryInputV2::Embedded {
                    role: BundleRoleV2::EvidenceCatalog,
                    path,
                    ..
                } => {
                    let (_, alt_ev_cat, _, _) = build_catalog_pair_with_nullability(
                        &e19.relation,
                        NumericProfile::ExactV1,
                        false,
                    );
                    let bytes = canonicalize_value_jcs(
                        &serde_json::to_value(&alt_ev_cat).expect("alt ev json"),
                    )
                    .expect("alt ev jcs");
                    BundleEntryInputV2::Embedded {
                        role: BundleRoleV2::EvidenceCatalog,
                        path,
                        bytes,
                    }
                }
                other => other,
            })
            .collect();
        let tampered_bundle = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            tampered_entries,
            BundleLimitsV2::default(),
        )
        .expect("export tampered ev catalog bundle");
        let tampered_ken =
            encode_carrier_v2(&tampered_bundle, BundleLimitsV2::default()).expect("encode");

        let tampered_res = compare_carriers_bytes(
            &left_non_null.ken_bytes,
            CarrierFormat::Ken,
            &tampered_ken,
            CarrierFormat::Ken,
            &policy,
            &ComparisonOptions {
                policy_mapping: Some(catalog_mapping),
                ..ComparisonOptions::default()
            },
        )
        .expect("tampered evidence catalog returns structured refusal");
        assert_eq!(
            tampered_res.facts.comparison_status,
            ComparisonStatus::SideVerificationFailed
        );
        assert!(tampered_res.facts.cross_policy_delta.is_none());
    }
}
