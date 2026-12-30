//! Acceptance contract tests for `T03` — Execute the full admitted query over
//! re-resolved rows (`RFC 13`, `PR03`, `EF06`, `flyingrobots/ken#95`).
//!
//! Structured into `ken_t03_contract::golden` and `ken_t03_contract::boundary`
//! (plus deterministic stress/cancellation/budget probes) so
//! `cargo test --test ken_t03_contract`, `cargo test ken_t03_contract::golden`,
//! and `cargo test ken_t03_contract::boundary` run the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t03_contract {
    use std::cell::{Cell, RefCell};
    use std::cmp::Ordering;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageDecisionStatus,
        CoverageManifest, CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind,
        EvidenceLimits, EvidenceSubject, ObservationKind, ObservedColumn, OrderSemantics,
        PopulationDomain, SegmentDescriptor, TypedFieldRef, WitnessCheckResult,
        manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintLimits;
    use ken_compiler::operations::{
        DEFAULT_SOURCE_REHEARSAL_VERSION, OperationAdmissionOutcome, OperationAdmissionRequest,
        OperationAdmissionToken, OperationEvidenceBundle, OperationFootprintVariant,
        SourceHistoryInventory, SourceHistoryRole, SourceRehearsalSpec, SourceRetractionTarget,
        SourceRoleCoverageState, SourceRoleEntry, admit_operation,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
        TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AdmittedPlan, AggregateOp, AudienceGrant, CheckedAuthorization, CompareOp,
        ConsumerDiagnostic, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
        DiagnosticDisclosurePolicy, Expr, FieldMeta, GroupKey, Layer, LiteralValue, Measure,
        MeasureLaw, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationMeta, RelationRef,
        SemanticType, SortDirection, SortKey, query_ir_digest_hex,
    };
    use ken_exec::{
        BranchCutProvider, BranchExecError, BranchExecutionCounts, BranchExecutionOutcome,
        BranchRefusalReason, BranchRelationSchema, CounterfactualOverlay, CutProvider, ExecContext,
        ExecError, ExecutionMetadata, ObservationEquivalenceClaim, ParleyBranchRequest,
        PlanOperatorStep, ResolvedBranchRequest, Row, ScanSpyFault, ScanSpyProvider, Value,
        build_observed_values, canonical_result_digest_hex, compare_rows_values_and_derivation,
        decode_silver_rows, emit_derivation_receipt, execute_resolved_scenario_branch,
        execute_with_budget, format_silver_evidence_ref, orchestrate_parley_scenario_branch,
        rehearse_with_policy_filter, replay_baseline_with_withheld_expected, trace_query_plan,
        verify_replayed_baseline,
    };
    use ken_history::{
        Assertion, AssertionId, AssertionKind, AssertionOverlay, AssertionOverlayTarget,
        AuthoritativeInventory, CaptureInput, CutFileSource, CutManifest, OverlayBinding,
        PARLEY_PROVIDER_KIND, ScenarioResolutionBudget, ScenarioResolutionRequest,
        build_source_history_inventory_from_cut, capture_manifest,
        compute_assertion_overlay_digest, compute_inventory_scope_digest, parse_assertion,
        pin_authoritative_inventory, resolve_parley_scenario, resolve_verified_cut,
        scan_verified_cut,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactError, ExactTracker, NumericProfile,
        profile_digest_hex,
    };
    use parley_vous_core::digest::sha256_hex;
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{
        Access, ByteWindow, Filesystem, FsError, FsErrorKind, IfAbsent, Metadata, UnixNanos,
    };
    use serde::Deserialize;
    use serde_json::Value as JsonValue;

    const FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr03_ranked_branch_execution.json");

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
        total: i64,
        fact_id: String,
        run: String,
        seq: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RankedDataset {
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
    struct SimpleDataset {
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
        #[serde(default)]
        filter_threshold: Option<i64>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr03Datasets {
        ranked151210: RankedDataset,
        e19_unchanged_value: RankedDataset,
        empty_after_retraction: SimpleDataset,
        filter_crossing_to_empty: SimpleDataset,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr03Fixture {
        provider: String,
        authority_id: String,
        datasets: Pr03Datasets,
    }

    struct MountedDataset {
        fs: MemoryFilesystem,
        root: String,
        provider: String,
        namespace: String,
        relation: String,
        authorization_scope: String,
        inventory: AuthoritativeInventory,
        manifest: CutManifest,
        cut_id: String,
        scope_digest: String,
        source_history: SourceHistoryInventory,
        source_digests: BTreeMap<String, (Vec<u8>, String)>,
    }

    struct AdmittedBranchHarness {
        ir: QueryIr,
        plan: AdmittedPlan,
        schema: BranchRelationSchema,
        exec_ctx: ExecContext,
        overlay: AssertionOverlay,
        source_token: OperationAdmissionToken,
        query_token: OperationAdmissionToken,
        baseline_receipt: ken_exec::DerivationReceipt,
        baseline_output_rows: Vec<Row>,
    }

    fn load_fixture() -> Pr03Fixture {
        serde_json::from_str(FIXTURE_JSON).expect("parse PR03 fixture JSON")
    }

    fn snapshot_source_files(
        fs: &MemoryFilesystem,
        root: &str,
        logical_names: &[String],
    ) -> BTreeMap<String, (Vec<u8>, String)> {
        let mut out = BTreeMap::new();
        for name in logical_names {
            let path = format!("{root}/{name}");
            let meta = fs.metadata(&path).expect("stat source file");
            let len = u32::try_from(meta.byte_len()).expect("len fits u32");
            let bytes = fs
                .read_at(&path, ByteWindow::new(0, len))
                .expect("read source file bytes");
            let digest = sha256_hex(&bytes);
            out.insert(name.clone(), (bytes, digest));
        }
        out
    }

    fn mount_files(
        root: &str,
        provider: &str,
        authority_id: &str,
        namespace: &str,
        relation: &str,
        authorization_scope: &str,
        files: &[FixtureFile],
    ) -> MountedDataset {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut inputs = Vec::new();
        let mut names = Vec::new();

        for file in files {
            let path = format!("{root}/{}", file.logical_name);
            if let Some((parent, _)) = path.rsplit_once('/')
                && !parent.is_empty()
            {
                fs.create_dir_all(parent, Access::Default)
                    .expect("create parent dir");
            }
            let mut bytes = Vec::new();
            for line in &file.lines {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
            }
            fs.create_new(&path, &bytes, Access::Default)
                .expect("create fixture file");
            inputs.push(CaptureInput {
                logical_name: file.logical_name.clone(),
                path,
                source: file.source,
            });
            names.push(file.logical_name.clone());
        }

        let inventory = pin_authoritative_inventory(&fs, namespace, authority_id, &inputs)
            .expect("pin authoritative inventory");
        let manifest = capture_manifest(&fs, namespace, &inputs).expect("capture manifest");
        let scanned = scan_verified_cut(&fs, root, &manifest).expect("scan cut");
        let scope_digest = compute_inventory_scope_digest(&inventory.digest, authorization_scope)
            .expect("compute scope digest");
        let source_history =
            build_source_history_inventory_from_cut(&fs, root, &inventory, &manifest, relation)
                .expect("build source history inventory");
        let source_digests = snapshot_source_files(&fs, root, &names);

        MountedDataset {
            fs,
            root: root.to_owned(),
            provider: provider.to_owned(),
            namespace: namespace.to_owned(),
            relation: relation.to_owned(),
            authorization_scope: authorization_scope.to_owned(),
            inventory,
            manifest,
            cut_id: scanned.cut_id,
            scope_digest,
            source_history,
            source_digests,
        }
    }

    fn group_value_schema(relation: &str) -> BranchRelationSchema {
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

    fn relation_catalog(relation: &str) -> BTreeMap<String, RelationMeta> {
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
                additive_across: BTreeSet::from(["group".to_owned(), "fact_id".to_owned()]),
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

    fn ranked_top_k_query_ir(relation: &str, min_value: Option<i64>, limit: u64) -> QueryIr {
        let scan = QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: relation.to_owned(),
                schema_digest: None,
            },
        };
        let after_filter = match min_value {
            Some(threshold) => QueryNode::Filter {
                input: Box::new(scan),
                predicate: Expr::Compare {
                    cmp: CompareOp::Gte,
                    left: Box::new(Expr::Field {
                        field_id: "value".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::ExactInt(threshold.to_string()),
                    }),
                },
            },
            None => scan,
        };
        let grouped = QueryNode::Group {
            input: Box::new(after_filter),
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
        let limited = QueryNode::Limit {
            input: Box::new(sorted),
            count: limit,
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: limited,
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        }
    }

    fn grouped_sum_query_ir(relation: &str, min_value: Option<i64>) -> QueryIr {
        let scan = QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: relation.to_owned(),
                schema_digest: None,
            },
        };
        let after_filter = match min_value {
            Some(threshold) => QueryNode::Filter {
                input: Box::new(scan),
                predicate: Expr::Compare {
                    cmp: CompareOp::Gte,
                    left: Box::new(Expr::Field {
                        field_id: "value".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::ExactInt(threshold.to_string()),
                    }),
                },
            },
            None => scan,
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Group {
                input: Box::new(after_filter),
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
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        }
    }

    fn scalar_agg_query_ir(
        relation: &str,
        min_value: Option<i64>,
        measures: Vec<Measure>,
    ) -> QueryIr {
        let scan = QueryNode::Scan {
            relation: RelationRef {
                layer: Layer::Silver,
                name: relation.to_owned(),
                schema_digest: None,
            },
        };
        let after_filter = match min_value {
            Some(threshold) => QueryNode::Filter {
                input: Box::new(scan),
                predicate: Expr::Compare {
                    cmp: CompareOp::Gte,
                    left: Box::new(Expr::Field {
                        field_id: "value".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    right: Box::new(Expr::Literal {
                        value: LiteralValue::ExactInt(threshold.to_string()),
                    }),
                },
            },
            None => scan,
        };
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Group {
                input: Box::new(after_filter),
                keys: Vec::new(),
                measures,
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn mint_f08_tokens(
        mounted: &MountedDataset,
        ir: &QueryIr,
        overlay: &AssertionOverlay,
        source_history_override: Option<&SourceHistoryInventory>,
    ) -> (
        OperationAdmissionToken,
        OperationAdmissionToken,
        String,
        String,
    ) {
        let audience = "audience:t03-test".to_owned();
        let base_cat = "3".repeat(64);
        let comp_cat = "4".repeat(64);
        let catalog_pair =
            PinnedCatalogPair::new(base_cat.clone(), comp_cat.clone()).expect("catalog pair");

        let issuer_id = "ken.trusted-attester/v1";
        let verifier_id = "ken.verifier/v1";
        let key_id = "key-t03-active";
        let secret_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(key_id, KEN_HMAC_SHA256_ALG, secret_hex)
            .expect("register key");

        let mut snap = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "snap-t03".to_owned(),
            valid_from: "2026-01-01T00:00:00Z".to_owned(),
            valid_until: "2026-12-31T23:59:59Z".to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: issuer_id.to_owned(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![
                        AuthorityKind::Attested,
                        AuthorityKind::Reconstructed,
                    ],
                    allowed_verifier_profiles: vec![verifier_id.to_owned()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![mounted.namespace.clone()],
                    allowed_audiences: vec![audience.clone()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![mounted.relation.clone()],
                    allowed_claim_kinds: vec![
                        CompletenessKind::CompleteRelation,
                        CompletenessKind::ResolutionHistory,
                    ],
                    allowed_scope_digests: Vec::new(),
                },
                pinned_keys: vec![TrustedKey {
                    key_id: key_id.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2026-12-31T23:59:59Z".to_owned()),
                revoked: false,
            }],
            revoked_issuers: vec![],
            revoked_key_ids: vec![],
            snapshot_digest: None,
        };
        let trust_digest = trust_snapshot_digest_hex(&snap).expect("trust digest");
        snap.snapshot_digest = Some(trust_digest.clone());

        let scope_binding =
            ScopeBinding::new(&audience, &mounted.authorization_scope).expect("scope binding");
        let num_digest = profile_digest_hex(NumericProfile::ExactV1).expect("num digest");
        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: mounted.namespace.clone(),
            native_cut_digest: mounted.cut_id.clone(),
            resolver_version: "ken.resolver/v1".to_owned(),
            catalog_digest: base_cat.clone(),
            evidence_catalog_digest: Some(comp_cat.clone()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: num_digest,
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope_binding.scope_digest().to_owned(),
        };

        let mut scope_overlay_binding = overlay.binding().clone();
        scope_binding
            .scope_digest()
            .clone_into(&mut scope_overlay_binding.scope_digest);
        let bound_overlay = AssertionOverlay::new(
            overlay.scenario_id(),
            scope_overlay_binding,
            overlay.targets().to_vec(),
        )
        .expect("rebind overlay to F08 scope digest");
        let overlay_digest =
            compute_assertion_overlay_digest(&bound_overlay).expect("overlay digest");

        let mut store =
            CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, &mounted.namespace, &mounted.cut_id)
                .expect("cut store");
        let sample_rows = vec![SegmentRow {
            values: BTreeMap::from([
                ("group".to_owned(), CanonicalValue::String("g1".to_owned())),
                (
                    "value".to_owned(),
                    CanonicalValue::ExactInt(ken_canon::ExactInt::parse("15").expect("15")),
                ),
            ]),
        }];
        let src_hist = source_history_override.unwrap_or(&mounted.source_history);
        let (silver_digest, silver_len) = store
            .register_segment_rows("seg-silver", sample_rows.clone())
            .expect("register silver");
        let bronze_digest = src_hist
            .canonical_digest_hex()
            .expect("source history digest");
        let bronze_len = silver_len;
        store
            .register_verified_segment("seg-bronze", &bronze_digest, sample_rows)
            .expect("register bronze");

        let unrestricted_domain = PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        };

        let make_claim_input =
            |wid: &str, layer: Layer, claim_kind: CompletenessKind, content_digest: &str| {
                let mut w = CoverageWitness {
                    format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                    witness_id: wid.to_owned(),
                    subject: subject.clone(),
                    layer,
                    relation: mounted.relation.clone(),
                    claim_kind,
                    domain: unrestricted_domain.clone(),
                    check_result: WitnessCheckResult::Verified,
                    covered_content_digests: vec![content_digest.to_owned()],
                    check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                    authority_ref: AuthorityRef {
                        authority_kind: AuthorityKind::Attested,
                        issuer_id: issuer_id.to_owned(),
                        verifier_profile_id: verifier_id.to_owned(),
                        trust_snapshot_digest: Some(trust_digest.clone()),
                        valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                        valid_until: Some("2026-12-31T23:59:59Z".to_owned()),
                    },
                    instantiated_requirement_digest: None,
                    derivation_digest: None,
                    witness_digest: None,
                    signatures: vec![],
                    metadata: None,
                };
                let wd = witness_digest_hex(&w).expect("wd");
                w.witness_digest = Some(wd.clone());
                let att = OfflineTrustVerifier::sign_attestation(
                    &w,
                    &trust_digest,
                    &audience,
                    key_id,
                    KEN_HMAC_SHA256_ALG,
                    secret_hex,
                )
                .expect("sign witness");
                (
                    wd,
                    ClaimVerificationInput {
                        witness: w,
                        proof: WitnessProof::Attestation(att),
                    },
                )
            };

        let (silver_wd, silver_claim) = make_claim_input(
            "w-silver",
            Layer::Silver,
            CompletenessKind::CompleteRelation,
            &silver_digest,
        );
        let (bronze_wd, bronze_claim) = make_claim_input(
            "w-bronze",
            Layer::Bronze,
            CompletenessKind::ResolutionHistory,
            &bronze_digest,
        );

        let fields = group_value_schema(&mounted.relation).fields;
        let make_seg = |id: &str, layer: Layer, kind: CompletenessKind, d: String, len: u64| {
            SegmentDescriptor {
                segment_id: id.to_owned(),
                layer,
                relation: mounted.relation.clone(),
                grain: vec!["group".to_owned()],
                fields: fields.clone(),
                domain: unrestricted_domain.clone(),
                temporal_axis: None,
                completeness_kind: kind,
                content_ref: ContentRef::Local {
                    content_digest: d,
                    byte_length: len,
                },
            }
        };
        let mut cov_manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments: vec![
                make_seg(
                    "seg-bronze",
                    Layer::Bronze,
                    CompletenessKind::ResolutionHistory,
                    bronze_digest,
                    bronze_len,
                ),
                make_seg(
                    "seg-silver",
                    Layer::Silver,
                    CompletenessKind::CompleteRelation,
                    silver_digest,
                    silver_len,
                ),
            ],
            coverage_claims: vec![
                CoverageClaim {
                    claim_id: "claim:bronze".to_owned(),
                    segment_id: "seg-bronze".to_owned(),
                    witness_digest: Some(bronze_wd),
                    establishment_kind: EstablishmentKind::Attested,
                },
                CoverageClaim {
                    claim_id: "claim:silver".to_owned(),
                    segment_id: "seg-silver".to_owned(),
                    witness_digest: Some(silver_wd),
                    establishment_kind: EstablishmentKind::Attested,
                },
            ],
            issuer_id: issuer_id.to_owned(),
            verifier_profile_id: verifier_id.to_owned(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        cov_manifest.manifest_digest = Some(manifest_digest_hex(&cov_manifest).expect("md"));
        let claim_inputs = BTreeMap::from([
            ("claim:bronze".to_owned(), bronze_claim),
            ("claim:silver".to_owned(), silver_claim),
        ]);

        let catalog = relation_catalog(&mounted.relation);
        let field_types = BTreeMap::new();
        let disjoint = BTreeSet::new();
        let auth = CheckedAuthorization {
            audience,
            grant: AudienceGrant::Entitled,
            population_scope: mounted.authorization_scope.clone(),
            authorized_relations: BTreeSet::from([mounted.relation.clone()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        };
        let config = CoverageSolverConfig {
            admission_policy_digest: "6".repeat(64),
            trust_profile_digest: trust_digest,
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let eval_time = UtcTimestamp::parse("2026-06-15T12:00:00Z").expect("eval time");

        let resolved_baseline = resolve_verified_cut(&mounted.fs, &mounted.root, &mounted.manifest)
            .expect("resolve baseline");
        let competing: Vec<String> = resolved_baseline
            .rows
            .iter()
            .map(|r| r.fact_id.clone())
            .collect();
        let rehearsal_variant = OperationFootprintVariant::SourceRehearsal {
            spec: SourceRehearsalSpec {
                baseline_subject: subject.clone(),
                scenario_id: bound_overlay.scenario_id().to_owned(),
                scenario_digest: overlay_digest,
                explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
                targets: bound_overlay
                    .targets()
                    .iter()
                    .map(|t| SourceRetractionTarget {
                        fact_id: t.fact_id().to_owned(),
                        run: t.run().to_owned(),
                        seq: t.seq(),
                    })
                    .collect(),
                competing_fact_ids: competing,
            },
        };
        let source_req = OperationAdmissionRequest {
            ir,
            variant: &rehearsal_variant,
            catalog: &catalog,
            catalog_pair: &catalog_pair,
            field_types: &field_types,
            evidence: OperationEvidenceBundle::SingleSubject {
                manifest: &cov_manifest,
                claim_inputs: &claim_inputs,
                content_adapter: &store,
                source_history: Some(src_hist),
            },
            trust_snapshot: &snap,
            authorization: &auth,
            evaluation_time: eval_time,
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &config,
        };
        let source_token = match admit_operation(&source_req, &verifier) {
            OperationAdmissionOutcome::Admitted(tok) => *tok,
            other => panic!("expected SourceRehearsal admission, got {other:?}"),
        };

        let query_variant = OperationFootprintVariant::ValueQuery {
            subject,
            requested_observations: vec![ObservationKind::Values],
        };
        let query_req = OperationAdmissionRequest {
            variant: &query_variant,
            evidence: OperationEvidenceBundle::SingleSubject {
                manifest: &cov_manifest,
                claim_inputs: &claim_inputs,
                content_adapter: &store,
                source_history: None,
            },
            ..source_req
        };
        let query_token = match admit_operation(&query_req, &verifier) {
            OperationAdmissionOutcome::Admitted(tok) => *tok,
            other => panic!("expected ValueQuery admission, got {other:?}"),
        };

        (
            source_token,
            query_token,
            base_cat,
            scope_binding.scope_digest().to_owned(),
        )
    }

    fn build_harness(
        mounted: &MountedDataset,
        ir: QueryIr,
        scenario_id: &str,
        targets: &[FixtureTarget],
    ) -> AdmittedBranchHarness {
        build_harness_with_history(mounted, ir, scenario_id, targets, None)
    }

    fn build_harness_with_history(
        mounted: &MountedDataset,
        ir: QueryIr,
        scenario_id: &str,
        targets: &[FixtureTarget],
        source_history_override: Option<&SourceHistoryInventory>,
    ) -> AdmittedBranchHarness {
        let overlay_targets: Vec<AssertionOverlayTarget> = targets
            .iter()
            .map(|t| AssertionOverlayTarget::new(&t.fact_id, &t.run, t.seq).expect("target"))
            .collect();
        let initial_overlay = AssertionOverlay::new(
            scenario_id,
            OverlayBinding {
                base_cut_digest: mounted.cut_id.clone(),
                provider: mounted.provider.clone(),
                namespace: mounted.namespace.clone(),
                relation: mounted.relation.clone(),
                scope_digest: mounted.scope_digest.clone(),
            },
            overlay_targets.clone(),
        )
        .expect("initial overlay");

        let (source_token, query_token, base_cat, f08_scope_digest) =
            mint_f08_tokens(mounted, &ir, &initial_overlay, source_history_override);

        let overlay = AssertionOverlay::new(
            scenario_id,
            OverlayBinding {
                base_cut_digest: mounted.cut_id.clone(),
                provider: mounted.provider.clone(),
                namespace: mounted.namespace.clone(),
                relation: mounted.relation.clone(),
                scope_digest: f08_scope_digest,
            },
            overlay_targets,
        )
        .expect("bound overlay");

        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: mounted.cut_id.clone(),
            catalog_digest: base_cat,
            obligations: Vec::new(),
        };
        let schema = group_value_schema(&mounted.relation);
        let exec_ctx = ExecContext::with_scopes([mounted.relation.clone()]);

        // Compute observed baseline independently via resolve_verified_cut + execute_with_budget.
        let resolved_baseline = resolve_verified_cut(&mounted.fs, &mounted.root, &mounted.manifest)
            .expect("resolve baseline");
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let decoded_baseline =
            decode_silver_rows(&resolved_baseline.rows, &schema, &mut tracker, &exec_ctx)
                .expect("decode baseline rows");
        let baseline_provider =
            BranchCutProvider::for_baseline(&mounted.cut_id, &mounted.relation, decoded_baseline);
        let baseline_output_rows = execute_with_budget(
            &plan,
            &ir,
            &baseline_provider,
            &exec_ctx,
            ExactBudget::default(),
        )
        .expect("execute observed baseline");
        let baseline_receipt = emit_derivation_receipt(
            &plan,
            &ir,
            &exec_ctx,
            &baseline_output_rows,
            ExecutionMetadata {
                invocation_id: "baseline-observed-1".to_owned(),
                physical_plan_id: "plan-v1".to_owned(),
                elapsed_ms: 1,
                cache_hit: false,
            },
        )
        .expect("emit baseline receipt");

        AdmittedBranchHarness {
            ir,
            plan,
            schema,
            exec_ctx,
            overlay,
            source_token,
            query_token,
            baseline_receipt,
            baseline_output_rows,
        }
    }

    struct RefRow {
        group: Option<String>,
        total: Option<i128>,
        evidence_refs: Vec<String>,
    }

    /// Independent reference model rebuilding Parley-vous resolution + filter + group + sort + limit
    /// from raw Bronze JSONL without calling `ken_exec::branch` orchestration.
    #[allow(clippy::too_many_lines)]
    fn independent_reference_rebuild(
        files: &[FixtureFile],
        retract_targets: &[(String, String, u64)],
        min_value: Option<i64>,
        grouped: bool,
        limit: Option<usize>,
    ) -> Vec<RefRow> {
        let mut assertions: Vec<(Assertion, String)> = Vec::new();
        for f in files {
            for line in &f.lines {
                let raw_bytes = line.as_bytes();
                let ev_sha = sha256_hex(raw_bytes);
                let parsed_json: JsonValue = serde_json::from_str(line).expect("json line");
                let run = parsed_json["run"].as_str().unwrap().to_owned();
                let seq = parsed_json["seq"].as_u64().unwrap();
                let fact_id = parsed_json["fact_id"].as_str().unwrap().to_owned();
                let eff = parsed_json["effective_at"].as_i64().unwrap();
                let obs = parsed_json["observed_at"].as_i64().unwrap();
                let kind = match parsed_json["kind"].as_str().unwrap() {
                    "assert" => AssertionKind::Assert {
                        payload: parsed_json["payload"].clone(),
                    },
                    "tombstone" => AssertionKind::Tombstone,
                    "retract" => AssertionKind::Retract {
                        target: AssertionId::new(
                            parsed_json["target"]["run"].as_str().unwrap(),
                            parsed_json["target"]["seq"].as_u64().unwrap(),
                        ),
                    },
                    other => panic!("unexpected kind {other}"),
                };
                // Compute canonical evidence_sha256 matching ken-history::scan (JCS of record).
                let canonical_sha = {
                    let mut fs = MemoryFilesystem::new(UnixNanos::new(1));
                    fs.create_dir_all("/r", Access::Default).unwrap();
                    let mut b = line.as_bytes().to_vec();
                    b.push(b'\n');
                    fs.create_new("/r/x.jsonl", &b, Access::Default).unwrap();
                    let m = capture_manifest(
                        &fs,
                        "ref",
                        &[CaptureInput {
                            logical_name: "x.jsonl".to_owned(),
                            path: "/r/x.jsonl".to_owned(),
                            source: CutFileSource::History,
                        }],
                    )
                    .unwrap();
                    let sc = scan_verified_cut(&fs, "/r", &m).unwrap();
                    parse_assertion(&sc.records[0]).unwrap().evidence_sha256
                };
                let _ = ev_sha;
                assertions.push((
                    Assertion {
                        id: AssertionId::new(run, seq),
                        fact_id,
                        kind,
                        effective_at: eff,
                        observed_at: obs,
                        evidence_sha256: canonical_sha.clone(),
                    },
                    canonical_sha,
                ));
            }
        }

        let mut excluded: BTreeSet<AssertionId> = BTreeSet::new();
        for (a, _) in &assertions {
            if let AssertionKind::Retract { target } = &a.kind {
                excluded.insert(target.clone());
            }
        }
        for (_, r, s) in retract_targets {
            excluded.insert(AssertionId::new(r.clone(), *s));
        }

        let mut by_fact: BTreeMap<String, Vec<&Assertion>> = BTreeMap::new();
        for (a, _) in &assertions {
            by_fact.entry(a.fact_id.clone()).or_default().push(a);
        }

        let mut active_rows: Vec<(String, i128, String)> = Vec::new();
        for (fid, group) in by_fact {
            let winner = group
                .into_iter()
                .filter(|a| !matches!(a.kind, AssertionKind::Retract { .. }))
                .filter(|a| !excluded.contains(&a.id))
                .max_by(|a, b| {
                    (a.observed_at, a.effective_at, &a.id.run, a.id.seq).cmp(&(
                        b.observed_at,
                        b.effective_at,
                        &b.id.run,
                        b.id.seq,
                    ))
                });
            if let Some(w) = winner
                && let AssertionKind::Assert { payload } = &w.kind
            {
                let g = payload["group"].as_str().unwrap().to_owned();
                let v = i128::from(payload["value"].as_i64().unwrap());
                let ev = format!(
                    "parley:{}:{}:{}@{}",
                    fid, w.id.run, w.id.seq, w.evidence_sha256
                );
                if min_value.is_none_or(|t| v >= i128::from(t)) {
                    active_rows.push((g, v, ev));
                }
            }
        }

        if !grouped {
            if active_rows.is_empty() {
                return vec![RefRow {
                    group: None,
                    total: None,
                    evidence_refs: Vec::new(),
                }];
            }
            let sum: i128 = active_rows.iter().map(|(_, v, _)| *v).sum();
            let evs: Vec<String> = active_rows
                .iter()
                .map(|(_, _, e)| e.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            return vec![RefRow {
                group: None,
                total: Some(sum),
                evidence_refs: evs,
            }];
        }

        let mut groups: BTreeMap<String, (i128, BTreeSet<String>)> = BTreeMap::new();
        for (g, v, ev) in active_rows {
            let entry = groups.entry(g).or_insert((0, BTreeSet::new()));
            entry.0 += v;
            entry.1.insert(ev);
        }

        let mut out: Vec<RefRow> = groups
            .into_iter()
            .map(|(g, (sum, evs))| RefRow {
                group: Some(g),
                total: Some(sum),
                evidence_refs: evs.into_iter().collect(),
            })
            .collect();
        out.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.group.cmp(&b.group)));
        if let Some(k) = limit {
            out.truncate(k);
        }
        out
    }

    /// Oracle: Issue #95 `ken_t03_contract::golden` + RFC 13 §3 (`PR03`, `EF06`).
    ///
    /// Verifies:
    /// 1. Ranked query (`ORDER BY total DESC, group ASC LIMIT 1`): retracting `r1`'s correction
    ///    drops `g1` from 15 to 10, promoting runner-up `g2` (12) to first place with output
    ///    evidence naming `r2` (`parley:r2:run-a:3@...`).
    /// 2. Full operator plan trace (`Scan -> Group -> Project -> Sort -> Limit`) and exact
    ///    execution counts (`baseline=1, branch=1`) without minting an observed cut.
    /// 3. Known failure mode contrast: row-filtering baseline output or running over displayed
    ///    winners loses runner-up `g2` (empty or stale rank `g1 = 10`).
    /// 4. E19 unchanged-value fixture (`150 -> 150`): values-only observation equal while
    ///    evidence and canonical result digest change.
    /// 5. Baseline source bytes in `MemoryFilesystem` remain byte-for-byte unchanged.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn golden() {
        let fixture = load_fixture();

        // 1. Ranked 15 -> 10 vs 12 leader promotion.
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-ranked",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        let outcome = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );

        let executed = outcome
            .as_executed()
            .unwrap_or_else(|| panic!("expected Executed branch, got {outcome:?}"));

        // Counterfactual identity without minting an observed cut.
        assert!(executed.is_counterfactual);
        assert_eq!(executed.scenario_id, ds.scenario_id);
        assert_eq!(executed.base_cut_id, mounted.cut_id);
        assert_eq!(executed.baseline_receipt.cut_digest, mounted.cut_id);
        assert_eq!(executed.resolution_trace.base_cut_id, mounted.cut_id);

        // Exact execution counts and operator plan trace in IR order.
        assert_eq!(
            executed.counts,
            BranchExecutionCounts {
                baseline_executions: 1,
                baseline_provider_scans: 1,
                branch_executions: 1,
                branch_provider_scans: 1,
                baseline_input_rows: 3,
                branch_input_rows: 3,
                baseline_output_rows: 1,
                branch_output_rows: 1,
            }
        );
        assert_eq!(
            executed.plan_trace,
            vec![
                PlanOperatorStep::Scan {
                    layer: Layer::Silver,
                    relation: ds.relation.clone(),
                },
                PlanOperatorStep::Group {
                    key_aliases: vec!["group".to_owned()],
                    measure_aliases: vec!["total".to_owned()],
                },
                PlanOperatorStep::Project {
                    field_aliases: vec!["group".to_owned(), "total".to_owned()],
                },
                PlanOperatorStep::Sort { key_count: 2 },
                PlanOperatorStep::Limit { count: 1 },
            ]
        );
        assert_eq!(executed.plan_trace, trace_query_plan(&harness.ir.root));

        // Baseline winner: g1 = 15 backed by r1 (run-a, 2).
        assert_eq!(executed.baseline_rows.len(), 1);
        assert_eq!(
            executed.baseline_rows[0].fields.get("group"),
            Some(&Value::String(ds.expected_baseline_winner.group.clone()))
        );
        assert_eq!(
            executed.baseline_rows[0].fields.get("total"),
            Some(&Value::ExactInt(
                ExactBigInt::from_i128(
                    i128::from(ds.expected_baseline_winner.total),
                    &ExactTracker::new(ExactBudget::default())
                )
                .unwrap()
            ))
        );
        assert_eq!(executed.baseline_rows[0].evidence_refs.len(), 1);
        assert!(
            executed.baseline_rows[0].evidence_refs[0].starts_with(&format!(
                "parley:{}:{}:{}@",
                ds.expected_baseline_winner.fact_id,
                ds.expected_baseline_winner.run,
                ds.expected_baseline_winner.seq
            )),
            "baseline evidence must name baseline leader: {:?}",
            executed.baseline_rows[0].evidence_refs
        );

        // Branch winner: runner-up g2 = 12 backed by r2 (run-a, 3) — key, value AND evidence changed!
        assert_eq!(executed.branch_rows.len(), 1);
        assert_eq!(
            executed.branch_rows[0].fields.get("group"),
            Some(&Value::String(ds.expected_branch_winner.group.clone()))
        );
        assert_eq!(
            executed.branch_rows[0].fields.get("total"),
            Some(&Value::ExactInt(
                ExactBigInt::from_i128(
                    i128::from(ds.expected_branch_winner.total),
                    &ExactTracker::new(ExactBudget::default())
                )
                .unwrap()
            ))
        );
        assert_eq!(executed.branch_rows[0].evidence_refs.len(), 1);
        let expected_runner_up_prefix = format!(
            "parley:{}:{}:{}@",
            ds.expected_branch_winner.fact_id,
            ds.expected_branch_winner.run,
            ds.expected_branch_winner.seq
        );
        assert!(
            executed.branch_rows[0].evidence_refs[0].starts_with(&expected_runner_up_prefix),
            "branch output evidence must name runner-up r2, got {:?}",
            executed.branch_rows[0].evidence_refs
        );
        assert_eq!(
            executed.branch_lineage_refs,
            executed.branch_rows[0].evidence_refs
        );
        assert_eq!(
            executed.branch_result_digest,
            canonical_result_digest_hex(&executed.branch_rows).unwrap()
        );
        assert_ne!(
            executed.branch_result_digest,
            executed.baseline_receipt.result_digest
        );

        // Independent full-rebuild oracle matches exact key, value, and native evidence ref.
        let targets_ref: Vec<(String, String, u64)> = ds
            .targets
            .iter()
            .map(|t| (t.fact_id.clone(), t.run.clone(), t.seq))
            .collect();
        let ref_rows = independent_reference_rebuild(&ds.files, &targets_ref, None, true, Some(1));
        assert_eq!(ref_rows.len(), 1);
        assert_eq!(ref_rows[0].group.as_deref(), Some("g2"));
        assert_eq!(ref_rows[0].total, Some(12));
        assert_eq!(
            ref_rows[0].evidence_refs,
            executed.branch_rows[0].evidence_refs
        );

        // Known failure mode 1: filtering the baseline LIMIT 1 output loses runner-up g2 completely.
        let row_filter_overlay = CounterfactualOverlay::new("row-filter-comparison")
            .with_retraction(executed.baseline_rows[0].evidence_refs[0].clone());
        let row_filtered = rehearse_with_policy_filter(
            &harness.baseline_receipt,
            &harness.baseline_output_rows,
            &row_filter_overlay,
            |_| true,
            ExecutionMetadata {
                invocation_id: "filter-1".to_owned(),
                physical_plan_id: "filter".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        )
        .expect("row filter rehearsal");
        assert!(
            row_filtered.rehearsed_rows.is_empty(),
            "row-filtering baseline LIMIT 1 drops g1 and loses runner-up g2"
        );

        // Known failure mode 2: preview-only provider with only baseline displayed winner r1 yields stale rank g1=10.
        let preview_only_rows: Vec<Row> = executed
            .branch_silver_rows
            .iter()
            .filter(|r| r.fields.get("group") == Some(&Value::String("g1".to_owned())))
            .cloned()
            .collect();
        let preview_provider = BranchCutProvider::for_counterfactual_branch(
            &mounted.cut_id,
            "preview-only-bug",
            &executed.overlay_digest,
            &mounted.relation,
            preview_only_rows,
        );
        let preview_out = execute_with_budget(
            &harness.plan,
            &harness.ir,
            &preview_provider,
            &harness.exec_ctx,
            ExactBudget::default(),
        )
        .expect("preview execution");
        assert_eq!(
            preview_out[0].fields.get("group"),
            Some(&Value::String("g1".to_owned())),
            "preview-only provider exhibits stale rank bug (g1=10 instead of g2=12)"
        );
        assert_ne!(
            preview_out[0].fields.get("group"),
            executed.branch_rows[0].fields.get("group")
        );

        // Pre-resolved T02 path (`execute_resolved_scenario_branch`) matches end-to-end orchestration identically.
        let t02_outcome = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &ScenarioResolutionRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: Some(&harness.source_token),
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        let resolved_t02 = t02_outcome.as_resolved().expect("T02 resolved scenario");
        let direct_outcome = execute_resolved_scenario_branch(&ResolvedBranchRequest {
            resolved: resolved_t02,
            overlay: &harness.overlay,
            admission_token: &harness.source_token,
            plan: &harness.plan,
            ir: &harness.ir,
            schema: &harness.schema,
            expected_baseline_receipt: &harness.baseline_receipt,
            exec_ctx: &harness.exec_ctx,
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            exec_budget: ExactBudget::default(),
        });
        assert_eq!(
            direct_outcome.as_executed().expect("direct executed"),
            executed
        );

        // Baseline source bytes preserved byte-for-byte in MemoryFilesystem.
        let names: Vec<String> = ds.files.iter().map(|f| f.logical_name.clone()).collect();
        let after_digests = snapshot_source_files(&mounted.fs, &mounted.root, &names);
        assert_eq!(mounted.source_digests, after_digests);

        // 2. E19 unchanged-value, changed-evidence fixture at 150.
        let e19_ds = &fixture.datasets.e19_unchanged_value;
        let e19_mounted = mount_files(
            "/pr03-e19",
            &fixture.provider,
            &fixture.authority_id,
            &e19_ds.namespace,
            &e19_ds.relation,
            &e19_ds.authorization_scope,
            &e19_ds.files,
        );
        let e19_ir = ranked_top_k_query_ir(&e19_ds.relation, None, 1);
        let e19_harness = build_harness(&e19_mounted, e19_ir, &e19_ds.scenario_id, &e19_ds.targets);
        let e19_outcome = orchestrate_parley_scenario_branch(
            &e19_mounted.fs,
            &e19_mounted.root,
            &ParleyBranchRequest {
                inventory: &e19_mounted.inventory,
                manifest: &e19_mounted.manifest,
                overlay: &e19_harness.overlay,
                relation: &e19_mounted.relation,
                authorization_scope: &e19_mounted.authorization_scope,
                source_history: Some(&e19_mounted.source_history),
                admission_token: &e19_harness.source_token,
                plan: &e19_harness.plan,
                ir: &e19_harness.ir,
                schema: &e19_harness.schema,
                expected_baseline_receipt: &e19_harness.baseline_receipt,
                exec_ctx: &e19_harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let e19_exec = e19_outcome.as_executed().expect("E19 executed");
        let obs_schema = vec![
            ObservedColumn {
                name: "group".to_owned(),
                semantic_type: SemanticType::String,
                nullable: false,
                unit: None,
                currency: None,
                temporal_role: None,
            },
            ObservedColumn {
                name: "total".to_owned(),
                semantic_type: SemanticType::ExactInt,
                nullable: false,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
        ];
        let cmp = compare_rows_values_and_derivation(
            &e19_exec.baseline_rows,
            &e19_exec.branch_rows,
            &obs_schema,
            OrderSemantics::Ordered,
            EXACT_PROFILE_ID,
            DEFAULT_EXECUTION_PROFILE,
        )
        .expect("compare E19 values and derivation");
        assert!(cmp.values_comparison.values_equal, "E19 value stays 150");
        assert!(
            !cmp.result_digests_equal,
            "E19 evidence-bound result digest MUST change"
        );
        assert_eq!(
            cmp.claim_summary,
            ObservationEquivalenceClaim::ValuesOnlyEqualDistinctEvidence
        );
        assert!(e19_exec.baseline_rows[0].evidence_refs[0].starts_with("parley:e1:run-e19:2@"));
        assert!(e19_exec.branch_rows[0].evidence_refs[0].starts_with("parley:e1:run-e19:1@"));

        let e19_obs_base = build_observed_values(
            &e19_exec.baseline_rows,
            &obs_schema,
            OrderSemantics::Ordered,
            EXACT_PROFILE_ID,
            DEFAULT_EXECUTION_PROFILE,
        )
        .unwrap();
        let e19_obs_branch = build_observed_values(
            &e19_exec.branch_rows,
            &obs_schema,
            OrderSemantics::Ordered,
            EXACT_PROFILE_ID,
            DEFAULT_EXECUTION_PROFILE,
        )
        .unwrap();
        assert_eq!(
            e19_obs_base.observed_values_digest,
            e19_obs_branch.observed_values_digest
        );

        let e19_names: Vec<String> = e19_ds
            .files
            .iter()
            .map(|f| f.logical_name.clone())
            .collect();
        assert_eq!(
            e19_mounted.source_digests,
            snapshot_source_files(&e19_mounted.fs, &e19_mounted.root, &e19_names)
        );
    }

    /// Oracle: Issue #95 `ken_t03_contract::boundary` + RFC 13 §2–§3.
    ///
    /// Verifies:
    /// 1. Every invalid baseline (tampered `result_digest`, `derivation_digest`, `lineage_refs`,
    ///    `row_count`, `cut_digest`, `query_ir_digest`, `catalog_digest`, `version`,
    ///    `authorized_scope`) starts ZERO branches (`branch_executions == 0`,
    ///    `branch_provider_scans == 0`) and redacts private details under
    ///    `DiagnosticDisclosurePolicy::RedactedGeneric`.
    /// 2. Empty grouped input emits 0 rows, scalar `COUNT(*)` emits `0`, and scalar `SUM(value)`
    ///    emits `NULL` — tested BOTH when all assertions are retracted AND when `WHERE` filtering
    ///    drops all rows after retracting a correction.
    /// 3. Authority is checked BEFORE target lookup (value-only `Query` token rejected with
    ///    `0` baseline and `0` branch executions even with a nonexistent target).
    /// 4. Incomplete prefix yields `RequiresEvidence` with `0` executions (`EF06` / `PR02`).
    /// 5. Invalid overlay target after valid baseline starts ZERO branches (`baseline=1, branch=0`).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn boundary() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-boundary",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        // --- Part 1: Invalid baseline mutations MUST start ZERO branches ---
        let mut bad_result = harness.baseline_receipt.clone();
        bad_result.result_digest = "0".repeat(64);

        let mut bad_derivation = harness.baseline_receipt.clone();
        bad_derivation.derivation_digest = "f".repeat(64);

        let mut bad_lineage = harness.baseline_receipt.clone();
        bad_lineage.lineage_refs = vec!["parley:tampered:run-x:99@deadbeef".to_owned()];

        let mut bad_row_count = harness.baseline_receipt.clone();
        bad_row_count.row_count = 99;

        let mut bad_cut = harness.baseline_receipt.clone();
        bad_cut.cut_digest = "1".repeat(64);

        let mut bad_ir = harness.baseline_receipt.clone();
        bad_ir.query_ir_digest = "2".repeat(64);

        let mut bad_catalog = harness.baseline_receipt.clone();
        bad_catalog.catalog_digest = "9".repeat(64);

        let mut bad_version = harness.baseline_receipt.clone();
        bad_version.version = "ken.derivation-receipt/v999".to_owned();

        let mut bad_scope = harness.baseline_receipt.clone();
        bad_scope.authorized_scope = vec!["items".to_owned(), "secret_extra".to_owned()];

        // Self-consistent forged receipt (emitted for empty rows) passes pre-I/O
        // self-consistency and MUST replay baseline before rejecting.
        let forged_self_consistent = emit_derivation_receipt(
            &harness.plan,
            &harness.ir,
            &harness.exec_ctx,
            &[],
            harness.baseline_receipt.metadata.clone(),
        )
        .expect("emit forged self-consistent receipt");

        let invalid_baselines = [
            ("tampered_result_digest", bad_result, false),
            ("tampered_derivation_digest", bad_derivation, false),
            ("tampered_lineage_refs", bad_lineage, false),
            ("tampered_row_count", bad_row_count, true),
            ("forged_self_consistent", forged_self_consistent, true),
            ("mismatched_cut_digest", bad_cut, false),
            ("mismatched_query_ir_digest", bad_ir, false),
            ("mismatched_catalog_digest", bad_catalog, false),
            ("bad_receipt_version", bad_version, false),
            ("mismatched_authorized_scope", bad_scope, false),
        ];

        for (label, tampered_receipt, expects_baseline_replay) in invalid_baselines {
            let out = orchestrate_parley_scenario_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    overlay: &harness.overlay,
                    relation: &mounted.relation,
                    authorization_scope: &mounted.authorization_scope,
                    source_history: Some(&mounted.source_history),
                    admission_token: &harness.source_token,
                    plan: &harness.plan,
                    ir: &harness.ir,
                    schema: &harness.schema,
                    expected_baseline_receipt: &tampered_receipt,
                    exec_ctx: &harness.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            assert_eq!(
                out.status(),
                CoverageDecisionStatus::Rejected,
                "{label}: invalid baseline must be Rejected"
            );
            assert_eq!(
                out.counts().branch_executions,
                0,
                "{label}: invalid baseline must start ZERO branches"
            );
            assert_eq!(
                out.counts().branch_provider_scans,
                0,
                "{label}: invalid baseline must perform ZERO branch provider scans"
            );
            if expects_baseline_replay {
                assert_eq!(
                    out.counts().baseline_executions,
                    1,
                    "{label}: self-consistent forged baseline must replay baseline independently before rejecting"
                );
            } else {
                assert_eq!(
                    out.counts().baseline_executions,
                    0,
                    "{label}: pre-I/O invalid baseline must reject before replaying baseline"
                );
                assert_eq!(
                    out.counts().baseline_provider_scans,
                    0,
                    "{label}: pre-I/O invalid baseline must perform zero baseline scans"
                );
            }
            assert_eq!(
                out.consumer_diagnostic(),
                ConsumerDiagnostic::redacted_unavailable(),
                "{label}: RedactedGeneric policy must withhold internal digests and facts"
            );
        }

        // Also check direct resolved path rejects invalid baseline with zero branches!
        let resolved_t02 = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &ScenarioResolutionRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: Some(&harness.source_token),
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        let mut tampered_direct = harness.baseline_receipt.clone();
        tampered_direct.result_digest = "a".repeat(64);
        let direct_bad = execute_resolved_scenario_branch(&ResolvedBranchRequest {
            resolved: resolved_t02.as_resolved().unwrap(),
            overlay: &harness.overlay,
            admission_token: &harness.source_token,
            plan: &harness.plan,
            ir: &harness.ir,
            schema: &harness.schema,
            expected_baseline_receipt: &tampered_direct,
            exec_ctx: &harness.exec_ctx,
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            exec_budget: ExactBudget::default(),
        });
        assert!(matches!(
            direct_bad,
            BranchExecutionOutcome::Rejected {
                reason: BranchRefusalReason::BaselineVerificationFailed { .. },
                ..
            }
        ));
        assert_eq!(direct_bad.counts().baseline_executions, 0);
        assert_eq!(direct_bad.counts().branch_executions, 0);

        let forged_direct_receipt = emit_derivation_receipt(
            &harness.plan,
            &harness.ir,
            &harness.exec_ctx,
            &[],
            harness.baseline_receipt.metadata.clone(),
        )
        .expect("emit forged direct receipt");
        let direct_forged = execute_resolved_scenario_branch(&ResolvedBranchRequest {
            resolved: resolved_t02.as_resolved().unwrap(),
            overlay: &harness.overlay,
            admission_token: &harness.source_token,
            plan: &harness.plan,
            ir: &harness.ir,
            schema: &harness.schema,
            expected_baseline_receipt: &forged_direct_receipt,
            exec_ctx: &harness.exec_ctx,
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            exec_budget: ExactBudget::default(),
        });
        assert!(matches!(
            direct_forged,
            BranchExecutionOutcome::Rejected {
                reason: BranchRefusalReason::BaselineVerificationFailed { .. },
                ..
            }
        ));
        assert_eq!(direct_forged.counts().baseline_executions, 1);
        assert_eq!(direct_forged.counts().branch_executions, 0);

        // --- Part 2: Empty grouped vs scalar COUNT=0 vs scalar SUM=NULL ---
        // Mechanism A: all assertions retracted -> 0 branch Silver rows.
        let empty_ds = &fixture.datasets.empty_after_retraction;
        let empty_mounted = mount_files(
            "/pr03-empty",
            &fixture.provider,
            &fixture.authority_id,
            &empty_ds.namespace,
            &empty_ds.relation,
            &empty_ds.authorization_scope,
            &empty_ds.files,
        );
        assert_empty_grouped_and_scalar_semantics(
            &empty_mounted,
            &empty_ds.scenario_id,
            &empty_ds.targets,
            None,
            0,
        );

        // Mechanism B: active Silver row remains (value=5), but WHERE value >= 20 empties input to Group!
        let flt_ds = &fixture.datasets.filter_crossing_to_empty;
        let flt_mounted = mount_files(
            "/pr03-flt-empty",
            &fixture.provider,
            &fixture.authority_id,
            &flt_ds.namespace,
            &flt_ds.relation,
            &flt_ds.authorization_scope,
            &flt_ds.files,
        );
        assert_empty_grouped_and_scalar_semantics(
            &flt_mounted,
            &flt_ds.scenario_id,
            &flt_ds.targets,
            flt_ds.filter_threshold,
            1,
        );

        // --- Part 3: Authority checked BEFORE target lookup ---
        let nonexistent_overlay = AssertionOverlay::new(
            "nonexistent-under-value-token",
            harness.overlay.binding().clone(),
            vec![AssertionOverlayTarget::new("ghost_fact", "run-ghost", 999).unwrap()],
        )
        .unwrap();
        let value_token_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &nonexistent_overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.query_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(matches!(
            value_token_out,
            BranchExecutionOutcome::Rejected {
                reason: BranchRefusalReason::OperationTokenRejected { .. },
                ..
            }
        ));
        assert_eq!(value_token_out.counts().baseline_executions, 0);
        assert_eq!(value_token_out.counts().branch_executions, 0);
        assert_eq!(
            value_token_out.consumer_diagnostic(),
            ConsumerDiagnostic::redacted_unavailable()
        );

        // Scope denial checked before any scan.
        let wrong_scope_ctx = ExecContext::with_scopes(["unrelated_relation"]);
        let scope_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &wrong_scope_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(matches!(
            scope_out,
            BranchExecutionOutcome::Rejected {
                reason: BranchRefusalReason::ScopeBindingMismatch { .. },
                ..
            }
        ));
        assert_eq!(scope_out.counts().baseline_executions, 0);
        assert_eq!(scope_out.counts().branch_executions, 0);

        // --- Part 4: Incomplete prefix yields RequiresEvidence with zero executions (EF06 / PR02) ---
        let partial_manifest = capture_manifest(
            &mounted.fs,
            &mounted.namespace,
            &[CaptureInput {
                logical_name: "history/02_corrections.jsonl".to_owned(),
                path: format!("{}/history/02_corrections.jsonl", mounted.root),
                source: CutFileSource::History,
            }],
        )
        .expect("capture partial manifest");
        let inc_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &partial_manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert_eq!(inc_out.status(), CoverageDecisionStatus::RequiresEvidence);
        assert_eq!(inc_out.counts().baseline_executions, 0);
        assert_eq!(inc_out.counts().branch_executions, 0);

        // --- Part 5: Invalid overlay target on valid baseline starts ZERO branches ---
        // Construct a synthetic source-history entry claiming (run-a, 2) under fact r2 so
        // F08 admission mints a token, then verify orchestration replays baseline (1) and
        // rejects the cross-fact target against the true verified Bronze prefix with 0 branches!
        let mut forged_hist = mounted.source_history.clone();
        for entry in &mut forged_hist.entries {
            if entry.fact_id == "r2"
                && entry.role == ken_compiler::operations::SourceHistoryRole::Winning
            {
                entry
                    .assertion_ids
                    .push(ken_compiler::operations::NativeAssertionRef {
                        run: "run-a".to_owned(),
                        seq: 2,
                    });
            }
        }
        let bad_target_harness = build_harness_with_history(
            &mounted,
            ranked_top_k_query_ir(&ds.relation, None, 1),
            "bad-cross-fact-target",
            &[FixtureTarget {
                fact_id: "r2".to_owned(),
                run: "run-a".to_owned(),
                seq: 2, // belongs to r1 in actual Bronze history, not r2!
            }],
            Some(&forged_hist),
        );
        let cross_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &bad_target_harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&forged_hist),
                admission_token: &bad_target_harness.source_token,
                plan: &bad_target_harness.plan,
                ir: &bad_target_harness.ir,
                schema: &bad_target_harness.schema,
                expected_baseline_receipt: &bad_target_harness.baseline_receipt,
                exec_ctx: &bad_target_harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(matches!(
            cross_out,
            BranchExecutionOutcome::Rejected {
                reason: BranchRefusalReason::ScenarioResolution(
                    ken_history::ScenarioRefusalReason::OperationTokenRejected { .. }
                ),
                ..
            }
        ));
        assert_eq!(cross_out.counts().baseline_executions, 1);
        assert_eq!(cross_out.counts().branch_executions, 0);

        // Also verify omitting `source_history` with a bound F08 admission token rejects
        // fail-closed BEFORE prefix I/O and baseline replay (`baseline=0, scans=0, branch=0`).
        let missing_hist_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: None,
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(matches!(
            missing_hist_out,
            BranchExecutionOutcome::Rejected {
                reason: BranchRefusalReason::OperationTokenRejected { .. },
                ..
            }
        ));
        assert_eq!(missing_hist_out.counts().baseline_executions, 0);
        assert_eq!(missing_hist_out.counts().baseline_provider_scans, 0);
        assert_eq!(missing_hist_out.counts().branch_executions, 0);
    }

    #[allow(clippy::too_many_lines)]
    fn assert_empty_grouped_and_scalar_semantics(
        mounted: &MountedDataset,
        scenario_id: &str,
        targets: &[FixtureTarget],
        min_value: Option<i64>,
        expected_branch_silver_rows: usize,
    ) {
        // 1. Grouped query -> emits ZERO rows on empty input.
        let grouped_ir = grouped_sum_query_ir(&mounted.relation, min_value);
        let grouped_h = build_harness(mounted, grouped_ir, scenario_id, targets);
        let grouped_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &grouped_h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &grouped_h.source_token,
                plan: &grouped_h.plan,
                ir: &grouped_h.ir,
                schema: &grouped_h.schema,
                expected_baseline_receipt: &grouped_h.baseline_receipt,
                exec_ctx: &grouped_h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let g_exec = grouped_out.as_executed().expect("empty grouped executed");
        assert_eq!(g_exec.baseline_rows.len(), 1);
        assert_eq!(g_exec.branch_silver_rows.len(), expected_branch_silver_rows);
        assert!(
            g_exec.branch_rows.is_empty(),
            "empty grouped input must emit zero rows"
        );
        assert_eq!(g_exec.branch_lineage_refs, Vec::<String>::new());

        // 2. Scalar COUNT(*) -> emits 1 row with ExactInt(0).
        let count_ir = scalar_agg_query_ir(
            &mounted.relation,
            min_value,
            vec![Measure {
                alias: "row_count".to_owned(),
                op: AggregateOp::Count,
                expr: None,
                semantic_type: SemanticType::ExactInt,
            }],
        );
        let count_h = build_harness(mounted, count_ir, scenario_id, targets);
        let count_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &count_h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &count_h.source_token,
                plan: &count_h.plan,
                ir: &count_h.ir,
                schema: &count_h.schema,
                expected_baseline_receipt: &count_h.baseline_receipt,
                exec_ctx: &count_h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let c_exec = count_out.as_executed().expect("scalar count executed");
        assert_eq!(c_exec.branch_rows.len(), 1);
        assert_eq!(
            c_exec.branch_rows[0].fields.get("row_count"),
            Some(&Value::ExactInt(ExactBigInt::zero()))
        );
        assert_eq!(c_exec.branch_rows[0].evidence_refs, Vec::<String>::new());

        // 3. Scalar SUM(value) -> emits 1 row with Value::Null.
        let sum_ir = scalar_agg_query_ir(
            &mounted.relation,
            min_value,
            vec![Measure {
                alias: "total".to_owned(),
                op: AggregateOp::Sum,
                expr: Some(Expr::Field {
                    field_id: "value".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }),
                semantic_type: SemanticType::ExactInt,
            }],
        );
        let sum_h = build_harness(mounted, sum_ir, scenario_id, targets);
        let sum_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &sum_h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &sum_h.source_token,
                plan: &sum_h.plan,
                ir: &sum_h.ir,
                schema: &sum_h.schema,
                expected_baseline_receipt: &sum_h.baseline_receipt,
                exec_ctx: &sum_h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let s_exec = sum_out.as_executed().expect("scalar sum executed");
        assert_eq!(s_exec.branch_rows.len(), 1);
        assert_eq!(
            s_exec.branch_rows[0].fields.get("total"),
            Some(&Value::Null)
        );
        assert_eq!(s_exec.branch_rows[0].evidence_refs, Vec::<String>::new());

        // 4. Combined scalar COUNT(*) + SUM(value) -> emits { row_count: 0, total: Null }.
        let combined_ir = scalar_agg_query_ir(
            &mounted.relation,
            min_value,
            vec![
                Measure {
                    alias: "row_count".to_owned(),
                    op: AggregateOp::Count,
                    expr: None,
                    semantic_type: SemanticType::ExactInt,
                },
                Measure {
                    alias: "total".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(Expr::Field {
                        field_id: "value".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                },
            ],
        );
        let comb_h = build_harness(mounted, combined_ir, scenario_id, targets);
        let comb_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &comb_h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &comb_h.source_token,
                plan: &comb_h.plan,
                ir: &comb_h.ir,
                schema: &comb_h.schema,
                expected_baseline_receipt: &comb_h.baseline_receipt,
                exec_ctx: &comb_h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let comb_exec = comb_out.as_executed().expect("combined scalar executed");
        assert_eq!(comb_exec.branch_rows.len(), 1);
        assert_eq!(
            comb_exec.branch_rows[0].fields.get("row_count"),
            Some(&Value::ExactInt(ExactBigInt::zero()))
        );
        assert_eq!(
            comb_exec.branch_rows[0].fields.get("total"),
            Some(&Value::Null)
        );
    }

    /// Oracle: Issue #95 Risks — "A stale rank can survive a correct aggregate total, so compare
    /// output keys as well as values."
    #[test]
    fn stale_rank_with_identical_winning_total_is_distinguished_by_output_key_and_evidence() {
        // Baseline: g1 = 12 (corrected from 10), g2 = 12 (tie -> g1 wins ASC tie-break).
        // Retracting g1's correction drops g1 to 10; g2 wins with total = 12 (same top numeric total!).
        let files = vec![
            FixtureFile {
                logical_name: "history/01_base.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-tie","seq":1,"fact_id":"t1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                    r#"{"run":"run-tie","seq":3,"fact_id":"t2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":12}}"#.to_owned(),
                ],
            },
            FixtureFile {
                logical_name: "history/02_corr.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-tie","seq":2,"fact_id":"t1","kind":"assert","effective_at":1,"observed_at":20,"payload":{"group":"g1","value":12}}"#.to_owned(),
                ],
            },
        ];
        let mounted = mount_files(
            "/pr03-tie-rank",
            PARLEY_PROVIDER_KIND,
            "parley-vous.inventory/v1",
            "pr03-tie",
            "items",
            "scope:pr03:tie",
            &files,
        );
        let ir = ranked_top_k_query_ir("items", None, 1);
        let targets = vec![FixtureTarget {
            fact_id: "t1".to_owned(),
            run: "run-tie".to_owned(),
            seq: 2,
        }];
        let h = build_harness(&mounted, ir, "tie-rank-change", &targets);
        let out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &h.source_token,
                plan: &h.plan,
                ir: &h.ir,
                schema: &h.schema,
                expected_baseline_receipt: &h.baseline_receipt,
                exec_ctx: &h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let ex = out.as_executed().expect("tie rank executed");
        // Both baseline and branch have top numeric total == 12!
        assert_eq!(
            ex.baseline_rows[0].fields.get("total"),
            ex.branch_rows[0].fields.get("total")
        );
        // Yet output key changed from g1 -> g2 and evidence changed from t1 -> t2!
        assert_eq!(
            ex.baseline_rows[0].fields.get("group"),
            Some(&Value::String("g1".to_owned()))
        );
        assert_eq!(
            ex.branch_rows[0].fields.get("group"),
            Some(&Value::String("g2".to_owned()))
        );
        assert!(ex.baseline_rows[0].evidence_refs[0].starts_with("parley:t1:run-tie:2@"));
        assert!(ex.branch_rows[0].evidence_refs[0].starts_with("parley:t2:run-tie:3@"));
        assert_ne!(ex.branch_result_digest, ex.baseline_receipt.result_digest);
    }

    /// Oracle: Issue #95 Test plan (Fuzz and stress) —
    /// "Vary filter crossings, ties, cancellation and exact budgets while comparing against a full rebuild."
    #[test]
    #[allow(clippy::too_many_lines)]
    fn fuzz_and_stress_filter_crossings_ties_and_permutations_match_full_rebuild() {
        // Deterministic splitmix64 PRNG (zero ambient randomness; prints seed on failure).
        let seed: u64 = 0x5EED_7030_0001;
        let mut state = seed;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let groups = ["g1", "g2", "g3", "g4"];
        let mut saw_rank_change = 0usize;
        let mut saw_filter_crossing = 0usize;
        let mut saw_empty_branch = 0usize;
        let mut saw_tie = 0usize;

        for trial in 0..36usize {
            let num_facts = 2 + usize::try_from(next_u64() % 5).unwrap();
            let mut seq: u64 = 1;
            let mut base_lines = Vec::new();
            let mut corr_lines = Vec::new();
            let mut retract_candidates: Vec<FixtureTarget> = Vec::new();

            for f_idx in 0..num_facts {
                let fid = format!("f{trial}_{f_idx}");
                let g1 = groups[usize::try_from(next_u64() % 4).unwrap()];
                let v1 = i64::try_from(next_u64() % 25).unwrap();
                let seq1 = seq;
                seq += 1;
                base_lines.push(format!(
                    r#"{{"run":"run-s","seq":{seq1},"fact_id":"{fid}","kind":"assert","effective_at":1,"observed_at":10,"payload":{{"group":"{g1}","value":{v1}}}}}"#
                ));

                // Optionally add a correction (same or different group, or tombstone).
                let mode = next_u64() % 4;
                if mode == 0 || mode == 1 {
                    let g2 = if mode == 0 {
                        g1
                    } else {
                        groups[usize::try_from(next_u64() % 4).unwrap()]
                    };
                    let v2 = i64::try_from(next_u64() % 25).unwrap();
                    let seq2 = seq;
                    seq += 1;
                    corr_lines.push(format!(
                        r#"{{"run":"run-s","seq":{seq2},"fact_id":"{fid}","kind":"assert","effective_at":1,"observed_at":20,"payload":{{"group":"{g2}","value":{v2}}}}}"#
                    ));
                    retract_candidates.push(FixtureTarget {
                        fact_id: fid,
                        run: "run-s".to_owned(),
                        seq: seq2,
                    });
                } else if mode == 2 {
                    let seq2 = seq;
                    seq += 1;
                    corr_lines.push(format!(
                        r#"{{"run":"run-s","seq":{seq2},"fact_id":"{fid}","kind":"tombstone","effective_at":1,"observed_at":20}}"#
                    ));
                    retract_candidates.push(FixtureTarget {
                        fact_id: fid,
                        run: "run-s".to_owned(),
                        seq: seq2,
                    });
                } else {
                    retract_candidates.push(FixtureTarget {
                        fact_id: fid,
                        run: "run-s".to_owned(),
                        seq: seq1,
                    });
                }
            }

            // Pick 1..=2 targets to retract simultaneously.
            let target_count = 1 + usize::try_from(next_u64() % 2).unwrap();
            let mut targets = Vec::new();
            for cand in retract_candidates.iter().take(target_count) {
                targets.push(FixtureTarget {
                    fact_id: cand.fact_id.clone(),
                    run: cand.run.clone(),
                    seq: cand.seq,
                });
            }

            let min_val = match trial % 3 {
                0 => None,
                1 => Some(10),
                _ => Some(15),
            };
            let limit_k = 1 + (trial % 3);

            // Shuffle line order deterministically inside each file to prove permutation invariance!
            let mut perm_base = base_lines.clone();
            for i in (1..perm_base.len()).rev() {
                let j = usize::try_from(next_u64() % (i as u64 + 1)).unwrap();
                perm_base.swap(i, j);
            }

            let mut files = vec![FixtureFile {
                logical_name: "history/01_base.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: base_lines,
            }];
            let mut perm_files = vec![FixtureFile {
                logical_name: "history/01_base.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: perm_base,
            }];
            if !corr_lines.is_empty() {
                files.push(FixtureFile {
                    logical_name: "history/02_corr.jsonl".to_owned(),
                    source: CutFileSource::History,
                    lines: corr_lines.clone(),
                });
                let mut perm_corr = corr_lines;
                perm_corr.reverse();
                perm_files.push(FixtureFile {
                    logical_name: "history/02_corr.jsonl".to_owned(),
                    source: CutFileSource::History,
                    lines: perm_corr,
                });
            }

            let mounted = mount_files(
                &format!("/stress-{trial}"),
                PARLEY_PROVIDER_KIND,
                "parley-vous.inventory/v1",
                &format!("stress-{trial}"),
                "items",
                "scope:stress",
                &files,
            );
            let ir = ranked_top_k_query_ir("items", min_val, limit_k as u64);
            let h = build_harness(&mounted, ir.clone(), &format!("stress-{trial}"), &targets);
            let out = orchestrate_parley_scenario_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    overlay: &h.overlay,
                    relation: &mounted.relation,
                    authorization_scope: &mounted.authorization_scope,
                    source_history: Some(&mounted.source_history),
                    admission_token: &h.source_token,
                    plan: &h.plan,
                    ir: &h.ir,
                    schema: &h.schema,
                    expected_baseline_receipt: &h.baseline_receipt,
                    exec_ctx: &h.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            let ex = out.as_executed().unwrap_or_else(|| {
                panic!("seed={seed:#x} trial={trial}: expected Executed, got {out:?}")
            });

            // Compare against independent full-rebuild reference model!
            let target_tuples: Vec<(String, String, u64)> = targets
                .iter()
                .map(|t| (t.fact_id.clone(), t.run.clone(), t.seq))
                .collect();
            let ref_base = independent_reference_rebuild(&files, &[], min_val, true, Some(limit_k));
            let ref_branch =
                independent_reference_rebuild(&files, &target_tuples, min_val, true, Some(limit_k));

            assert_rows_match_reference(
                &ex.baseline_rows,
                &ref_base,
                &format!("seed={seed:#x} trial={trial} baseline"),
            );
            assert_rows_match_reference(
                &ex.branch_rows,
                &ref_branch,
                &format!("seed={seed:#x} trial={trial} branch"),
            );

            // Classify exercised behaviors (prove non-trivial generator distribution!).
            if ex.baseline_rows.first().and_then(|r| r.fields.get("group"))
                != ex.branch_rows.first().and_then(|r| r.fields.get("group"))
            {
                saw_rank_change += 1;
            }
            if min_val.is_some() && ex.baseline_rows.len() != ex.branch_rows.len() {
                saw_filter_crossing += 1;
            }
            if ex.branch_rows.is_empty() {
                saw_empty_branch += 1;
            }
            if ex
                .branch_rows
                .windows(2)
                .any(|w| w[0].fields.get("total") == w[1].fields.get("total"))
            {
                saw_tie += 1;
            }

            // Also verify permuted Bronze line order produces identical semantic output & result digest!
            let mounted_perm = mount_files(
                &format!("/stress-perm-{trial}"),
                PARLEY_PROVIDER_KIND,
                "parley-vous.inventory/v1",
                &format!("stress-{trial}"),
                "items",
                "scope:stress",
                &perm_files,
            );
            let h_perm = build_harness(&mounted_perm, ir, &format!("stress-{trial}"), &targets);
            let out_perm = orchestrate_parley_scenario_branch(
                &mounted_perm.fs,
                &mounted_perm.root,
                &ParleyBranchRequest {
                    inventory: &mounted_perm.inventory,
                    manifest: &mounted_perm.manifest,
                    overlay: &h_perm.overlay,
                    relation: &mounted_perm.relation,
                    authorization_scope: &mounted_perm.authorization_scope,
                    source_history: Some(&mounted_perm.source_history),
                    admission_token: &h_perm.source_token,
                    plan: &h_perm.plan,
                    ir: &h_perm.ir,
                    schema: &h_perm.schema,
                    expected_baseline_receipt: &h_perm.baseline_receipt,
                    exec_ctx: &h_perm.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            let ex_perm = out_perm.as_executed().expect("permuted trial executed");
            assert_eq!(
                ex.branch_rows, ex_perm.branch_rows,
                "seed={seed:#x} trial={trial}: permutation must not change branch rows"
            );
            assert_eq!(
                ex.branch_result_digest, ex_perm.branch_result_digest,
                "seed={seed:#x} trial={trial}: permutation must not change branch result digest"
            );
        }

        assert!(
            saw_rank_change > 0,
            "stress suite must exercise rank changes"
        );
        assert!(
            saw_filter_crossing > 0,
            "stress suite must exercise WHERE filter crossings"
        );
        assert!(
            saw_empty_branch > 0,
            "stress suite must exercise empty branches"
        );
        assert!(saw_tie > 0, "stress suite must exercise exact tie-breaking");
    }

    fn assert_rows_match_reference(actual: &[Row], expected: &[RefRow], ctx: &str) {
        assert_eq!(actual.len(), expected.len(), "{ctx}: row count mismatch");
        let tracker = ExactTracker::new(ExactBudget::default());
        for (idx, (row, exp)) in actual.iter().zip(expected.iter()).enumerate() {
            if let Some(g) = &exp.group {
                assert_eq!(
                    row.fields.get("group"),
                    Some(&Value::String(g.clone())),
                    "{ctx} row {idx}: group key mismatch"
                );
            }
            match exp.total {
                Some(sum) => assert_eq!(
                    row.fields.get("total"),
                    Some(&Value::ExactInt(
                        ExactBigInt::from_i128(sum, &tracker).unwrap()
                    )),
                    "{ctx} row {idx}: total value mismatch"
                ),
                None => assert_eq!(
                    row.fields.get("total"),
                    Some(&Value::Null),
                    "{ctx} row {idx}: expected Null total"
                ),
            }
            assert_eq!(
                row.evidence_refs, exp.evidence_refs,
                "{ctx} row {idx}: native evidence_refs mismatch"
            );
        }
    }

    /// Oracle: RFC 13 §3 + Issue #95 Test plan —
    /// Cooperative cancellation and exact resource budgets withhold any complete/partial result.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cancellation_and_exact_budgets_withhold_complete_result() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-cancel-budget",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        // 1. Pre-cancelled context stops before any execution (0 baseline, 0 branch).
        let cancelled_ctx = ExecContext::with_scopes([mounted.relation.clone()]);
        cancelled_ctx.cancel();
        let cancel_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &cancelled_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(matches!(
            cancel_out,
            BranchExecutionOutcome::Failed {
                error: BranchExecError::Cancelled,
                ..
            }
        ));
        assert_eq!(cancel_out.counts().baseline_executions, 0);
        assert_eq!(cancel_out.counts().branch_executions, 0);

        // 2. Mid-pipeline cancellation on BranchCutProvider via ScanSpyProvider (before and after scan).
        let resolved_baseline =
            resolve_verified_cut(&mounted.fs, &mounted.root, &mounted.manifest).unwrap();
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let decoded = decode_silver_rows(
            &resolved_baseline.rows,
            &harness.schema,
            &mut tracker,
            &harness.exec_ctx,
        )
        .unwrap();

        for fault in [
            ScanSpyFault::CancelBeforeInnerScan,
            ScanSpyFault::CancelAfterInnerScan,
        ] {
            let branch_provider = BranchCutProvider::for_counterfactual_branch(
                &mounted.cut_id,
                &ds.scenario_id,
                "0".repeat(64),
                &mounted.relation,
                decoded.clone(),
            );
            assert!(branch_provider.is_counterfactual());
            let spy = ScanSpyProvider::with_fault(branch_provider, fault);
            let ctx = ExecContext::with_scopes([mounted.relation.clone()]);
            let err = replay_baseline_with_withheld_expected(
                &harness.plan,
                &harness.ir,
                &spy,
                &ctx,
                ExactBudget::default(),
            )
            .expect_err("mid-pipeline cancellation must fail");
            assert_eq!(err, ExecError::Cancelled);
        }

        // 3. Exact budget exhaustion during baseline -> fails closed with zero branches started!
        let tiny_budget = ExactBudget {
            max_ops: 1,
            max_int_bits: 1024,
            max_rational_bits: 1024,
            max_retained_values: 100,
        };
        let base_budget_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: tiny_budget,
            },
        );
        assert!(matches!(
            base_budget_out,
            BranchExecutionOutcome::Failed {
                error: BranchExecError::Exec(ExecError::Exact(ExactError::BudgetExceeded { .. })),
                ..
            }
        ));
        assert_eq!(base_budget_out.counts().baseline_executions, 1);
        assert_eq!(base_budget_out.counts().branch_executions, 0);

        // 4. Exact budget sufficient for baseline, exhausted during branch (retracting tombstone restores extra rows!).
        let tomb_files = vec![
            FixtureFile {
                logical_name: "history/01_base.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-b","seq":1,"fact_id":"b1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":10}}"#.to_owned(),
                    r#"{"run":"run-b","seq":2,"fact_id":"b2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":20}}"#.to_owned(),
                    r#"{"run":"run-b","seq":3,"fact_id":"b3","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":30}}"#.to_owned(),
                ],
            },
            FixtureFile {
                logical_name: "history/02_tomb.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-b","seq":4,"fact_id":"b2","kind":"tombstone","effective_at":1,"observed_at":20}"#.to_owned(),
                    r#"{"run":"run-b","seq":5,"fact_id":"b3","kind":"tombstone","effective_at":1,"observed_at":20}"#.to_owned(),
                ],
            },
        ];
        let tomb_mounted = mount_files(
            "/pr03-branch-budget",
            PARLEY_PROVIDER_KIND,
            "parley-vous.inventory/v1",
            "pr03-branch-budget",
            "items",
            "scope:pr03:branch-budget",
            &tomb_files,
        );
        let tomb_ir = grouped_sum_query_ir("items", None);
        let tomb_targets = vec![
            FixtureTarget {
                fact_id: "b2".to_owned(),
                run: "run-b".to_owned(),
                seq: 4,
            },
            FixtureTarget {
                fact_id: "b3".to_owned(),
                run: "run-b".to_owned(),
                seq: 5,
            },
        ];
        let tomb_h = build_harness(
            &tomb_mounted,
            tomb_ir,
            "restore-exceeds-budget",
            &tomb_targets,
        );
        // Baseline has 1 active row (1 add op in SUM); branch restores 2 more rows (3 add ops in SUM)!
        let branch_tight_budget = ExactBudget {
            max_ops: 2,
            max_int_bits: 1024,
            max_rational_bits: 1024,
            max_retained_values: 100,
        };
        let branch_budget_out = orchestrate_parley_scenario_branch(
            &tomb_mounted.fs,
            &tomb_mounted.root,
            &ParleyBranchRequest {
                inventory: &tomb_mounted.inventory,
                manifest: &tomb_mounted.manifest,
                overlay: &tomb_h.overlay,
                relation: &tomb_mounted.relation,
                authorization_scope: &tomb_mounted.authorization_scope,
                source_history: Some(&tomb_mounted.source_history),
                admission_token: &tomb_h.source_token,
                plan: &tomb_h.plan,
                ir: &tomb_h.ir,
                schema: &tomb_h.schema,
                expected_baseline_receipt: &tomb_h.baseline_receipt,
                exec_ctx: &tomb_h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: branch_tight_budget,
            },
        );
        assert!(matches!(
            branch_budget_out,
            BranchExecutionOutcome::Failed {
                error: BranchExecError::Exec(ExecError::Exact(ExactError::BudgetExceeded { .. })),
                ..
            }
        ));
        assert_eq!(branch_budget_out.counts().baseline_executions, 1);
        assert_eq!(branch_budget_out.counts().branch_executions, 1);
        assert!(branch_budget_out.as_executed().is_none());

        // Verify independent baseline comparator accepts valid baseline and rejects wrong receipt.
        let verified = verify_replayed_baseline(
            &harness.baseline_receipt,
            &harness.plan,
            &harness.ir,
            &harness.exec_ctx,
            &harness.baseline_output_rows,
        )
        .expect("valid baseline verifies");
        assert_eq!(
            verified.derivation_digest,
            harness.baseline_receipt.derivation_digest
        );
        let mut wrong = harness.baseline_receipt.clone();
        wrong.derivation_digest = "e".repeat(64);
        assert!(
            verify_replayed_baseline(
                &wrong,
                &harness.plan,
                &harness.ir,
                &harness.exec_ctx,
                &harness.baseline_output_rows,
            )
            .is_err()
        );

        // Also check format_silver_evidence_ref deterministic formatting.
        let first_sr = &resolved_baseline.rows[0];
        assert_eq!(
            format_silver_evidence_ref(first_sr),
            format!(
                "parley:{}:{}:{}@{}",
                first_sr.fact_id,
                first_sr.winner.run,
                first_sr.winner.seq,
                first_sr.evidence_sha256
            )
        );
        let _ = Ordering::Equal;
        let _ = BranchCutProvider::scan;
    }

    /// Oracle: RFC 13 §3 + `T03` —
    /// Post-group `HAVING` filters, `fact_id_field` materialization, redacted source history
    /// `RequiresEvidence`, and strict typed row decoding rejections.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn post_group_having_redacted_history_and_typed_row_decoding_boundaries() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-having",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );

        // 1. Query with Scan -> Group -> Filter(HAVING total >= 12) -> Project -> Sort -> Limit(2).
        // Baseline: g1=15 and g2=12 pass HAVING; g3=7 excluded.
        // Branch (retract r1=15 -> 10): ONLY g2=12 passes HAVING; g1=10 exits HAVING!
        let having_ir = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            root: QueryNode::Limit {
                input: Box::new(QueryNode::Sort {
                    input: Box::new(QueryNode::Project {
                        input: Box::new(QueryNode::Filter {
                            input: Box::new(QueryNode::Group {
                                input: Box::new(QueryNode::Scan {
                                    relation: RelationRef {
                                        layer: Layer::Silver,
                                        name: ds.relation.clone(),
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
                                measures: vec![Measure {
                                    alias: "total".to_owned(),
                                    op: AggregateOp::Sum,
                                    expr: Some(Expr::Field {
                                        field_id: "value".to_owned(),
                                        semantic_type: SemanticType::ExactInt,
                                    }),
                                    semantic_type: SemanticType::ExactInt,
                                }],
                            }),
                            predicate: Expr::Compare {
                                cmp: CompareOp::Gte,
                                left: Box::new(Expr::AggregateRef {
                                    alias: "total".to_owned(),
                                    agg: AggregateOp::Sum,
                                    semantic_type: SemanticType::ExactInt,
                                }),
                                right: Box::new(Expr::Literal {
                                    value: LiteralValue::ExactInt("12".to_owned()),
                                }),
                            },
                        }),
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
                    }),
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
                }),
                count: 2,
            },
            parameters: BTreeMap::new(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
        };

        let h = build_harness(&mounted, having_ir, &ds.scenario_id, &ds.targets);
        let out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &h.source_token,
                plan: &h.plan,
                ir: &h.ir,
                schema: &h.schema,
                expected_baseline_receipt: &h.baseline_receipt,
                exec_ctx: &h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let ex = out.as_executed().expect("HAVING branch executed");
        assert_eq!(
            ex.baseline_rows.len(),
            2,
            "baseline: g1=15 and g2=12 pass HAVING"
        );
        assert_eq!(
            ex.branch_rows.len(),
            1,
            "branch: only g2=12 passes HAVING after g1 drops to 10"
        );
        assert_eq!(
            ex.branch_rows[0].fields.get("group"),
            Some(&Value::String("g2".to_owned()))
        );
        assert_eq!(
            ex.plan_trace,
            vec![
                PlanOperatorStep::Scan {
                    layer: Layer::Silver,
                    relation: ds.relation.clone(),
                },
                PlanOperatorStep::Group {
                    key_aliases: vec!["group".to_owned()],
                    measure_aliases: vec!["total".to_owned()],
                },
                PlanOperatorStep::Filter,
                PlanOperatorStep::Project {
                    field_aliases: vec!["group".to_owned(), "total".to_owned()],
                },
                PlanOperatorStep::Sort { key_count: 2 },
                PlanOperatorStep::Limit { count: 2 },
            ]
        );

        // 2. Redacted source history yields RequiresEvidence with zero branch executions!
        let mut redacted_hist = mounted.source_history.clone();
        for entry in &mut redacted_hist.entries {
            if entry.fact_id == "r1"
                && entry.role == ken_compiler::operations::SourceHistoryRole::Considered
            {
                entry.state = ken_compiler::operations::SourceRoleCoverageState::Redacted;
            }
        }
        let redacted_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&redacted_hist),
                admission_token: &h.source_token,
                plan: &h.plan,
                ir: &h.ir,
                schema: &h.schema,
                expected_baseline_receipt: &h.baseline_receipt,
                exec_ctx: &h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert_ne!(redacted_out.status(), CoverageDecisionStatus::Established);
        assert_eq!(redacted_out.counts().branch_executions, 0);
        assert_eq!(
            redacted_out.consumer_diagnostic(),
            ConsumerDiagnostic::redacted_unavailable()
        );

        // 3. Typed decoding checks: fact_id_field materialization, tagged ExactInt > 2^53,
        //    binary64 -0.0 normalization, and unsafe untagged int rejection.
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let ctx = ExecContext::with_scopes(["typed"]);
        let typed_schema = BranchRelationSchema {
            relation: "typed".to_owned(),
            fact_id_field: Some("fact_id".to_owned()),
            fields: vec![
                TypedFieldRef {
                    field_id: "fact_id".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "big".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "ratio".to_owned(),
                    semantic_type: SemanticType::ExactRational,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "approx".to_owned(),
                    semantic_type: SemanticType::Binary64Finite,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "flag".to_owned(),
                    semantic_type: SemanticType::Bool,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
            ],
        };
        let rich_sr = ken_history::SilverRow {
            fact_id: "f-rich".to_owned(),
            payload: serde_json::json!({
                "big": {"$type": "ken.int/v1", "value": "9007199254740993"},
                "ratio": {"$type": "ken.rational/v1", "num": "5", "den": "6"},
                "approx": -0.0_f64,
                "flag": true
            }),
            winner: AssertionId::new("run-rich", 1),
            evidence_sha256: "a".repeat(64),
            effective_at: 1,
            observed_at: 2,
        };
        let decoded = decode_silver_rows(&[rich_sr], &typed_schema, &mut tracker, &ctx)
            .expect("decode rich row");
        assert_eq!(
            decoded[0].fields.get("fact_id"),
            Some(&Value::String("f-rich".to_owned()))
        );
        assert_eq!(
            decoded[0].fields.get("big"),
            Some(&Value::ExactInt(
                ExactBigInt::parse_str("9007199254740993", &mut tracker).unwrap()
            ))
        );
        match decoded[0].fields.get("approx") {
            Some(Value::Binary64Finite(v)) => {
                assert_eq!(*v, 0.0);
                assert!(!v.is_sign_negative(), "-0.0 must normalize to +0.0");
            }
            other => panic!("expected Binary64Finite(+0.0), got {other:?}"),
        }

        // Untagged integer above MAX_SAFE_INT (2^53 - 1) must be rejected fail-closed!
        let unsafe_sr = ken_history::SilverRow {
            fact_id: "f-unsafe".to_owned(),
            payload: serde_json::json!({
                "big": 9_007_199_254_740_993_i64,
                "ratio": 1,
                "approx": 1.0,
                "flag": false
            }),
            winner: AssertionId::new("run-u", 1),
            evidence_sha256: "b".repeat(64),
            effective_at: 1,
            observed_at: 2,
        };
        assert!(matches!(
            decode_silver_rows(&[unsafe_sr], &typed_schema, &mut tracker, &ctx),
            Err(BranchExecError::RowDecode { .. })
        ));
    }

    /// Oracle: H-1 — Pre-I/O F08 `source_history` / `source_history_digest` verification MUST
    /// reject before prefix coverage I/O and baseline replay, beating `RequiresEvidence(IncompletePrefix)`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn h1_pre_io_source_history_verification_beats_incomplete_prefix() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-h1",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        let partial_manifest = capture_manifest(
            &mounted.fs,
            &mounted.namespace,
            &[CaptureInput {
                logical_name: "history/02_corrections.jsonl".to_owned(),
                path: format!("{}/history/02_corrections.jsonl", mounted.root),
                source: CutFileSource::History,
            }],
        )
        .expect("capture partial manifest");

        // 1. `source_history: None` + incomplete prefix -> Rejected(OperationTokenRejected), 0 executions.
        let none_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &partial_manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: None,
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                none_out,
                BranchExecutionOutcome::Rejected {
                    reason: BranchRefusalReason::OperationTokenRejected { .. },
                    ..
                }
            ),
            "expected Rejected(OperationTokenRejected) beating IncompletePrefix, got {none_out:?}"
        );
        assert_eq!(none_out.counts().baseline_executions, 0);
        assert_eq!(none_out.counts().baseline_provider_scans, 0);
        assert_eq!(none_out.counts().branch_executions, 0);

        // 2. Malformed `source_history` (duplicate `(fact_id, role)` fails `canonicalize()`)
        //    + incomplete prefix -> Rejected(InvalidSourceHistoryInventory), 0 executions.
        let mut malformed_hist = mounted.source_history.clone();
        let dup_entry = malformed_hist.entries[0].clone();
        malformed_hist.entries.push(dup_entry);
        let malformed_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &partial_manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&malformed_hist),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                malformed_out,
                BranchExecutionOutcome::Rejected {
                    reason: BranchRefusalReason::ScenarioResolution(
                        ken_history::ScenarioRefusalReason::InvalidSourceHistoryInventory { .. }
                    ),
                    ..
                }
            ),
            "expected Rejected(InvalidSourceHistoryInventory) beating IncompletePrefix, got {malformed_out:?}"
        );
        assert_eq!(malformed_out.counts().baseline_executions, 0);
        assert_eq!(malformed_out.counts().baseline_provider_scans, 0);

        // 3. Wrong `relation` / `cut_digest` on `source_history` + incomplete prefix
        //    -> Rejected(InvalidSourceHistoryInventory), 0 executions.
        let mut wrong_rel_hist = mounted.source_history.clone();
        wrong_rel_hist.relation = "other_relation".to_owned();
        let wrong_rel_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &partial_manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&wrong_rel_hist),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                wrong_rel_out,
                BranchExecutionOutcome::Rejected {
                    reason: BranchRefusalReason::ScenarioResolution(
                        ken_history::ScenarioRefusalReason::InvalidSourceHistoryInventory { .. }
                    ),
                    ..
                }
            ),
            "expected Rejected(InvalidSourceHistoryInventory) for relation mismatch, got {wrong_rel_out:?}"
        );
        assert_eq!(wrong_rel_out.counts().baseline_executions, 0);

        let mut wrong_cut_hist = mounted.source_history.clone();
        wrong_cut_hist.cut_digest = "0".repeat(64);
        let wrong_cut_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &partial_manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&wrong_cut_hist),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                wrong_cut_out,
                BranchExecutionOutcome::Rejected {
                    reason: BranchRefusalReason::ScenarioResolution(
                        ken_history::ScenarioRefusalReason::InvalidSourceHistoryInventory { .. }
                    ),
                    ..
                }
            ),
            "expected Rejected(InvalidSourceHistoryInventory) for cut_digest mismatch, got {wrong_cut_out:?}"
        );
        assert_eq!(wrong_cut_out.counts().baseline_executions, 0);

        // 4. Digest-mismatched `source_history` (valid relation/cut, tampered entry)
        //    + incomplete prefix -> Rejected(OperationTokenRejected), 0 executions.
        let mut digest_mismatch_hist = mounted.source_history.clone();
        digest_mismatch_hist.entries.pop();
        let digest_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &partial_manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&digest_mismatch_hist),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                digest_out,
                BranchExecutionOutcome::Rejected {
                    reason: BranchRefusalReason::OperationTokenRejected { .. },
                    ..
                }
            ),
            "expected Rejected(OperationTokenRejected) for source_history digest mismatch, got {digest_out:?}"
        );
        assert_eq!(digest_out.counts().baseline_executions, 0);
        assert_eq!(digest_out.counts().baseline_provider_scans, 0);
    }

    /// Oracle: H-2 — `verify_baseline_receipt_contract_headers` must validate lowercase 64-hex
    /// `result_digest`/`derivation_digest`, strictly sorted unique `lineage_refs`, and
    /// `DERIVATION_RECEIPT_DOMAIN` self-consistency BEFORE prefix I/O, beating `IncompletePrefix`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn h2_pre_io_baseline_receipt_self_consistency_beats_incomplete_prefix() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-h2",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        let partial_manifest = capture_manifest(
            &mounted.fs,
            &mounted.namespace,
            &[CaptureInput {
                logical_name: "history/02_corrections.jsonl".to_owned(),
                path: format!("{}/history/02_corrections.jsonl", mounted.root),
                source: CutFileSource::History,
            }],
        )
        .expect("capture partial manifest");

        let recompute_receipt_digest = |r: &ken_exec::DerivationReceipt| -> String {
            let payload = serde_json::json!({
                "authorizedScope": r.authorized_scope,
                "catalogDigest": r.catalog_digest,
                "cutDigest": r.cut_digest,
                "executionProfile": r.execution_profile,
                "lineageRefs": r.lineage_refs,
                "numericProfileDigest": r.numeric_profile_digest,
                "numericProfileId": r.numeric_profile_id,
                "queryIrDigest": r.query_ir_digest,
                "resultDigest": r.result_digest,
                "version": ken_exec::DERIVATION_RECEIPT_VERSION,
            });
            ken_canon::domain_digest_hex(ken_exec::DERIVATION_RECEIPT_DOMAIN, &payload)
                .expect("domain digest")
        };

        // 1. Uppercase / malformed `result_digest` (even with recomputed `derivation_digest`).
        let mut upper_result = harness.baseline_receipt.clone();
        upper_result.result_digest = "A".repeat(64);
        upper_result.derivation_digest = recompute_receipt_digest(&upper_result);

        // 2. Short / non-hex `derivation_digest`.
        let mut short_deriv = harness.baseline_receipt.clone();
        short_deriv.derivation_digest = "deadbeef".to_owned();

        // 3. Unsorted `lineage_refs` (even with recomputed `derivation_digest`!).
        let mut unsorted_lineage = harness.baseline_receipt.clone();
        unsorted_lineage.lineage_refs = vec!["parley:z".to_owned(), "parley:a".to_owned()];
        unsorted_lineage.derivation_digest = recompute_receipt_digest(&unsorted_lineage);

        // 4. Duplicate `lineage_refs` (even with recomputed `derivation_digest`!).
        let mut dup_lineage = harness.baseline_receipt.clone();
        dup_lineage.lineage_refs = vec!["parley:a".to_owned(), "parley:a".to_owned()];
        dup_lineage.derivation_digest = recompute_receipt_digest(&dup_lineage);

        // 5. Well-formed lowercase 64-hex digests & sorted lineage, but self-inconsistent `derivation_digest`.
        let mut inconsistent_deriv = harness.baseline_receipt.clone();
        inconsistent_deriv.derivation_digest = "f".repeat(64);

        let cases = [
            ("uppercase_result_digest", upper_result),
            ("short_derivation_digest", short_deriv),
            ("unsorted_lineage_refs", unsorted_lineage),
            ("duplicate_lineage_refs", dup_lineage),
            ("self_inconsistent_derivation_digest", inconsistent_deriv),
        ];

        for (label, receipt) in cases {
            let out = orchestrate_parley_scenario_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest: &partial_manifest,
                    overlay: &harness.overlay,
                    relation: &mounted.relation,
                    authorization_scope: &mounted.authorization_scope,
                    source_history: Some(&mounted.source_history),
                    admission_token: &harness.source_token,
                    plan: &harness.plan,
                    ir: &harness.ir,
                    schema: &harness.schema,
                    expected_baseline_receipt: &receipt,
                    exec_ctx: &harness.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            assert!(
                matches!(
                    out,
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::BaselineVerificationFailed { .. },
                        ..
                    }
                ),
                "{label}: expected Rejected(BaselineVerificationFailed) beating IncompletePrefix, got {out:?}"
            );
            assert_eq!(out.counts().baseline_executions, 0, "{label}");
            assert_eq!(out.counts().baseline_provider_scans, 0, "{label}");
            assert_eq!(out.counts().branch_executions, 0, "{label}");
        }
    }

    /// Oracle: H-3 — Boundary validation across `check_pre_resolved_bindings`,
    /// `BranchCutProvider::scan` (Silver-only + single-scan), `decode_fact_id_field` (NUL),
    /// `decode_binary64_value` (safe-int bounds), and standalone `verify_replayed_baseline`
    /// (`query_ir_digest_hex(ir) == plan.query_ir_digest`).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn h3_boundary_validation_pre_resolved_provider_decode_and_standalone_verify() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-h3",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        let resolved_t02 = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &ScenarioResolutionRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: Some(&harness.source_token),
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        let base_resolved = resolved_t02.as_resolved().expect("resolve scenario");

        // 1a. `r.trace.scenario_id` mismatch.
        let mut bad_trace_sid = base_resolved.clone();
        bad_trace_sid.trace.scenario_id = "other-scenario".to_owned();

        // 1b. `r.verified_cut.namespace` mismatch.
        let mut bad_vcut_ns = base_resolved.clone();
        bad_vcut_ns.verified_cut.namespace = "other-ns".to_owned();

        // 1c. Blank `r.inventory_digest`.
        let mut blank_inv_digest = base_resolved.clone();
        blank_inv_digest.inventory_digest = "   ".to_owned();

        // 1d. NUL in `r.inventory_digest`.
        let mut nul_inv_digest = base_resolved.clone();
        nul_inv_digest.inventory_digest = "abc\0def".to_owned();

        for (label, mutated) in [
            ("trace_scenario_id", bad_trace_sid),
            ("verified_cut_namespace", bad_vcut_ns),
            ("blank_inventory_digest", blank_inv_digest),
            ("nul_inventory_digest", nul_inv_digest),
        ] {
            let out = execute_resolved_scenario_branch(&ResolvedBranchRequest {
                resolved: &mutated,
                overlay: &harness.overlay,
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                exec_budget: ExactBudget::default(),
            });
            assert!(
                matches!(
                    out,
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::ResolvedScenarioMismatch { .. },
                        ..
                    }
                ),
                "{label}: expected Rejected(ResolvedScenarioMismatch), got {out:?}"
            );
            assert_eq!(out.counts().baseline_executions, 0, "{label}");
        }

        // 2. `BranchCutProvider::scan` rejects non-Silver layers and enforces single-scan.
        let provider = BranchCutProvider::for_baseline(&mounted.cut_id, &mounted.relation, vec![]);
        let bronze_rel = RelationRef {
            layer: Layer::Bronze,
            name: mounted.relation.clone(),
            schema_digest: None,
        };
        let gold_rel = RelationRef {
            layer: Layer::Gold,
            name: mounted.relation.clone(),
            schema_digest: None,
        };
        let silver_rel = RelationRef {
            layer: Layer::Silver,
            name: mounted.relation.clone(),
            schema_digest: None,
        };
        assert!(matches!(
            provider.scan(&bronze_rel, &mounted.cut_id, &harness.exec_ctx),
            Err(ExecError::HistoryUnavailable { .. })
        ));
        assert!(matches!(
            provider.scan(&gold_rel, &mounted.cut_id, &harness.exec_ctx),
            Err(ExecError::HistoryUnavailable { .. })
        ));
        assert_eq!(provider.scan_count(), 0);
        assert!(
            provider
                .scan(&silver_rel, &mounted.cut_id, &harness.exec_ctx)
                .is_ok()
        );
        assert_eq!(provider.scan_count(), 1);
        assert!(matches!(
            provider.scan(&silver_rel, &mounted.cut_id, &harness.exec_ctx),
            Err(ExecError::HistoryUnavailable { .. })
        ));

        // 3a. `decode_fact_id_field` rejects NUL in `silver.fact_id`.
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let ctx = ExecContext::with_scopes(["typed"]);
        let fid_schema = BranchRelationSchema {
            relation: "typed".to_owned(),
            fact_id_field: Some("fact_id".to_owned()),
            fields: vec![
                TypedFieldRef {
                    field_id: "fact_id".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "approx".to_owned(),
                    semantic_type: SemanticType::Binary64Finite,
                    unit: None,
                    currency: None,
                    temporal_role: None,
                },
            ],
        };
        let nul_fact_id_sr = ken_history::SilverRow {
            fact_id: "bad\0fact".to_owned(),
            payload: serde_json::json!({ "approx": 1.0 }),
            winner: AssertionId::new("run-1", 1),
            evidence_sha256: "a".repeat(64),
            effective_at: 1,
            observed_at: 2,
        };
        assert!(matches!(
            decode_silver_rows(&[nul_fact_id_sr], &fid_schema, &mut tracker, &ctx),
            Err(BranchExecError::RowDecode { .. })
        ));

        // 3b. `decode_binary64_value` rejects untagged i64/u64 outside [MIN_SAFE_INT, MAX_SAFE_INT].
        for unsafe_num in [
            serde_json::json!(9_007_199_254_740_992_i64),
            serde_json::json!(9_007_199_254_740_993_i64),
            serde_json::json!(-9_007_199_254_740_992_i64),
            serde_json::json!(u64::MAX),
        ] {
            let unsafe_b64_sr = ken_history::SilverRow {
                fact_id: "f-ok".to_owned(),
                payload: serde_json::json!({ "approx": unsafe_num }),
                winner: AssertionId::new("run-1", 1),
                evidence_sha256: "b".repeat(64),
                effective_at: 1,
                observed_at: 2,
            };
            assert!(
                matches!(
                    decode_silver_rows(&[unsafe_b64_sr], &fid_schema, &mut tracker, &ctx),
                    Err(BranchExecError::RowDecode { .. })
                ),
                "expected RowDecode for unsafe binary64 integer {unsafe_num}"
            );
        }
        // Safe integer boundaries and fractional float remain accepted.
        for safe_num in [
            serde_json::json!(ken_canon::MAX_SAFE_INT),
            serde_json::json!(ken_canon::MIN_SAFE_INT),
            serde_json::json!(1.5_f64),
        ] {
            let safe_b64_sr = ken_history::SilverRow {
                fact_id: "f-ok".to_owned(),
                payload: serde_json::json!({ "approx": safe_num }),
                winner: AssertionId::new("run-1", 1),
                evidence_sha256: "c".repeat(64),
                effective_at: 1,
                observed_at: 2,
            };
            assert!(
                decode_silver_rows(&[safe_b64_sr], &fid_schema, &mut tracker, &ctx).is_ok(),
                "expected safe binary64 value {safe_num} to decode"
            );
        }

        // 4. Standalone `verify_replayed_baseline` rejects `plan.query_ir_digest != query_ir_digest_hex(ir)`.
        let mut mismatched_plan = harness.plan.clone();
        mismatched_plan.query_ir_digest = "0".repeat(64);
        let mismatched_receipt = emit_derivation_receipt(
            &mismatched_plan,
            &harness.ir,
            &harness.exec_ctx,
            &harness.baseline_output_rows,
            harness.baseline_receipt.metadata.clone(),
        )
        .expect("emit receipt for mismatched plan");
        assert!(matches!(
            verify_replayed_baseline(
                &mismatched_receipt,
                &mismatched_plan,
                &harness.ir,
                &harness.exec_ctx,
                &harness.baseline_output_rows,
            ),
            Err(ExecError::ReceiptMismatch { .. })
        ));
    }

    /// Oracle: H-4 — Precheck hygiene: reject NUL in assertion payload `relation` discriminator
    /// (`extract_fact_relations`) and reject blank or NUL-containing `request.authorization_scope`
    /// in `check_parley_authority_and_bindings`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn h4_precheck_hygiene_nul_relation_discriminator_and_authorization_scope() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-h4",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        let partial_manifest = capture_manifest(
            &mounted.fs,
            &mounted.namespace,
            &[CaptureInput {
                logical_name: "history/02_corrections.jsonl".to_owned(),
                path: format!("{}/history/02_corrections.jsonl", mounted.root),
                source: CutFileSource::History,
            }],
        )
        .expect("capture partial manifest");

        // 1. Blank and NUL-containing `authorization_scope` rejected pre-I/O (beating IncompletePrefix).
        for bad_scope in ["", "   ", "scope\0bad"] {
            let out = orchestrate_parley_scenario_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest: &partial_manifest,
                    overlay: &harness.overlay,
                    relation: &mounted.relation,
                    authorization_scope: bad_scope,
                    source_history: Some(&mounted.source_history),
                    admission_token: &harness.source_token,
                    plan: &harness.plan,
                    ir: &harness.ir,
                    schema: &harness.schema,
                    expected_baseline_receipt: &harness.baseline_receipt,
                    exec_ctx: &harness.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            assert!(
                matches!(
                    out,
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::ScopeBindingMismatch {
                            field: "authorizationScope",
                            ..
                        },
                        ..
                    }
                ),
                "bad scope {bad_scope:?}: expected Rejected(ScopeBindingMismatch), got {out:?}"
            );
            assert_eq!(out.counts().baseline_executions, 0);
            assert_eq!(out.counts().branch_executions, 0);
        }

        // 2. Valid `authorization_scope` still succeeds end-to-end on the complete manifest.
        let ok_out = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert_eq!(ok_out.status(), CoverageDecisionStatus::Established);
    }

    #[derive(Clone, Copy)]
    enum ReadAtFault {
        None,
        NotFoundOnPath(&'static str),
        ShortReadOnPath(&'static str),
        CorruptByteOnPath(&'static str),
    }

    struct SpyFilesystem<'a> {
        inner: &'a MemoryFilesystem,
        metadata_calls: Cell<u64>,
        read_calls: Cell<u64>,
        paths_read: RefCell<BTreeSet<String>>,
        read_at_fault: ReadAtFault,
        cancel_on_read_call: Option<(u64, Arc<AtomicBool>)>,
        cancel_on_metadata_call: Option<(u64, Arc<AtomicBool>)>,
    }

    impl<'a> SpyFilesystem<'a> {
        fn new(inner: &'a MemoryFilesystem) -> Self {
            Self {
                inner,
                metadata_calls: Cell::new(0),
                read_calls: Cell::new(0),
                paths_read: RefCell::new(BTreeSet::new()),
                read_at_fault: ReadAtFault::None,
                cancel_on_read_call: None,
                cancel_on_metadata_call: None,
            }
        }

        fn with_fault(inner: &'a MemoryFilesystem, fault: ReadAtFault) -> Self {
            Self {
                read_at_fault: fault,
                ..Self::new(inner)
            }
        }

        fn cancelling_on_read_call(
            inner: &'a MemoryFilesystem,
            call_num: u64,
            cancelled: Arc<AtomicBool>,
        ) -> Self {
            Self {
                cancel_on_read_call: Some((call_num, cancelled)),
                ..Self::new(inner)
            }
        }

        fn cancelling_on_metadata_call(
            inner: &'a MemoryFilesystem,
            call_num: u64,
            cancelled: Arc<AtomicBool>,
        ) -> Self {
            Self {
                cancel_on_metadata_call: Some((call_num, cancelled)),
                ..Self::new(inner)
            }
        }

        fn metadata_calls(&self) -> u64 {
            self.metadata_calls.get()
        }

        fn read_calls(&self) -> u64 {
            self.read_calls.get()
        }

        fn paths_read(&self) -> BTreeSet<String> {
            self.paths_read.borrow().clone()
        }
    }

    impl Filesystem for SpyFilesystem<'_> {
        fn read(&self, path: &str) -> Result<Vec<u8>, FsError> {
            self.read_calls.set(self.read_calls.get() + 1);
            self.paths_read.borrow_mut().insert(path.to_owned());
            self.inner.read(path)
        }

        fn read_at(&self, path: &str, window: ByteWindow) -> Result<Vec<u8>, FsError> {
            let next_call = self.read_calls.get() + 1;
            self.read_calls.set(next_call);
            self.paths_read.borrow_mut().insert(path.to_owned());
            if let Some((trigger, ref flag)) = self.cancel_on_read_call
                && next_call == trigger
            {
                flag.store(true, AtomicOrdering::SeqCst);
            }
            match self.read_at_fault {
                ReadAtFault::NotFoundOnPath(target) if path.ends_with(target) => {
                    return Err(FsError::new(
                        FsErrorKind::NotFound,
                        format!("injected disappearance during read_at: {path}"),
                    ));
                }
                ReadAtFault::ShortReadOnPath(target) if path.ends_with(target) => {
                    let bytes = self.inner.read_at(path, window)?;
                    return Ok(if window.offset() == 0 && bytes.len() > 1 {
                        bytes[..1].to_vec()
                    } else {
                        Vec::new()
                    });
                }
                ReadAtFault::CorruptByteOnPath(target) if path.ends_with(target) => {
                    let mut bytes = self.inner.read_at(path, window)?;
                    if let Some(first) = bytes.first_mut() {
                        *first ^= 0x01;
                    }
                    return Ok(bytes);
                }
                _ => {}
            }
            self.inner.read_at(path, window)
        }

        fn metadata(&self, path: &str) -> Result<Metadata, FsError> {
            let next_call = self.metadata_calls.get() + 1;
            self.metadata_calls.set(next_call);
            if let Some((trigger, ref flag)) = self.cancel_on_metadata_call
                && next_call == trigger
            {
                flag.store(true, AtomicOrdering::SeqCst);
            }
            self.inner.metadata(path)
        }

        fn list_dir(&self, path: &str) -> Result<Vec<String>, FsError> {
            self.inner.list_dir(path)
        }

        fn canonicalize(&self, path: &str) -> Result<String, FsError> {
            self.inner.canonicalize(path)
        }

        fn create_dir_all(&mut self, _path: &str, _access: Access) -> Result<(), FsError> {
            unreachable!("read-only spy filesystem")
        }

        fn create_new(
            &mut self,
            _path: &str,
            _bytes: &[u8],
            _access: Access,
        ) -> Result<(), FsError> {
            unreachable!("read-only spy filesystem")
        }

        fn append(
            &mut self,
            _path: &str,
            _bytes: &[u8],
            _if_absent: IfAbsent,
        ) -> Result<(), FsError> {
            unreachable!("read-only spy filesystem")
        }

        fn hard_link(&mut self, _existing: &str, _new: &str) -> Result<(), FsError> {
            unreachable!("read-only spy filesystem")
        }

        fn remove_file(&mut self, _path: &str) -> Result<(), FsError> {
            unreachable!("read-only spy filesystem")
        }

        fn remove_dir_all(&mut self, _path: &str) -> Result<(), FsError> {
            unreachable!("read-only spy filesystem")
        }
    }

    /// Oracle: HB-1 — Pre-I/O `ScopeBinding` verification of `request.authorization_scope`
    /// against `admission_token.scope_digest()` MUST reject before any filesystem I/O,
    /// baseline replay, incomplete-prefix check, or schema validation.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn hb1_pre_io_scope_binding_rejects_mismatched_authorization_scope_before_io_and_schema() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-hb1",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        let partial_manifest = capture_manifest(
            &mounted.fs,
            &mounted.namespace,
            &[CaptureInput {
                logical_name: "history/02_corrections.jsonl".to_owned(),
                path: format!("{}/history/02_corrections.jsonl", mounted.root),
                source: CutFileSource::History,
            }],
        )
        .expect("capture partial manifest");

        let invalid_schema = BranchRelationSchema {
            relation: mounted.relation.clone(),
            fact_id_field: None,
            fields: Vec::new(),
        };

        let cases = [
            ("complete_manifest", &mounted.manifest, &harness.schema),
            ("partial_manifest", &partial_manifest, &harness.schema),
            ("invalid_schema", &mounted.manifest, &invalid_schema),
        ];

        for (label, manifest, schema) in cases {
            let spy = SpyFilesystem::new(&mounted.fs);
            let out = orchestrate_parley_scenario_branch(
                &spy,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest,
                    overlay: &harness.overlay,
                    relation: &mounted.relation,
                    authorization_scope: "scope:wrong-tenant",
                    source_history: Some(&mounted.source_history),
                    admission_token: &harness.source_token,
                    plan: &harness.plan,
                    ir: &harness.ir,
                    schema,
                    expected_baseline_receipt: &harness.baseline_receipt,
                    exec_ctx: &harness.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            assert!(
                matches!(
                    out,
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::OperationTokenRejected { .. },
                        ..
                    }
                ),
                "{label}: expected Rejected(OperationTokenRejected), got {out:?}"
            );
            assert_eq!(out.counts().baseline_executions, 0, "{label}");
            assert_eq!(out.counts().baseline_provider_scans, 0, "{label}");
            assert_eq!(out.counts().branch_executions, 0, "{label}");
            assert_eq!(
                spy.metadata_calls(),
                0,
                "{label}: must not touch fs metadata"
            );
            assert_eq!(spy.read_calls(), 0, "{label}: must not read fs");
            assert_eq!(
                out.consumer_diagnostic(),
                ConsumerDiagnostic::redacted_unavailable(),
                "{label}: RedactedGeneric must withhold internal scope details"
            );
        }
    }

    /// Oracle: HB-2 — `validate_inventory_and_manifest_integrity` MUST validate complete
    /// manifest integrity in Step 1 (beating `schema.validate()` and `fs` I/O on tampered
    /// non-empty manifests) while allowing structurally valid empty `CutManifest`s to be
    /// classified by `verify_cut_against_inventory` as `RequiresEvidence(IncompletePrefix)`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn hb2_manifest_integrity_validates_tampered_and_classifies_empty_as_incomplete_prefix() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-hb2",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        // 1. Structurally valid empty CutManifest -> RequiresEvidence(IncompletePrefix), matching T02.
        let empty_manifest =
            capture_manifest(&mounted.fs, &mounted.namespace, &[]).expect("capture empty manifest");
        let spy_empty = SpyFilesystem::new(&mounted.fs);
        let empty_out = orchestrate_parley_scenario_branch(
            &spy_empty,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &empty_manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                empty_out,
                BranchExecutionOutcome::RequiresEvidence {
                    reason: BranchRefusalReason::ScenarioResolution(
                        ken_history::ScenarioRefusalReason::IncompletePrefix { .. }
                    ),
                    ..
                }
            ),
            "structurally valid empty manifest must yield RequiresEvidence(IncompletePrefix), got {empty_out:?}"
        );
        assert_eq!(empty_out.counts().baseline_executions, 0);
        assert_eq!(empty_out.counts().branch_executions, 0);

        // 2. Tampered non-empty CutManifests MUST be rejected in Step 1 BEFORE schema.validate() and fs I/O!
        let invalid_schema = BranchRelationSchema {
            relation: mounted.relation.clone(),
            fact_id_field: None,
            fields: Vec::new(),
        };

        let mut bad_digest = mounted.manifest.clone();
        bad_digest.digest = "0".repeat(64);

        let mut tampered_entry = mounted.manifest.clone();
        tampered_entry.entries[0].byte_len = tampered_entry.entries[0].byte_len.saturating_add(1);

        let mut bad_format = mounted.manifest.clone();
        bad_format.format = "ken-cut-manifest/v999".to_owned();

        let mut unsorted_entries = mounted.manifest.clone();
        unsorted_entries.entries.reverse();

        for (label, tampered_manifest) in [
            ("bad_digest", bad_digest),
            ("tampered_entry_byte_len", tampered_entry),
            ("bad_format", bad_format),
            ("unsorted_entries", unsorted_entries),
        ] {
            let spy = SpyFilesystem::new(&mounted.fs);
            let out = orchestrate_parley_scenario_branch(
                &spy,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest: &tampered_manifest,
                    overlay: &harness.overlay,
                    relation: &mounted.relation,
                    authorization_scope: &mounted.authorization_scope,
                    source_history: Some(&mounted.source_history),
                    admission_token: &harness.source_token,
                    plan: &harness.plan,
                    ir: &harness.ir,
                    schema: &invalid_schema,
                    expected_baseline_receipt: &harness.baseline_receipt,
                    exec_ctx: &harness.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            assert!(
                matches!(
                    out,
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::ScenarioResolution(
                            ken_history::ScenarioRefusalReason::InvalidAuthorityOrManifest { .. }
                        ),
                        ..
                    }
                ),
                "{label}: expected Rejected(InvalidAuthorityOrManifest) before schema.validate(), got {out:?}"
            );
            assert_eq!(out.counts().baseline_executions, 0, "{label}");
            assert_eq!(spy.metadata_calls(), 0, "{label}");
            assert_eq!(spy.read_calls(), 0, "{label}");
        }
    }

    /// Oracle: HB-3 — `resolve_baseline_prefix_before_targets` MUST enforce
    /// `scenario_budget.max_assertions` during bounded scanning (stopping before reading
    /// subsequent files) and classify `ScanError::Manifest` prefix gaps (`MissingPrefix`,
    /// `TruncatedPrefix`) as `RequiresEvidence(IncompletePrefix)`.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn hb3_bounded_prefix_scan_enforces_max_assertions_and_classifies_prefix_gaps() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-hb3",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        // 1. max_assertions = 2 stops during file 1 (which has 3 records) without reading file 2!
        let spy_budget = SpyFilesystem::new(&mounted.fs);
        let budget_out = orchestrate_parley_scenario_branch(
            &spy_budget,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget {
                    max_assertions: 2,
                    ..ScenarioResolutionBudget::DEFAULT
                },
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                budget_out,
                BranchExecutionOutcome::Rejected {
                    reason: BranchRefusalReason::ScenarioResolution(
                        ken_history::ScenarioRefusalReason::BudgetExceeded {
                            limit: "maxAssertions",
                            observed: 3,
                            max: 2,
                        }
                    ),
                    ..
                }
            ),
            "expected bounded BudgetExceeded(observed=3, max=2), got {budget_out:?}"
        );
        assert_eq!(budget_out.counts().baseline_executions, 0);
        assert!(
            !spy_budget
                .paths_read()
                .iter()
                .any(|p| p.ends_with("02_corrections.jsonl")),
            "bounded scan must stop before reading subsequent files, read paths: {:?}",
            spy_budget.paths_read()
        );
        assert_eq!(
            spy_budget.read_calls(),
            1,
            "single bounded verify+scan pass must read only the first chunk once"
        );

        // 2. Mid-read NotFound and short-read truncation during scan classify as RequiresEvidence(IncompletePrefix).
        for (label, fault) in [
            (
                "mid_read_not_found",
                ReadAtFault::NotFoundOnPath("02_corrections.jsonl"),
            ),
            (
                "mid_read_truncated",
                ReadAtFault::ShortReadOnPath("02_corrections.jsonl"),
            ),
        ] {
            let spy = SpyFilesystem::with_fault(&mounted.fs, fault);
            let out = orchestrate_parley_scenario_branch(
                &spy,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    overlay: &harness.overlay,
                    relation: &mounted.relation,
                    authorization_scope: &mounted.authorization_scope,
                    source_history: Some(&mounted.source_history),
                    admission_token: &harness.source_token,
                    plan: &harness.plan,
                    ir: &harness.ir,
                    schema: &harness.schema,
                    expected_baseline_receipt: &harness.baseline_receipt,
                    exec_ctx: &harness.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            assert!(
                matches!(
                    out,
                    BranchExecutionOutcome::RequiresEvidence {
                        reason: BranchRefusalReason::ScenarioResolution(
                            ken_history::ScenarioRefusalReason::IncompletePrefix { .. }
                        ),
                        ..
                    }
                ),
                "{label}: expected RequiresEvidence(IncompletePrefix), got {out:?}"
            );
            assert_eq!(out.counts().baseline_executions, 0, "{label}");
        }

        // 3. Corrupted prefix bytes during scan still reject as InvalidAuthorityOrManifest.
        let spy_corrupt = SpyFilesystem::with_fault(
            &mounted.fs,
            ReadAtFault::CorruptByteOnPath("02_corrections.jsonl"),
        );
        let corrupt_out = orchestrate_parley_scenario_branch(
            &spy_corrupt,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                corrupt_out,
                BranchExecutionOutcome::Rejected {
                    reason: BranchRefusalReason::ScenarioResolution(
                        ken_history::ScenarioRefusalReason::InvalidAuthorityOrManifest { .. }
                    ),
                    ..
                }
            ),
            "corrupted prefix bytes must reject as InvalidAuthorityOrManifest, got {corrupt_out:?}"
        );
        assert_eq!(corrupt_out.counts().baseline_executions, 0);
    }

    /// Oracle: HB-4 — `orchestrate_parley_scenario_branch` MUST verify per-role
    /// completeness of every fact present in `canonical` `source_history` after all
    /// `Rejected` pre-I/O checks and `schema.validate()`, returning
    /// `RequiresEvidence(IncompleteSourceHistory | RedactedSourceHistory)` BEFORE any
    /// filesystem I/O or baseline replay (`baseline_executions == 0`, `baseline_provider_scans == 0`).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn hb4_pre_io_source_history_role_completeness_refuses_before_fs_and_baseline() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-hb4",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );

        let build_extra_fact_entries = |incomplete_role: SourceHistoryRole,
                                        state: Option<SourceRoleCoverageState>|
         -> SourceHistoryInventory {
            let mut hist = mounted.source_history.clone();
            for role in SourceHistoryRole::ALL {
                if role == incomplete_role {
                    if let Some(s) = state {
                        hist.entries.push(SourceRoleEntry {
                            fact_id: "r_extra".to_owned(),
                            role,
                            state: s,
                            assertion_ids: Vec::new(),
                        });
                    }
                } else {
                    hist.entries.push(SourceRoleEntry {
                        fact_id: "r_extra".to_owned(),
                        role,
                        state: SourceRoleCoverageState::Complete,
                        assertion_ids: Vec::new(),
                    });
                }
            }
            hist
        };

        // 1. Redacted role on an extra fact present in canonical source_history.
        let redacted_hist = build_extra_fact_entries(
            SourceHistoryRole::Considered,
            Some(SourceRoleCoverageState::Redacted),
        );
        let redacted_h = build_harness_with_history(
            &mounted,
            ranked_top_k_query_ir(&ds.relation, None, 1),
            &ds.scenario_id,
            &ds.targets,
            Some(&redacted_hist),
        );
        let spy_redacted = SpyFilesystem::new(&mounted.fs);
        let redacted_out = orchestrate_parley_scenario_branch(
            &spy_redacted,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &redacted_h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&redacted_hist),
                admission_token: &redacted_h.source_token,
                plan: &redacted_h.plan,
                ir: &redacted_h.ir,
                schema: &redacted_h.schema,
                expected_baseline_receipt: &redacted_h.baseline_receipt,
                exec_ctx: &redacted_h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                redacted_out,
                BranchExecutionOutcome::RequiresEvidence {
                    reason: BranchRefusalReason::ScenarioResolution(
                        ken_history::ScenarioRefusalReason::RedactedSourceHistory {
                            ref fact_id,
                            role: SourceHistoryRole::Considered,
                            ..
                        }
                    ),
                    ..
                } if fact_id == "r_extra"
            ),
            "expected pre-I/O RequiresEvidence(RedactedSourceHistory), got {redacted_out:?}"
        );
        assert_eq!(redacted_out.counts().baseline_executions, 0);
        assert_eq!(redacted_out.counts().baseline_provider_scans, 0);
        assert_eq!(redacted_out.counts().branch_executions, 0);
        assert_eq!(spy_redacted.metadata_calls(), 0);
        assert_eq!(spy_redacted.read_calls(), 0);

        // 2. Explicit Missing role AND omitted role on an extra fact -> IncompleteSourceHistory before I/O.
        for (label, state_opt) in [
            ("explicit_missing", Some(SourceRoleCoverageState::Missing)),
            ("omitted_role", None),
        ] {
            let missing_hist = build_extra_fact_entries(SourceHistoryRole::Retracted, state_opt);
            let missing_h = build_harness_with_history(
                &mounted,
                ranked_top_k_query_ir(&ds.relation, None, 1),
                &ds.scenario_id,
                &ds.targets,
                Some(&missing_hist),
            );
            let spy = SpyFilesystem::new(&mounted.fs);
            let out = orchestrate_parley_scenario_branch(
                &spy,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    overlay: &missing_h.overlay,
                    relation: &mounted.relation,
                    authorization_scope: &mounted.authorization_scope,
                    source_history: Some(&missing_hist),
                    admission_token: &missing_h.source_token,
                    plan: &missing_h.plan,
                    ir: &missing_h.ir,
                    schema: &missing_h.schema,
                    expected_baseline_receipt: &missing_h.baseline_receipt,
                    exec_ctx: &missing_h.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            assert!(
                matches!(
                    out,
                    BranchExecutionOutcome::RequiresEvidence {
                        reason: BranchRefusalReason::ScenarioResolution(
                            ken_history::ScenarioRefusalReason::IncompleteSourceHistory {
                                ref fact_id,
                                role: SourceHistoryRole::Retracted,
                                ..
                            }
                        ),
                        ..
                    } if fact_id == "r_extra"
                ),
                "{label}: expected pre-I/O RequiresEvidence(IncompleteSourceHistory), got {out:?}"
            );
            assert_eq!(out.counts().baseline_executions, 0, "{label}");
            assert_eq!(out.counts().baseline_provider_scans, 0, "{label}");
            assert_eq!(out.counts().branch_executions, 0, "{label}");
            assert_eq!(spy.metadata_calls(), 0, "{label}");
            assert_eq!(spy.read_calls(), 0, "{label}");
        }

        // 3. Ordering invariant: pre-I/O Rejected baseline receipt header AND Failed(InvalidSchema)
        //    still fire BEFORE RequiresEvidence(RedactedSourceHistory).
        let mut bad_receipt = redacted_h.baseline_receipt.clone();
        bad_receipt.derivation_digest = "f".repeat(64);
        let spy_bad_receipt = SpyFilesystem::new(&mounted.fs);
        let bad_receipt_out = orchestrate_parley_scenario_branch(
            &spy_bad_receipt,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &redacted_h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&redacted_hist),
                admission_token: &redacted_h.source_token,
                plan: &redacted_h.plan,
                ir: &redacted_h.ir,
                schema: &redacted_h.schema,
                expected_baseline_receipt: &bad_receipt,
                exec_ctx: &redacted_h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                bad_receipt_out,
                BranchExecutionOutcome::Rejected {
                    reason: BranchRefusalReason::BaselineVerificationFailed { .. },
                    ..
                }
            ),
            "tampered baseline receipt header must still beat RequiresEvidence, got {bad_receipt_out:?}"
        );
        assert_eq!(spy_bad_receipt.read_calls(), 0);

        let invalid_schema = BranchRelationSchema {
            relation: mounted.relation.clone(),
            fact_id_field: None,
            fields: Vec::new(),
        };
        let spy_bad_schema = SpyFilesystem::new(&mounted.fs);
        let bad_schema_out = orchestrate_parley_scenario_branch(
            &spy_bad_schema,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &redacted_h.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&redacted_hist),
                admission_token: &redacted_h.source_token,
                plan: &redacted_h.plan,
                ir: &redacted_h.ir,
                schema: &invalid_schema,
                expected_baseline_receipt: &redacted_h.baseline_receipt,
                exec_ctx: &redacted_h.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                bad_schema_out,
                BranchExecutionOutcome::Failed {
                    error: BranchExecError::InvalidSchema { .. },
                    ..
                }
            ),
            "invalid schema must still beat RequiresEvidence(RedactedSourceHistory), got {bad_schema_out:?}"
        );
        assert_eq!(spy_bad_schema.read_calls(), 0);
    }

    /// Oracle: CR-1 — `execute_resolved_scenario_branch` MUST enforce immutable resolver
    /// provenance on `request.resolved: &ResolvedScenario`, rejecting any caller mutation
    /// to `branch_rows`, row payloads, `trace`, or `baseline_evidence` before execution
    /// (`baseline_executions == 0`, `branch_executions == 0`).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cr1_pre_resolved_branch_rejects_tampered_branch_rows_and_trace_before_execution() {
        let fixture = load_fixture();
        let ds = &fixture.datasets.ranked151210;
        let mounted = mount_files(
            "/pr03-cr1",
            &fixture.provider,
            &fixture.authority_id,
            &ds.namespace,
            &ds.relation,
            &ds.authorization_scope,
            &ds.files,
        );
        let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
        let harness = build_harness(&mounted, ir, &ds.scenario_id, &ds.targets);

        let resolved_t02 = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &ScenarioResolutionRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: Some(&harness.source_token),
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        let base_resolved = resolved_t02.as_resolved().expect("resolve scenario");

        // Sanity: untampered scenario executes cleanly and promotes g2 = 12.
        let ok_out = execute_resolved_scenario_branch(&ResolvedBranchRequest {
            resolved: base_resolved,
            overlay: &harness.overlay,
            admission_token: &harness.source_token,
            plan: &harness.plan,
            ir: &harness.ir,
            schema: &harness.schema,
            expected_baseline_receipt: &harness.baseline_receipt,
            exec_ctx: &harness.exec_ctx,
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            exec_budget: ExactBudget::default(),
        });
        let ok_exec = ok_out.as_executed().expect("untampered scenario executes");
        assert_eq!(
            ok_exec.branch_rows[0].fields.get("group"),
            Some(&Value::String("g2".to_owned()))
        );

        // 1. Delete `g2` from `branch_rows` (metadata and baseline remain intact!).
        let mut deleted_g2 = base_resolved.clone();
        deleted_g2
            .branch_rows
            .retain(|row| row.payload.get("group").and_then(JsonValue::as_str) != Some("g2"));
        assert!(
            deleted_g2.branch_rows.len() < base_resolved.branch_rows.len(),
            "test setup must remove g2 from branch_rows"
        );

        // 2. Mutate a branch row value in place.
        let mut mutated_value = base_resolved.clone();
        if let Some(first) = mutated_value.branch_rows.first_mut()
            && let Some(obj) = first.payload.as_object_mut()
        {
            obj.insert("value".to_owned(), serde_json::json!(999));
        }

        // 3. Mutate `trace.facts` by dropping a fact trace entry.
        let mut mutated_trace = base_resolved.clone();
        mutated_trace.trace.facts.pop();

        // 4. Mutate `baseline_evidence` by clearing it.
        let mut mutated_evidence = base_resolved.clone();
        mutated_evidence.baseline_evidence.clear();

        for (label, tampered) in [
            ("deleted_g2_branch_row", deleted_g2),
            ("mutated_branch_row_value", mutated_value),
            ("mutated_trace_facts", mutated_trace),
            ("mutated_baseline_evidence", mutated_evidence),
        ] {
            let out = execute_resolved_scenario_branch(&ResolvedBranchRequest {
                resolved: &tampered,
                overlay: &harness.overlay,
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                exec_budget: ExactBudget::default(),
            });
            assert!(
                matches!(
                    out,
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::ResolvedScenarioMismatch { .. },
                        ..
                    }
                ),
                "{label}: tampered ResolvedScenario must fail closed as Rejected(ResolvedScenarioMismatch), got {out:?}"
            );
            assert_eq!(out.counts().baseline_executions, 0, "{label}");
            assert_eq!(out.counts().branch_executions, 0, "{label}");
        }
    }

    /// Oracle: CR-2 — Both `orchestrate_parley_scenario_branch` and
    /// `execute_resolved_scenario_branch` MUST bind `BranchRelationSchema` field types to
    /// the admitted query IR's referenced input field types before any filesystem I/O or
    /// execution, preventing a NULL baseline from masking an `ExactInt` vs `ExactRational`
    /// schema mismatch that surfaces after retracting the NULL assertion.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cr2_schema_field_types_bound_to_admitted_ir_before_io_and_execution() {
        let files = vec![FixtureFile {
            logical_name: "history/01_null_head.jsonl".to_owned(),
            source: CutFileSource::History,
            lines: vec![
                serde_json::json!({
                    "run": "run-a",
                    "seq": 1,
                    "fact_id": "f1",
                    "kind": "assert",
                    "effective_at": 1,
                    "observed_at": 10,
                    "payload": { "group": "g1", "value": 10 }
                })
                .to_string(),
                serde_json::json!({
                    "run": "run-a",
                    "seq": 2,
                    "fact_id": "f1",
                    "kind": "assert",
                    "effective_at": 2,
                    "observed_at": 20,
                    "payload": { "group": "g1", "value": null }
                })
                .to_string(),
            ],
        }];
        let targets = vec![FixtureTarget {
            fact_id: "f1".to_owned(),
            run: "run-a".to_owned(),
            seq: 2,
        }];
        let mounted = mount_files(
            "/pr03-cr2",
            "parley-vous",
            "auth:cr2",
            "ns:cr2",
            "metrics",
            "scope:cr2",
            &files,
        );
        let ir = grouped_sum_query_ir(&mounted.relation, None);
        let harness = build_harness(&mounted, ir, "scen:cr2-null-head", &targets);

        // Baseline row has value=NULL, so SUM(value) is NULL.
        let resolved_t02 = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &ScenarioResolutionRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: Some(&harness.source_token),
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        let resolved = resolved_t02.as_resolved().expect("resolve CR-2 scenario");

        // Matching ExactInt schema succeeds on both entry points and yields ExactInt(10).
        let ok_orch = orchestrate_parley_scenario_branch(
            &mounted.fs,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let ok_exec = ok_orch
            .as_executed()
            .expect("matching ExactInt schema succeeds");
        assert_eq!(
            ok_exec.baseline_rows[0].fields.get("total"),
            Some(&Value::Null)
        );
        let expected_ten =
            ExactBigInt::from_i128(10, &ExactTracker::new(ExactBudget::default())).unwrap();
        assert_eq!(
            ok_exec.branch_rows[0].fields.get("total"),
            Some(&Value::ExactInt(expected_ten))
        );

        // Mismatched schemas:
        // (a) `value` declared as ExactRational while admitted IR declares ExactInt;
        // (b) `value` omitted from schema altogether;
        // (c) `group` declared as ExactInt while admitted IR declares String.
        let rational_value_schema = BranchRelationSchema {
            relation: mounted.relation.clone(),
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
                    semantic_type: SemanticType::ExactRational,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
            ],
        };
        let missing_value_schema = BranchRelationSchema {
            relation: mounted.relation.clone(),
            fact_id_field: None,
            fields: vec![TypedFieldRef {
                field_id: "group".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("dimension".to_owned()),
                currency: None,
                temporal_role: None,
            }],
        };
        let wrong_group_schema = BranchRelationSchema {
            relation: mounted.relation.clone(),
            fact_id_field: None,
            fields: vec![
                TypedFieldRef {
                    field_id: "group".to_owned(),
                    semantic_type: SemanticType::ExactInt,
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
        };

        for (label, bad_schema) in [
            ("value_exact_rational_vs_exact_int", &rational_value_schema),
            ("missing_value_field", &missing_value_schema),
            ("group_exact_int_vs_string", &wrong_group_schema),
        ] {
            let spy = SpyFilesystem::new(&mounted.fs);
            let orch_out = orchestrate_parley_scenario_branch(
                &spy,
                &mounted.root,
                &ParleyBranchRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    overlay: &harness.overlay,
                    relation: &mounted.relation,
                    authorization_scope: &mounted.authorization_scope,
                    source_history: Some(&mounted.source_history),
                    admission_token: &harness.source_token,
                    plan: &harness.plan,
                    ir: &harness.ir,
                    schema: bad_schema,
                    expected_baseline_receipt: &harness.baseline_receipt,
                    exec_ctx: &harness.exec_ctx,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    scenario_budget: ScenarioResolutionBudget::DEFAULT,
                    exec_budget: ExactBudget::default(),
                },
            );
            assert!(
                matches!(
                    orch_out,
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::ScopeBindingMismatch {
                            field: "schema",
                            ..
                        },
                        ..
                    }
                ),
                "{label} (orchestrate): expected Rejected(ScopeBindingMismatch(schema)), got {orch_out:?}"
            );
            assert_eq!(orch_out.counts().baseline_executions, 0, "{label}");
            assert_eq!(orch_out.counts().branch_executions, 0, "{label}");
            assert_eq!(
                spy.metadata_calls(),
                0,
                "{label}: zero metadata I/O before schema check"
            );
            assert_eq!(
                spy.read_calls(),
                0,
                "{label}: zero read I/O before schema check"
            );

            let direct_out = execute_resolved_scenario_branch(&ResolvedBranchRequest {
                resolved,
                overlay: &harness.overlay,
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: bad_schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &harness.exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                exec_budget: ExactBudget::default(),
            });
            assert!(
                matches!(
                    direct_out,
                    BranchExecutionOutcome::Rejected {
                        reason: BranchRefusalReason::ScopeBindingMismatch {
                            field: "schema",
                            ..
                        },
                        ..
                    }
                ),
                "{label} (direct): expected Rejected(ScopeBindingMismatch(schema)), got {direct_out:?}"
            );
            assert_eq!(direct_out.counts().baseline_executions, 0, "{label}");
            assert_eq!(direct_out.counts().branch_executions, 0, "{label}");
        }
    }

    /// Oracle: CR-3 — Cooperative cancellation MUST propagate into BOTH history passes
    /// (baseline prefix scan and counterfactual scenario resolution), stopping immediately
    /// without reading remaining files or chunks once `exec_ctx.is_cancelled()` becomes true.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn cr3_cancellation_stops_both_history_passes_before_reading_remaining_files() {
        let files = vec![
            FixtureFile {
                logical_name: "history/01_base.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    serde_json::json!({
                        "run": "run-a",
                        "seq": 1,
                        "fact_id": "f1",
                        "kind": "assert",
                        "effective_at": 1,
                        "observed_at": 10,
                        "payload": { "group": "g1", "value": 10 }
                    })
                    .to_string(),
                ],
            },
            FixtureFile {
                logical_name: "history/02_mid.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    serde_json::json!({
                        "run": "run-a",
                        "seq": 2,
                        "fact_id": "f1",
                        "kind": "assert",
                        "effective_at": 2,
                        "observed_at": 20,
                        "payload": { "group": "g1", "value": 15 }
                    })
                    .to_string(),
                ],
            },
            FixtureFile {
                logical_name: "history/03_tail.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    serde_json::json!({
                        "run": "run-b",
                        "seq": 1,
                        "fact_id": "f2",
                        "kind": "assert",
                        "effective_at": 1,
                        "observed_at": 15,
                        "payload": { "group": "g2", "value": 12 }
                    })
                    .to_string(),
                ],
            },
        ];
        let targets = vec![FixtureTarget {
            fact_id: "f1".to_owned(),
            run: "run-a".to_owned(),
            seq: 2,
        }];
        let mounted = mount_files(
            "/pr03-cr3",
            "parley-vous",
            "auth:cr3",
            "ns:cr3",
            "metrics",
            "scope:cr3",
            &files,
        );
        let ir = ranked_top_k_query_ir(&mounted.relation, None, 1);
        let harness = build_harness(&mounted, ir, "scen:cr3-cancel", &targets);

        // Case A: Cancel during Pass 1 (baseline prefix scan) on the 1st file read.
        let ctx_pass1 = ExecContext::with_scopes([mounted.relation.clone()]);
        let spy_pass1 = SpyFilesystem::cancelling_on_read_call(
            &mounted.fs,
            1,
            Arc::clone(&ctx_pass1.cancelled),
        );
        let out_pass1 = orchestrate_parley_scenario_branch(
            &spy_pass1,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &ctx_pass1,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                out_pass1,
                BranchExecutionOutcome::Failed {
                    error: BranchExecError::Cancelled,
                    ..
                }
            ),
            "Pass 1 mid-scan cancellation must return Failed(Cancelled), got {out_pass1:?}"
        );
        assert_eq!(out_pass1.counts().baseline_executions, 0);
        assert_eq!(out_pass1.counts().branch_executions, 0);
        assert_eq!(
            spy_pass1.read_calls(),
            1,
            "Pass 1 must stop after reading the 1st file without reading remaining files"
        );
        assert_eq!(
            spy_pass1.paths_read().len(),
            1,
            "Pass 1 must not touch history/02_mid.jsonl or history/03_tail.jsonl"
        );

        // Case B: Cancel during Pass 2 (`resolve_parley_scenario`) on its 1st file read
        // (the 4th overall `read_at` call after Pass 1 read all 3 files and baseline verified).
        let ctx_pass2 = ExecContext::with_scopes([mounted.relation.clone()]);
        let spy_pass2 = SpyFilesystem::cancelling_on_read_call(
            &mounted.fs,
            4,
            Arc::clone(&ctx_pass2.cancelled),
        );
        let out_pass2 = orchestrate_parley_scenario_branch(
            &spy_pass2,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &ctx_pass2,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                out_pass2,
                BranchExecutionOutcome::Failed {
                    error: BranchExecError::Cancelled,
                    ..
                }
            ),
            "Pass 2 mid-scan cancellation must return Failed(Cancelled), got {out_pass2:?}"
        );
        assert_eq!(out_pass2.counts().baseline_executions, 1);
        assert_eq!(out_pass2.counts().branch_executions, 0);
        assert_eq!(
            spy_pass2.read_calls(),
            4,
            "Pass 2 must stop after reading its 1st file (call #4) without reading remaining files"
        );

        // Case C: Cancel during Pass 1 metadata pre-check on the 1st file.
        let ctx_meta = ExecContext::with_scopes([mounted.relation.clone()]);
        let spy_meta = SpyFilesystem::cancelling_on_metadata_call(
            &mounted.fs,
            1,
            Arc::clone(&ctx_meta.cancelled),
        );
        let out_meta = orchestrate_parley_scenario_branch(
            &spy_meta,
            &mounted.root,
            &ParleyBranchRequest {
                inventory: &mounted.inventory,
                manifest: &mounted.manifest,
                overlay: &harness.overlay,
                relation: &mounted.relation,
                authorization_scope: &mounted.authorization_scope,
                source_history: Some(&mounted.source_history),
                admission_token: &harness.source_token,
                plan: &harness.plan,
                ir: &harness.ir,
                schema: &harness.schema,
                expected_baseline_receipt: &harness.baseline_receipt,
                exec_ctx: &ctx_meta,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        assert!(
            matches!(
                out_meta,
                BranchExecutionOutcome::Failed {
                    error: BranchExecError::Cancelled,
                    ..
                }
            ),
            "Metadata pre-check cancellation must return Failed(Cancelled), got {out_meta:?}"
        );
        assert_eq!(spy_meta.metadata_calls(), 1);
        assert_eq!(spy_meta.read_calls(), 0);
    }
}
