//! Acceptance contract tests for `T04` — Bind branch attribution to its parent and
//! hypothetical inputs (`RFC 13 §3`, `PR03`, `ADR 0004`, `flyingrobots/ken#96`).
//!
//! Structured into `ken_t04_contract::golden`, `ken_t04_contract::boundary`, and
//! `ken_t04_contract::stress` so:
//! - `cargo test -p ken-delta --test ken_t04_contract`
//! - `cargo test -p ken-delta --test ken_t04_contract ken_t04_contract::golden`
//! - `cargo test -p ken-delta --test ken_t04_contract ken_t04_contract::boundary`
//!
//! These targets run the exact acceptance probes required by `flyingrobots/ken#96`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t04_contract {
    use std::collections::{BTreeMap, BTreeSet};

    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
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
        OperationAdmissionToken, OperationEvidenceBundle, OperationFootprintVariant,
        SourceHistoryInventory, SourceRehearsalSpec, SourceRetractionTarget, admit_operation,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
        TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AdmittedPlan, AggregateOp, AudienceGrant, CheckedAuthorization, CompareOp,
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, Expr,
        FieldMeta, GroupKey, Layer, LiteralValue, Measure, MeasureLaw, NullsOrder, ProjectedField,
        QueryIr, QueryNode, RelationMeta, RelationRef, SemanticType, SortDirection, SortKey,
        query_ir_digest_hex,
    };
    use ken_delta::{
        BRANCH_DELTA_VERSION, BRANCH_LINEAGE_VERSION, BRANCH_RECEIPT_VERSION, BRANCH_TRACE_VERSION,
        BranchAttribution, BranchAttributionRequest, BranchDeltaStatus, BranchDeltaStrategy,
        BranchExpectedBindings, BranchLineageRecord, BranchMeasureAttribution, BranchReceipt,
        BranchReceiptError, BranchReceiptMetadata, BranchTraceAssertionRef, BranchTraceRecord,
        BranchTransitionKind, BranchVerificationInputs, CODE_DECOMPOSITION_UNSUPPORTED,
        CanonicalContributionKind, CanonicalContributionReason, OrderStatKind, SCENARIO_VERSION,
        ScenarioIdentity, TaggedExactInt, attribute_executed_branch, canonical_branch_delta_jcs,
        canonical_branch_lineage_jcs, canonical_branch_receipt_jcs, canonical_branch_trace_jcs,
        canonical_resolution_profile_digest_hex, canonical_scenario_jcs,
        compute_branch_lineage_digest_hex, compute_branch_receipt_digest_hex,
        compute_branch_trace_digest_hex, compute_scenario_digest, decode_branch_delta_json,
        decode_branch_lineage_json, decode_branch_trace_json, decode_scenario_json,
        verify_branch_attribution, verify_branch_delta_explanation, verify_branch_lineage,
        verify_branch_receipt, verify_branch_receipt_against_artifacts, verify_branch_receipt_json,
        verify_branch_receipt_with_expected_digest, verify_branch_trace, verify_scenario_identity,
    };
    use ken_exec::{
        BranchCutProvider, BranchExecutionOutcome, BranchRelationSchema,
        DERIVATION_RECEIPT_VERSION, ExecContext, ExecutedBranch, ExecutionMetadata,
        ParleyBranchRequest, Row, Value, decode_silver_rows, emit_derivation_receipt,
        execute_with_budget, orchestrate_parley_scenario_branch, verify_derivation_receipt,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, AuthoritativeInventory, CaptureInput,
        CutFileSource, CutManifest, OverlayBinding, PARLEY_PROVIDER_KIND, ScenarioResolutionBudget,
        build_source_history_inventory_from_cut, capture_manifest,
        compute_assertion_overlay_digest, compute_inventory_scope_digest,
        pin_authoritative_inventory, resolve_verified_cut, scan_verified_cut,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBudget, ExactTracker, NumericProfile, profile_digest_hex,
    };
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{Access, Filesystem, UnixNanos};
    use serde::Deserialize;

    const VECTORS_JSON: &str = include_str!("../../../vectors/branch_receipt_v1.json");
    const PR03_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr03_ranked_branch_execution.json");

    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const PARENT_ARTIFACT_DIGEST: &str =
        "895a199081f1bc2607f066584ca22bfbdc5430a95e9a6080ba2806c0e6a52b11";
    const ALT_PARENT_ARTIFACT_DIGEST: &str =
        "7777777777777777777777777777777777777777777777777777777777777777";
    const EVIDENCE_CATALOG_DIGEST: &str =
        "893552da47ee8c7704802bba359bf6db8deaa68e4fb847d31f0d77ff3f1ebe39";
    const BASE_CATALOG_DIGEST: &str =
        "455637dd1f608f22e953bb118bd942638ab03d0c70c004bf9f2e81ed5e9faf9a";

    // -----------------------------------------------------------------------
    // Fixture & vector schemas
    // -----------------------------------------------------------------------

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct GoldenVectorEntry {
        id: String,
        domain: String,
        input: String,
        canonical: String,
        digest: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RejectVectorEntry {
        id: String,
        contract: String,
        reason: String,
        input: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct BranchReceiptVectors {
        scenario_vectors: Vec<GoldenVectorEntry>,
        trace_vectors: Vec<GoldenVectorEntry>,
        lineage_vectors: Vec<GoldenVectorEntry>,
        delta_vectors: Vec<GoldenVectorEntry>,
        receipt_vectors: Vec<GoldenVectorEntry>,
        reject: Vec<RejectVectorEntry>,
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
    struct RankedDataset {
        namespace: String,
        relation: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenario_id: String,
        targets: Vec<FixtureTarget>,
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
    }

    struct ExecutedFixtureHarness {
        overlay: AssertionOverlay,
        source_token: OperationAdmissionToken,
        query_token: OperationAdmissionToken,
        executed: ExecutedBranch,
        resolution_profile_digest: String,
        evidence_catalog_digest: String,
        parent_artifact_digest: String,
    }

    fn load_vectors() -> BranchReceiptVectors {
        serde_json::from_str(VECTORS_JSON).expect("parse branch_receipt_v1.json")
    }

    fn load_pr03_fixture() -> Pr03Fixture {
        serde_json::from_str(PR03_FIXTURE_JSON).expect("parse pr03_ranked_branch_execution.json")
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
        }
        let inventory = pin_authoritative_inventory(&fs, namespace, authority_id, &inputs)
            .expect("pin authoritative inventory");
        let manifest = capture_manifest(&fs, namespace, &inputs).expect("capture manifest");
        let scanned = scan_verified_cut(&fs, root, &manifest).expect("scan verified cut");
        let scope_digest = compute_inventory_scope_digest(&inventory.digest, authorization_scope)
            .expect("compute scope digest");
        let source_history =
            build_source_history_inventory_from_cut(&fs, root, &inventory, &manifest, relation)
                .expect("build source history inventory");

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

    #[allow(clippy::too_many_lines)]
    fn build_trust_and_admit(
        ds: &MountedDataset,
        ir: &QueryIr,
        overlay: &AssertionOverlay,
    ) -> (
        OperationAdmissionToken,
        OperationAdmissionToken,
        AssertionOverlay,
    ) {
        let audience = "audience:t04-analyst".to_owned();
        let catalog_pair = PinnedCatalogPair::new(BASE_CATALOG_DIGEST, EVIDENCE_CATALOG_DIGEST)
            .expect("valid catalog pair");

        let issuer_id = "ken.trusted-attester/v1";
        let verifier_id = "ken.verifier/v1";
        let key_id = "key-t04-active";
        let secret_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(key_id, KEN_HMAC_SHA256_ALG, secret_hex)
            .expect("register key");

        let mut snap = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "snap-t04".to_owned(),
            valid_from: "2026-01-01T00:00:00Z".to_owned(),
            valid_until: "2027-12-31T23:59:59Z".to_owned(),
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
                    allowed_namespaces: vec![ds.namespace.clone()],
                    allowed_audiences: vec![audience.clone()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![ds.relation.clone()],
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
                valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
                revoked: false,
            }],
            revoked_issuers: vec![],
            revoked_key_ids: vec![],
            snapshot_digest: None,
        };
        let trust_digest = trust_snapshot_digest_hex(&snap).expect("trust digest");
        snap.snapshot_digest = Some(trust_digest.clone());

        let scope_binding =
            ScopeBinding::new(&audience, &ds.authorization_scope).expect("scope binding");
        let num_digest = profile_digest_hex(NumericProfile::ExactV1).expect("num digest");
        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: ds.namespace.clone(),
            native_cut_digest: ds.cut_id.clone(),
            resolver_version: RESOLVER_VERSION.to_owned(),
            catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
            evidence_catalog_digest: Some(EVIDENCE_CATALOG_DIGEST.to_owned()),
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

        let mut store = CutBoundSegmentStore::new(PARLEY_PROVIDER_KIND, &ds.namespace, &ds.cut_id)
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
        let (silver_digest, silver_len) = store
            .register_segment_rows("seg-silver", sample_rows.clone())
            .expect("register silver");
        let bronze_digest = ds
            .source_history
            .canonical_digest_hex()
            .expect("source history digest");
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
                    relation: ds.relation.clone(),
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
                        valid_until: Some("2027-12-31T23:59:59Z".to_owned()),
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

        let fields = group_value_schema(&ds.relation).fields;
        let make_seg = |id: &str, layer: Layer, kind: CompletenessKind, d: String, len: u64| {
            SegmentDescriptor {
                segment_id: id.to_owned(),
                layer,
                relation: ds.relation.clone(),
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
                    silver_len,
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

        let catalog = relation_catalog(&ds.relation);
        let field_types = BTreeMap::new();
        let disjoint = BTreeSet::new();
        let auth = CheckedAuthorization {
            audience,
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
        let config = CoverageSolverConfig {
            admission_policy_digest: "6".repeat(64),
            trust_profile_digest: trust_digest,
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let eval_time = UtcTimestamp::parse("2026-06-15T12:00:00Z").expect("eval time");

        let resolved_baseline =
            resolve_verified_cut(&ds.fs, &ds.root, &ds.manifest).expect("resolve baseline");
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
                source_history: Some(&ds.source_history),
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

        (source_token, query_token, bound_overlay)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn execute_pr03_dataset(
        root: &str,
        provider: &str,
        authority_id: &str,
        namespace: &str,
        relation: &str,
        authorization_scope: &str,
        files: &[FixtureFile],
        scenario_id: &str,
        targets: &[FixtureTarget],
        min_value: Option<i64>,
        limit: u64,
    ) -> ExecutedFixtureHarness {
        let ds = mount_files(
            root,
            provider,
            authority_id,
            namespace,
            relation,
            authorization_scope,
            files,
        );
        let schema = group_value_schema(&ds.relation);
        let ir = ranked_top_k_query_ir(&ds.relation, min_value, limit);
        let ir_digest = query_ir_digest_hex(&ir).expect("ir digest");
        let plan = AdmittedPlan {
            query_ir_digest: ir_digest,
            cut_digest: ds.cut_id.clone(),
            catalog_digest: BASE_CATALOG_DIGEST.to_owned(),
            obligations: Vec::new(),
        };
        let exec_ctx = ExecContext::with_scopes([ds.relation.clone()]);

        let resolved_baseline =
            resolve_verified_cut(&ds.fs, &ds.root, &ds.manifest).expect("resolve baseline");
        let mut tracker = ExactTracker::new(ExactBudget::default());
        let baseline_silver_rows =
            decode_silver_rows(&resolved_baseline.rows, &schema, &mut tracker, &exec_ctx)
                .expect("decode baseline silver");

        let baseline_provider =
            BranchCutProvider::for_baseline(&ds.cut_id, &ds.relation, baseline_silver_rows);
        let baseline_out = execute_with_budget(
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
            &baseline_out,
            ExecutionMetadata {
                invocation_id: "inv-baseline-1".to_owned(),
                physical_plan_id: "plan-baseline-1".to_owned(),
                elapsed_ms: 4,
                cache_hit: false,
            },
        )
        .expect("emit baseline receipt");

        let overlay_targets: Vec<AssertionOverlayTarget> = targets
            .iter()
            .map(|t| AssertionOverlayTarget::new(&t.fact_id, &t.run, t.seq).unwrap())
            .collect();
        let initial_overlay = AssertionOverlay::new(
            scenario_id,
            OverlayBinding {
                base_cut_digest: ds.cut_id.clone(),
                provider: ds.provider.clone(),
                namespace: ds.namespace.clone(),
                relation: ds.relation.clone(),
                scope_digest: ds.scope_digest.clone(),
            },
            overlay_targets,
        )
        .expect("build overlay");

        let (source_token, query_token, overlay) =
            build_trust_and_admit(&ds, &ir, &initial_overlay);

        let outcome = orchestrate_parley_scenario_branch(
            &ds.fs,
            &ds.root,
            &ParleyBranchRequest {
                inventory: &ds.inventory,
                manifest: &ds.manifest,
                overlay: &overlay,
                relation: &ds.relation,
                authorization_scope: &ds.authorization_scope,
                source_history: Some(&ds.source_history),
                admission_token: &source_token,
                plan: &plan,
                ir: &ir,
                schema: &schema,
                expected_baseline_receipt: &baseline_receipt,
                exec_ctx: &exec_ctx,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                scenario_budget: ScenarioResolutionBudget::DEFAULT,
                exec_budget: ExactBudget::default(),
            },
        );
        let executed = match outcome {
            BranchExecutionOutcome::Executed(b) => *b,
            other => panic!("expected Executed branch from T03, got {other:?}"),
        };
        let resolution_profile_digest = canonical_resolution_profile_digest_hex(RESOLVER_VERSION)
            .expect("resolution profile digest");

        ExecutedFixtureHarness {
            overlay,
            source_token,
            query_token,
            executed,
            resolution_profile_digest,
            evidence_catalog_digest: EVIDENCE_CATALOG_DIGEST.to_owned(),
            parent_artifact_digest: PARENT_ARTIFACT_DIGEST.to_owned(),
        }
    }

    fn expected_bindings(h: &ExecutedFixtureHarness) -> BranchExpectedBindings<'_> {
        BranchExpectedBindings {
            parent_artifact_digest: &h.parent_artifact_digest,
            overlay: &h.overlay,
            evidence_catalog_digest: &h.evidence_catalog_digest,
            resolution_profile_digest: &h.resolution_profile_digest,
            scope_digest: h.overlay.scope_digest(),
            footprint_digest: h.source_token.footprint_digest(),
            coverage_decision_digest: &h.source_token.decision_digests()[0],
        }
    }

    fn default_meta(elapsed_ms: u64) -> BranchReceiptMetadata {
        BranchReceiptMetadata {
            invocation_id: "inv-t04-1".to_owned(),
            physical_plan_id: "plan-t04-1".to_owned(),
            elapsed_ms,
            cache_hit: false,
            viewer_build: Some("ken-native/0.1.0".to_owned()),
        }
    }

    // =======================================================================
    // GOLDEN ACCEPTANCE SUITE (`ken_t04_contract::golden`)
    // =======================================================================
    mod golden {
        use super::*;

        #[test]
        fn independent_canonical_vectors_match_all_five_domains() {
            // Oracle: vectors/branch_receipt_v1.json (computed independently in Python
            // from RFC 13 §3 G0 framing without invoking Rust encoders).
            let vectors = load_vectors();
            assert!(!vectors.scenario_vectors.is_empty());
            assert!(!vectors.trace_vectors.is_empty());
            assert!(!vectors.lineage_vectors.is_empty());
            assert!(!vectors.delta_vectors.is_empty());
            assert!(!vectors.receipt_vectors.is_empty());

            for v in &vectors.scenario_vectors {
                assert_eq!(v.domain, SCENARIO_VERSION);
                let parsed = decode_scenario_json(v.input.as_bytes())
                    .unwrap_or_else(|e| panic!("vector {} decode failed: {e}", v.id));
                let digest = verify_scenario_identity(&parsed)
                    .unwrap_or_else(|e| panic!("vector {} verify failed: {e}", v.id));
                assert_eq!(
                    canonical_scenario_jcs(&parsed).unwrap(),
                    v.canonical,
                    "{}",
                    v.id
                );
                assert_eq!(digest.as_str(), v.digest, "{}", v.id);
                assert_ne!(digest.as_str(), parsed.base_cut_digest, "{}", v.id);
            }

            for v in &vectors.trace_vectors {
                assert_eq!(v.domain, BRANCH_TRACE_VERSION);
                let parsed = decode_branch_trace_json(v.input.as_bytes())
                    .unwrap_or_else(|e| panic!("vector {} decode failed: {e}", v.id));
                let digest = verify_branch_trace(&parsed)
                    .unwrap_or_else(|e| panic!("vector {} verify failed: {e}", v.id));
                assert_eq!(
                    canonical_branch_trace_jcs(&parsed).unwrap(),
                    v.canonical,
                    "{}",
                    v.id
                );
                assert_eq!(digest, v.digest, "{}", v.id);
            }

            for v in &vectors.lineage_vectors {
                assert_eq!(v.domain, BRANCH_LINEAGE_VERSION);
                let parsed = decode_branch_lineage_json(v.input.as_bytes())
                    .unwrap_or_else(|e| panic!("vector {} decode failed: {e}", v.id));
                let digest = verify_branch_lineage(&parsed)
                    .unwrap_or_else(|e| panic!("vector {} verify failed: {e}", v.id));
                assert_eq!(
                    canonical_branch_lineage_jcs(&parsed).unwrap(),
                    v.canonical,
                    "{}",
                    v.id
                );
                assert_eq!(digest, v.digest, "{}", v.id);
            }

            for v in &vectors.delta_vectors {
                assert_eq!(v.domain, BRANCH_DELTA_VERSION);
                let parsed = decode_branch_delta_json(v.input.as_bytes())
                    .unwrap_or_else(|e| panic!("vector {} decode failed: {e}", v.id));
                let digest = verify_branch_delta_explanation(&parsed)
                    .unwrap_or_else(|e| panic!("vector {} verify failed: {e}", v.id));
                assert_eq!(
                    canonical_branch_delta_jcs(&parsed).unwrap(),
                    v.canonical,
                    "{}",
                    v.id
                );
                assert_eq!(digest, v.digest, "{}", v.id);
            }

            for v in &vectors.receipt_vectors {
                assert_eq!(v.domain, BRANCH_RECEIPT_VERSION);
                let (receipt, digest) = verify_branch_receipt_json(v.input.as_bytes())
                    .unwrap_or_else(|e| panic!("vector {} verify failed: {e}", v.id));
                assert!(receipt.is_counterfactual);
                assert!(receipt.is_private_by_default());
                let jcs = canonical_branch_receipt_jcs(&receipt).unwrap();
                assert_eq!(jcs, v.canonical, "{}", v.id);
                assert_eq!(digest.as_str(), v.digest, "{}", v.id);
                assert!(
                    !jcs.contains("receiptDigest") && !jcs.contains("elapsedMs"),
                    "receipt payload must never contain self-digest or runtime fields"
                );
                verify_branch_receipt_with_expected_digest(&receipt, &v.digest).unwrap();
            }
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn branch_15_to_10_reconciles_minus_5_and_promotes_runner_up() {
            // Oracle: RFC 13 §1, §3 (PR03) & flyingrobots/ken#96 acceptance:
            // "The 15 to 10 branch reconciles -5."
            let fix = load_pr03_fixture();
            let ds = &fix.datasets.ranked151210;
            let h = execute_pr03_dataset(
                "/pr03-ranked",
                &fix.provider,
                &fix.authority_id,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.files,
                &ds.scenario_id,
                &ds.targets,
                None,
                1,
            );
            let baseline_snapshot = h.executed.baseline_receipt.clone();
            let meta = default_meta(17);
            let attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::AdditiveWithRankBoundary {
                    grain_fields: &["group"],
                    group_field: "group",
                    measure_field: "value",
                    rank_field: "group",
                    limit: 1,
                    predicate: None,
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("attribute 15->10 branch");

            // Observed v1 receipt remains completely untouched.
            assert_eq!(h.executed.baseline_receipt, baseline_snapshot);
            assert_eq!(
                h.executed.baseline_receipt.version,
                DERIVATION_RECEIPT_VERSION
            );
            verify_derivation_receipt(&h.executed.baseline_receipt, &h.executed.baseline_rows)
                .unwrap();

            // Private counterfactual branch receipt commitments.
            assert_eq!(attr.receipt.version, BRANCH_RECEIPT_VERSION);
            assert!(attr.receipt.is_counterfactual);
            assert!(attr.receipt.is_private_by_default());
            assert_eq!(attr.receipt.delta_status, BranchDeltaStatus::Explained);
            assert!(attr.receipt.delta_digest.is_some());
            assert!(attr.unsupported.is_none());
            assert_ne!(
                attr.scenario_digest.as_str(),
                attr.receipt.base_cut_digest.as_str()
            );

            // Reconciles g1: 15 -> 10 => -5, and promotes runner-up g2 (12) over g1 (10).
            let exp = attr.explanation.as_ref().expect("explanation present");
            assert_eq!(exp.silver_transitions.len(), 1);
            assert_eq!(exp.silver_transitions[0].grain_key, "group=g1");
            assert_eq!(
                exp.silver_transitions[0].kind,
                BranchTransitionKind::ChangedValue
            );

            match &exp.measure_attribution {
                BranchMeasureAttribution::AdditiveWithRankBoundary { additive, rank, .. } => {
                    assert!(additive.all_reconciled);
                    let g1 = additive
                        .group_reconciliations
                        .iter()
                        .find(|g| g.group_key == "g1")
                        .expect("g1 reconciliation");
                    assert_eq!(g1.before_total.as_ref().unwrap().value, "15");
                    assert_eq!(g1.after_total.as_ref().unwrap().value, "10");
                    assert_eq!(g1.expected_delta.value, "-5");
                    assert_eq!(g1.sum_of_contributions.value, "-5");
                    assert!(g1.reconciled);

                    assert_eq!(rank.before_ranking, vec!["g1"]);
                    assert_eq!(rank.after_ranking, vec!["g2"]);
                    assert_eq!(rank.entered, vec!["g2"]);
                    assert_eq!(rank.exited, vec!["g1"]);
                    assert_eq!(rank.reordered, Vec::<String>::new());
                }
                other => panic!("expected AdditiveWithRankBoundary, got {other:?}"),
            }

            // Trace retains separate native (empty) and hypothetical ([run-a:2]) exclusions.
            let r1_trace = attr
                .trace
                .facts
                .iter()
                .find(|f| f.fact_id == "r1")
                .expect("r1 trace");
            assert_eq!(
                r1_trace.native_retracted,
                Vec::<BranchTraceAssertionRef>::new()
            );
            assert_eq!(
                r1_trace.hypothetical_retracted,
                vec![BranchTraceAssertionRef {
                    run: "run-a".to_owned(),
                    seq: "2".to_owned(),
                }]
            );

            // Independent end-to-end verification passes.
            let verified_digest =
                verify_branch_attribution(&attr, &expected_bindings(&h), &h.executed)
                    .expect("independent attribution verification");
            assert_eq!(verified_digest, attr.receipt_digest);
        }

        #[test]
        fn e19_retains_evidence_only_change_at_zero_numeric_delta() {
            // Oracle: RFC 13 §3 (PR03) & flyingrobots/ken#96 acceptance:
            // "E19 retains an evidence-only change at zero numeric delta."
            let fix = load_pr03_fixture();
            let ds = &fix.datasets.e19_unchanged_value;
            let h = execute_pr03_dataset(
                "/pr03-e19",
                &fix.provider,
                &fix.authority_id,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.files,
                &ds.scenario_id,
                &ds.targets,
                None,
                10,
            );
            let meta = default_meta(9);
            let attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::AdditiveSum {
                    grain_fields: &["group"],
                    group_field: "group",
                    measure_field: "value",
                    predicate: None,
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("attribute E19 branch");

            assert_eq!(attr.receipt.delta_status, BranchDeltaStatus::EvidenceOnly);
            assert!(attr.receipt.delta_digest.is_some());
            // Result digest changes because canonical result encoding binds per-row evidence refs.
            assert_ne!(
                attr.receipt.baseline_result_digest,
                attr.receipt.result_digest
            );

            let exp = attr.explanation.as_ref().expect("explanation present");
            assert_eq!(exp.silver_transitions.len(), 1);
            assert_eq!(
                exp.silver_transitions[0].kind,
                BranchTransitionKind::ChangedEvidenceOnly
            );
            assert_ne!(
                exp.silver_transitions[0].before_evidence,
                exp.silver_transitions[0].after_evidence
            );

            match &exp.measure_attribution {
                BranchMeasureAttribution::AdditiveSum { report, .. } => {
                    assert!(report.all_reconciled);
                    assert_eq!(report.contributions.len(), 1);
                    assert_eq!(
                        report.contributions[0].kind,
                        CanonicalContributionKind::EvidenceOnly
                    );
                    assert_eq!(
                        report.contributions[0].reason,
                        CanonicalContributionReason::EvidenceChanged
                    );
                    assert_eq!(report.contributions[0].delta.value, "0");

                    assert_eq!(report.group_reconciliations.len(), 1);
                    assert_eq!(
                        report.group_reconciliations[0]
                            .before_total
                            .as_ref()
                            .unwrap()
                            .value,
                        "150"
                    );
                    assert_eq!(
                        report.group_reconciliations[0]
                            .after_total
                            .as_ref()
                            .unwrap()
                            .value,
                        "150"
                    );
                    assert_eq!(report.group_reconciliations[0].expected_delta.value, "0");
                    assert_eq!(
                        report.group_reconciliations[0].sum_of_contributions.value,
                        "0"
                    );
                }
                other => panic!("expected AdditiveSum, got {other:?}"),
            }

            verify_branch_attribution(&attr, &expected_bindings(&h), &h.executed)
                .expect("E19 verification passes");
        }

        #[test]
        fn changing_only_elapsed_time_and_runtime_metadata_preserves_identity() {
            // Oracle: RFC 13 §3 & flyingrobots/ken#96 acceptance:
            // "Changing only elapsed time preserves identity."
            let fix = load_pr03_fixture();
            let ds = &fix.datasets.ranked151210;
            let h = execute_pr03_dataset(
                "/pr03-timing",
                &fix.provider,
                &fix.authority_id,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.files,
                &ds.scenario_id,
                &ds.targets,
                None,
                1,
            );

            let meta_fast = BranchReceiptMetadata {
                invocation_id: "inv-fast-001".to_owned(),
                physical_plan_id: "phys-plan-alpha".to_owned(),
                elapsed_ms: 1,
                cache_hit: false,
                viewer_build: Some("native-build-1".to_owned()),
            };
            let meta_slow = BranchReceiptMetadata {
                invocation_id: "inv-slow-999".to_owned(),
                physical_plan_id: "phys-plan-beta".to_owned(),
                elapsed_ms: 987_654,
                cache_hit: true,
                viewer_build: Some("wasm-build-42".to_owned()),
            };

            let run = |metadata: &BranchReceiptMetadata| {
                attribute_executed_branch(&BranchAttributionRequest {
                    executed: &h.executed,
                    overlay: &h.overlay,
                    admission_token: &h.source_token,
                    parent_artifact_digest: &h.parent_artifact_digest,
                    evidence_catalog_digest: &h.evidence_catalog_digest,
                    resolution_profile_digest: &h.resolution_profile_digest,
                    strategy: BranchDeltaStrategy::AdditiveWithRankBoundary {
                        grain_fields: &["group"],
                        group_field: "group",
                        measure_field: "value",
                        rank_field: "group",
                        limit: 1,
                        predicate: None,
                    },
                    budget: ExactBudget::default(),
                    metadata,
                })
                .expect("attribute branch")
            };

            let fast = run(&meta_fast);
            let slow = run(&meta_slow);

            assert_ne!(fast.metadata, slow.metadata);
            assert_eq!(fast.scenario_digest, slow.scenario_digest);
            assert_eq!(fast.trace, slow.trace);
            assert_eq!(fast.lineage, slow.lineage);
            assert_eq!(fast.explanation, slow.explanation);
            assert_eq!(fast.receipt, slow.receipt);
            assert_eq!(fast.receipt_digest, slow.receipt_digest);
            assert_eq!(
                canonical_branch_receipt_jcs(&fast.receipt).unwrap(),
                canonical_branch_receipt_jcs(&slow.receipt).unwrap()
            );
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn nonlinear_avg_order_stat_and_where_predicate_reuse_ken_delta_cleanly() {
            // Oracle: RFC 13 §3: "Compare compatible grains, reusing additive and nonlinear
            // routines... with both sides' predicates."
            let fix = load_pr03_fixture();
            let ds = &fix.datasets.ranked151210;
            let h = execute_pr03_dataset(
                "/pr03-nonlinear",
                &fix.provider,
                &fix.authority_id,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.files,
                &ds.scenario_id,
                &ds.targets,
                None,
                10,
            );
            let meta = default_meta(5);

            // AVG over (15, 12, 7) = 34/3 -> (10, 12, 7) = 29/3.
            let avg_attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::Avg {
                    grain_fields: &["group"],
                    measure_field: "value",
                    predicate: None,
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("attribute AVG");
            match &avg_attr.explanation.as_ref().unwrap().measure_attribution {
                BranchMeasureAttribution::Avg { avg, .. } => {
                    assert!(!avg.has_unique_per_row_attribution);
                    assert_eq!(avg.before_numerator.value, "34");
                    assert_eq!(avg.before_denominator.value, "3");
                    assert_eq!(avg.after_numerator.value, "29");
                    assert_eq!(avg.after_denominator.value, "3");
                    assert_eq!(avg.numerator_delta.value, "-5");
                    assert_eq!(avg.denominator_delta.value, "0");
                    assert_eq!(avg.before_avg.as_ref().unwrap().num, "34");
                    assert_eq!(avg.before_avg.as_ref().unwrap().den, "3");
                    assert_eq!(avg.after_avg.as_ref().unwrap().num, "29");
                    assert_eq!(avg.after_avg.as_ref().unwrap().den, "3");
                }
                other => panic!("expected Avg, got {other:?}"),
            }
            verify_branch_attribution(&avg_attr, &expected_bindings(&h), &h.executed).unwrap();

            // MEDIAN over (7, 12, 15) = 12 -> (7, 10, 12) = 10.
            let med_attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::OrderStat {
                    stat: OrderStatKind::Median,
                    grain_fields: &["group"],
                    measure_field: "value",
                    predicate: None,
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("attribute MEDIAN");
            match &med_attr.explanation.as_ref().unwrap().measure_attribution {
                BranchMeasureAttribution::OrderStat { order_stat, .. } => {
                    assert!(!order_stat.has_unique_per_row_attribution);
                    assert_eq!(order_stat.changed_contributors, vec!["group=g1"]);
                }
                other => panic!("expected OrderStat, got {other:?}"),
            }
            verify_branch_attribution(&med_attr, &expected_bindings(&h), &h.executed).unwrap();

            // WHERE predicate crossing (25 -> 5 with threshold >= 20 yields WhereExited debit -25).
            let flt_ds = &fix.datasets.filter_crossing_to_empty;
            let threshold = flt_ds.filter_threshold.unwrap();
            let flt_h = execute_pr03_dataset(
                "/pr03-where-cross",
                &fix.provider,
                &fix.authority_id,
                &flt_ds.namespace,
                &flt_ds.relation,
                &flt_ds.authorization_scope,
                &flt_ds.files,
                &flt_ds.scenario_id,
                &flt_ds.targets,
                Some(threshold),
                10,
            );
            let pred = |row: &Row| match row.fields.get("value") {
                Some(Value::ExactInt(v)) => v
                    .to_canonical_string()
                    .parse::<i64>()
                    .is_ok_and(|n| n >= threshold),
                _ => false,
            };
            let flt_attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &flt_h.executed,
                overlay: &flt_h.overlay,
                admission_token: &flt_h.source_token,
                parent_artifact_digest: &flt_h.parent_artifact_digest,
                evidence_catalog_digest: &flt_h.evidence_catalog_digest,
                resolution_profile_digest: &flt_h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::AdditiveSum {
                    grain_fields: &["group"],
                    group_field: "group",
                    measure_field: "value",
                    predicate: Some(&pred),
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("attribute WHERE crossing");
            match &flt_attr.explanation.as_ref().unwrap().measure_attribution {
                BranchMeasureAttribution::AdditiveSum { report, .. } => {
                    assert_eq!(report.contributions.len(), 1);
                    assert_eq!(
                        report.contributions[0].reason,
                        CanonicalContributionReason::WhereExited
                    );
                    assert_eq!(report.contributions[0].delta.value, "-25");
                }
                other => panic!("expected AdditiveSum, got {other:?}"),
            }
            verify_branch_attribution(&flt_attr, &expected_bindings(&flt_h), &flt_h.executed)
                .unwrap();
        }
    }

    // =======================================================================
    // BOUNDARY & REFUSAL SUITE (`ken_t04_contract::boundary`)
    // =======================================================================
    mod boundary {
        use super::*;

        fn build_ranked_attribution() -> (ExecutedFixtureHarness, BranchAttribution) {
            let fix = load_pr03_fixture();
            let ds = &fix.datasets.ranked151210;
            let h = execute_pr03_dataset(
                "/pr03-boundary",
                &fix.provider,
                &fix.authority_id,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.files,
                &ds.scenario_id,
                &ds.targets,
                None,
                1,
            );
            let meta = default_meta(11);
            let attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::AdditiveWithRankBoundary {
                    grain_fields: &["group"],
                    group_field: "group",
                    measure_field: "value",
                    rank_field: "group",
                    limit: 1,
                    predicate: None,
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("attribute boundary harness");
            (h, attr)
        }

        #[test]
        fn all_independent_reject_vectors_fail_closed() {
            // Oracle: vectors/branch_receipt_v1.json reject corpus (R01..R18).
            let vectors = load_vectors();
            assert!(!vectors.reject.is_empty());

            for r in &vectors.reject {
                let res: Result<(), BranchReceiptError> = match r.contract.as_str() {
                    BRANCH_RECEIPT_VERSION => {
                        verify_branch_receipt_json(r.input.as_bytes()).map(|_| ())
                    }
                    BRANCH_TRACE_VERSION => decode_branch_trace_json(r.input.as_bytes())
                        .and_then(|t| verify_branch_trace(&t).map(|_| ())),
                    BRANCH_LINEAGE_VERSION => decode_branch_lineage_json(r.input.as_bytes())
                        .and_then(|l| verify_branch_lineage(&l).map(|_| ())),
                    BRANCH_DELTA_VERSION => decode_branch_delta_json(r.input.as_bytes())
                        .and_then(|d| verify_branch_delta_explanation(&d).map(|_| ())),
                    SCENARIO_VERSION => decode_scenario_json(r.input.as_bytes())
                        .and_then(|s| verify_scenario_identity(&s).map(|_| ())),
                    other => panic!("unexpected contract {other} in reject vector {}", r.id),
                };
                assert!(
                    res.is_err(),
                    "reject vector {} ({}) MUST fail closed, but succeeded",
                    r.id,
                    r.reason
                );
            }
        }

        #[test]
        fn wrong_parent_or_reused_branch_when_parent_changes_fails_verification() {
            // Oracle: flyingrobots/ken#96 acceptance & Risks:
            // "A wrong parent, scope or trace fails verification."
            // "Detect accidental reuse when a parent changes but the branch commitment stays fixed."
            let (h, attr) = build_ranked_attribution();

            // 1. Reusing the old receipt against a different parentArtifactDigest fails closed.
            let mut wrong_parent = expected_bindings(&h);
            wrong_parent.parent_artifact_digest = ALT_PARENT_ARTIFACT_DIGEST;
            let err = verify_branch_attribution(&attr, &wrong_parent, &h.executed)
                .expect_err("wrong parentArtifactDigest must fail");
            assert!(matches!(
                err,
                BranchReceiptError::BindingMismatch {
                    field: "parentArtifactDigest",
                    ..
                }
            ));

            // 2. Re-attributing against the new parent produces a strictly distinct receipt digest.
            let meta = default_meta(11);
            let new_parent_attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: ALT_PARENT_ARTIFACT_DIGEST,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::AdditiveWithRankBoundary {
                    grain_fields: &["group"],
                    group_field: "group",
                    measure_field: "value",
                    rank_field: "group",
                    limit: 1,
                    predicate: None,
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("attribute with new parent");
            assert_ne!(new_parent_attr.receipt_digest, attr.receipt_digest);

            // 3. Wrong baselineDerivationDigest or baselineResultDigest on receipt fails closed.
            let mut wrong_baseline_deriv = attr.receipt.clone();
            wrong_baseline_deriv.baseline_derivation_digest = "ab".repeat(32);
            let inputs = BranchVerificationInputs {
                expected_parent_artifact_digest: &h.parent_artifact_digest,
                baseline_receipt: &h.executed.baseline_receipt,
                baseline_rows: &h.executed.baseline_rows,
                branch_rows: &h.executed.branch_rows,
                overlay: &h.overlay,
                trace: &attr.trace,
                lineage: &attr.lineage,
                expected_query_ir_digest: &h.executed.baseline_receipt.query_ir_digest,
                expected_catalog_digest: &h.executed.baseline_receipt.catalog_digest,
                expected_evidence_catalog_digest: &h.evidence_catalog_digest,
                expected_numeric_profile_digest: &h
                    .executed
                    .baseline_receipt
                    .numeric_profile_digest,
                expected_execution_profile: &h.executed.baseline_receipt.execution_profile,
                expected_resolution_profile_digest: &h.resolution_profile_digest,
                expected_scope_digest: h.overlay.scope_digest(),
                expected_footprint_digest: h.source_token.footprint_digest(),
                expected_coverage_decision_digest: &h.source_token.decision_digests()[0],
                explanation: attr.explanation.as_ref(),
            };
            assert!(matches!(
                verify_branch_receipt_against_artifacts(&wrong_baseline_deriv, &inputs),
                Err(BranchReceiptError::BindingMismatch {
                    field: "baselineDerivationDigest",
                    ..
                })
            ));

            let mut wrong_baseline_result = attr.receipt.clone();
            wrong_baseline_result.baseline_result_digest = "cd".repeat(32);
            assert!(matches!(
                verify_branch_receipt_against_artifacts(&wrong_baseline_result, &inputs),
                Err(BranchReceiptError::BindingMismatch {
                    field: "baselineResultDigest",
                    ..
                })
            ));
        }

        #[test]
        fn wrong_scope_policy_profile_or_value_only_token_fails_closed() {
            // Oracle: flyingrobots/ken#96 acceptance & Edges:
            // "A wrong parent, scope or trace fails verification."
            // "Mutate parent, policy and scenario independently of timing."
            let (h, attr) = build_ranked_attribution();

            // Value-only Query token rejected by adapter.
            let meta = default_meta(5);
            let tok_err = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.query_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::SilverDiffOnly {
                    grain_fields: &["group"],
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect_err("value-only Query token must be rejected");
            assert!(matches!(
                tok_err,
                BranchReceiptError::OperationTokenRejected { .. }
            ));

            // Wrong scopeDigest fails verification.
            let fake_digest = "de".repeat(32);
            let mut wrong_scope = expected_bindings(&h);
            wrong_scope.scope_digest = &fake_digest;
            assert!(matches!(
                verify_branch_attribution(&attr, &wrong_scope, &h.executed),
                Err(BranchReceiptError::BindingMismatch {
                    field: "scopeDigest",
                    ..
                })
            ));

            // Wrong coverageDecisionDigest (policy change) fails verification.
            let mut wrong_policy = expected_bindings(&h);
            wrong_policy.coverage_decision_digest = &fake_digest;
            assert!(matches!(
                verify_branch_attribution(&attr, &wrong_policy, &h.executed),
                Err(BranchReceiptError::BindingMismatch {
                    field: "coverageDecisionDigest",
                    ..
                })
            ));

            // Wrong footprintDigest fails verification.
            let mut wrong_fp = expected_bindings(&h);
            wrong_fp.footprint_digest = &fake_digest;
            assert!(matches!(
                verify_branch_attribution(&attr, &wrong_fp, &h.executed),
                Err(BranchReceiptError::BindingMismatch {
                    field: "footprintDigest",
                    ..
                })
            ));

            // Wrong resolutionProfileDigest fails verification.
            let mut wrong_res_prof = expected_bindings(&h);
            wrong_res_prof.resolution_profile_digest = &fake_digest;
            assert!(matches!(
                verify_branch_attribution(&attr, &wrong_res_prof, &h.executed),
                Err(BranchReceiptError::BindingMismatch {
                    field: "resolutionProfileDigest",
                    ..
                })
            ));

            // Wrong evidenceCatalogDigest fails verification.
            let mut wrong_ev_cat = expected_bindings(&h);
            wrong_ev_cat.evidence_catalog_digest = &fake_digest;
            assert!(matches!(
                verify_branch_attribution(&attr, &wrong_ev_cat, &h.executed),
                Err(BranchReceiptError::BindingMismatch {
                    field: "evidenceCatalogDigest",
                    ..
                })
            ));
        }

        #[test]
        fn wrong_trace_or_lineage_fails_verification() {
            // Oracle: flyingrobots/ken#96 acceptance:
            // "A wrong parent, scope or trace fails verification."
            let (h, attr) = build_ranked_attribution();

            // Mutate trace: swap hypothetical exclusion into native exclusion.
            let mut bad_trace_attr = attr.clone();
            bad_trace_attr.trace.facts[0].native_retracted =
                bad_trace_attr.trace.facts[0].hypothetical_retracted.clone();
            bad_trace_attr.trace.facts[0].hypothetical_retracted.clear();
            assert!(
                verify_branch_attribution(&bad_trace_attr, &expected_bindings(&h), &h.executed)
                    .is_err()
            );

            // Mutate trace: valid structure with an extra hypothetical exclusion not in overlay
            // AND forged resolutionTraceDigest on receipt -> STILL rejected against overlay!
            let mut forged_trace_attr = attr.clone();
            forged_trace_attr.trace.facts[1]
                .hypothetical_retracted
                .push(BranchTraceAssertionRef {
                    run: "run-forged".to_owned(),
                    seq: "99".to_owned(),
                });
            forged_trace_attr.receipt.resolution_trace_digest =
                compute_branch_trace_digest_hex(&forged_trace_attr.trace).unwrap();
            forged_trace_attr.receipt_digest =
                verify_branch_receipt(&forged_trace_attr.receipt).unwrap();
            let err =
                verify_branch_attribution(&forged_trace_attr, &expected_bindings(&h), &h.executed)
                    .expect_err("trace hypothetical exclusions disagreeing with overlay must fail");
            assert!(matches!(
                err,
                BranchReceiptError::BindingMismatch {
                    field: "trace.hypotheticalRetracted",
                    ..
                }
            ));

            // Mutate lineage: inject bogus ref and re-digest receipt -> STILL rejected against branch_rows!
            let mut forged_lineage_attr = attr.clone();
            forged_lineage_attr.lineage.rows[0]
                .evidence_refs
                .push("parley:zz:forged:1@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned());
            forged_lineage_attr.lineage.rows[0].evidence_refs.sort();
            forged_lineage_attr.receipt.lineage_digest =
                compute_branch_lineage_digest_hex(&forged_lineage_attr.lineage).unwrap();
            let err = verify_branch_attribution(
                &forged_lineage_attr,
                &expected_bindings(&h),
                &h.executed,
            )
            .expect_err("forged lineage disagreeing with branch_rows must fail");
            assert!(matches!(
                err,
                BranchReceiptError::BindingMismatch {
                    field: "lineage",
                    ..
                }
            ));
        }

        #[test]
        fn unsupported_decomposition_keeps_both_results_and_null_delta_digest() {
            // Oracle: RFC 13 §3 & flyingrobots/ken#96 acceptance:
            // "Unsupported decomposition keeps both results and yields a null delta digest
            // with an explicit status."
            let fix = load_pr03_fixture();
            let ds = &fix.datasets.ranked151210;
            let h = execute_pr03_dataset(
                "/pr03-unsupported",
                &fix.provider,
                &fix.authority_id,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.files,
                &ds.scenario_id,
                &ds.targets,
                None,
                1,
            );
            let meta = default_meta(3);
            let attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::Unsupported {
                    measure: "CORRELATION",
                    reason: "correlation lacks a ratified per-row decomposition",
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("unsupported decomposition yields explicit receipt");

            // Explicit status + null deltaDigest.
            assert_eq!(
                attr.receipt.delta_status,
                BranchDeltaStatus::UnsupportedDecomposition
            );
            assert!(attr.receipt.delta_digest.is_none());
            assert!(attr.explanation.is_none());

            // Canonical JCS explicitly encodes `"deltaDigest":null` and status.
            let jcs = canonical_branch_receipt_jcs(&attr.receipt).unwrap();
            assert!(jcs.contains("\"deltaDigest\":null"));
            assert!(jcs.contains("\"deltaStatus\":\"unsupported_decomposition\""));

            // Structured unsupported refusal preserves both valid outcomes.
            let unsup = attr.unsupported.as_ref().expect("unsupported refusal");
            assert_eq!(unsup.code, CODE_DECOMPOSITION_UNSUPPORTED);
            assert_eq!(unsup.measure, "CORRELATION");
            assert_eq!(
                unsup.baseline_derivation_digest,
                h.executed.baseline_receipt.derivation_digest
            );
            assert_eq!(
                unsup.baseline_result_digest,
                h.executed.baseline_receipt.result_digest
            );
            assert_eq!(unsup.branch_result_digest, h.executed.branch_result_digest);

            // Both independently valid baseline and branch results remain available!
            assert_eq!(attr.baseline_rows.len(), 1);
            assert_eq!(
                attr.baseline_rows[0].fields.get("group"),
                Some(&Value::String("g1".to_owned()))
            );
            assert_eq!(attr.branch_rows.len(), 1);
            assert_eq!(
                attr.branch_rows[0].fields.get("group"),
                Some(&Value::String("g2".to_owned()))
            );

            // Round-trip strict JSON decode + independent verification pass.
            let (decoded, decoded_digest) = verify_branch_receipt_json(jcs.as_bytes()).unwrap();
            assert_eq!(decoded, attr.receipt);
            assert_eq!(decoded_digest, attr.receipt_digest);
            verify_branch_attribution(&attr, &expected_bindings(&h), &h.executed).unwrap();
        }

        #[test]
        fn identity_cycle_and_forged_reconciliation_fail_closed() {
            // Oracle: flyingrobots/ken#96 Known failure modes:
            // "An explanation referencing its own receipt would create an identity cycle."
            let (_h, attr) = build_ranked_attribution();

            // 1. Injecting `branchReceiptDigest` or `receiptDigest` into explanation JSON fails closed.
            let exp = attr.explanation.as_ref().unwrap();
            let mut exp_json: serde_json::Value = serde_json::to_value(exp).unwrap();
            exp_json.as_object_mut().unwrap().insert(
                "branchReceiptDigest".to_owned(),
                serde_json::Value::String(attr.receipt_digest.as_str().to_owned()),
            );
            let cyclic_bytes = serde_json::to_vec(&exp_json).unwrap();
            assert!(
                decode_branch_delta_json(&cyclic_bytes).is_err(),
                "explanation referencing branchReceiptDigest must be rejected"
            );

            // 2. Forged additive explanation whose contributions do not reconcile fails closed!
            let mut forged_exp = exp.clone();
            if let BranchMeasureAttribution::AdditiveWithRankBoundary { additive, .. } =
                &mut forged_exp.measure_attribution
            {
                additive.contributions[0].delta = TaggedExactInt {
                    type_tag: ken_canon::EXACT_INT_TAG.to_owned(),
                    value: "-999".to_owned(),
                };
            }
            assert!(
                verify_branch_delta_explanation(&forged_exp).is_err(),
                "forged additive contributions that fail to sum to expectedDelta must be rejected"
            );

            // 3. Forged receipt with runtime fields (`elapsedMs`, `viewerBuild`, `releaseDecision`)
            //    or self-digest (`receiptDigest`) fails strict JSON decode!
            for forbidden in [
                "receiptDigest",
                "elapsedMs",
                "metadata",
                "viewerBuild",
                "releaseDecision",
            ] {
                let mut r_json: serde_json::Value = serde_json::to_value(&attr.receipt).unwrap();
                r_json.as_object_mut().unwrap().insert(
                    forbidden.to_owned(),
                    serde_json::Value::String("bad".to_owned()),
                );
                let bytes = serde_json::to_vec(&r_json).unwrap();
                assert!(
                    verify_branch_receipt_json(&bytes).is_err(),
                    "receipt JSON containing forbidden field `{forbidden}` must fail closed"
                );
            }

            // 4. Forged scenario where scenarioDigest does not equal ken.scenario/v1 fails closed.
            let mut bad_scenario_receipt = attr.receipt.clone();
            bad_scenario_receipt.scenario_digest = "01".repeat(32);
            assert!(matches!(
                verify_branch_receipt(&bad_scenario_receipt),
                Err(BranchReceiptError::DigestMismatch {
                    domain: SCENARIO_VERSION,
                    ..
                })
            ));
        }
    }

    // =======================================================================
    // FUZZ & STRESS SUITE (`ken_t04_contract::stress`)
    // =======================================================================
    mod stress {
        use super::*;

        type ReceiptMutator = (&'static str, Box<dyn Fn(&mut BranchReceipt)>);

        #[test]
        #[allow(clippy::too_many_lines)]
        fn mutating_each_of_the_23_bound_fields_independently_breaks_digest_and_verification() {
            // Oracle: flyingrobots/ken#96 Test plan:
            // "Fuzz and stress — Permute references and mutate each bound field independently."
            let fix = load_pr03_fixture();
            let ds = &fix.datasets.ranked151210;
            let h = execute_pr03_dataset(
                "/pr03-mutate-all",
                &fix.provider,
                &fix.authority_id,
                &ds.namespace,
                &ds.relation,
                &ds.authorization_scope,
                &ds.files,
                &ds.scenario_id,
                &ds.targets,
                None,
                1,
            );
            let meta = default_meta(12);
            let attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::AdditiveWithRankBoundary {
                    grain_fields: &["group"],
                    group_field: "group",
                    measure_field: "value",
                    rank_field: "group",
                    limit: 1,
                    predicate: None,
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("baseline attribution");

            let orig_digest = attr.receipt_digest.as_str().to_owned();
            let inputs = BranchVerificationInputs {
                expected_parent_artifact_digest: &h.parent_artifact_digest,
                baseline_receipt: &h.executed.baseline_receipt,
                baseline_rows: &h.executed.baseline_rows,
                branch_rows: &h.executed.branch_rows,
                overlay: &h.overlay,
                trace: &attr.trace,
                lineage: &attr.lineage,
                expected_query_ir_digest: &h.executed.baseline_receipt.query_ir_digest,
                expected_catalog_digest: &h.executed.baseline_receipt.catalog_digest,
                expected_evidence_catalog_digest: &h.evidence_catalog_digest,
                expected_numeric_profile_digest: &h
                    .executed
                    .baseline_receipt
                    .numeric_profile_digest,
                expected_execution_profile: &h.executed.baseline_receipt.execution_profile,
                expected_resolution_profile_digest: &h.resolution_profile_digest,
                expected_scope_digest: h.overlay.scope_digest(),
                expected_footprint_digest: h.source_token.footprint_digest(),
                expected_coverage_decision_digest: &h.source_token.decision_digests()[0],
                explanation: attr.explanation.as_ref(),
            };

            let alt_hex = |byte: u8| format!("{byte:02x}").repeat(32);
            let b64_profile_digest = profile_digest_hex(NumericProfile::Binary64FiniteV1).unwrap();

            let mutations: Vec<ReceiptMutator> = vec![
                (
                    "version",
                    Box::new(|r| r.version = "ken.branch-receipt/v2".to_owned()),
                ),
                (
                    "isCounterfactual",
                    Box::new(|r| r.is_counterfactual = false),
                ),
                (
                    "scenarioId",
                    Box::new(|r| r.scenario_id = "mutated-scenario".to_owned()),
                ),
                (
                    "scenarioDigest",
                    Box::new(move |r| r.scenario_digest = alt_hex(0x11)),
                ),
                (
                    "overlayDigest",
                    Box::new(move |r| {
                        r.overlay_digest = alt_hex(0x12);
                        // Even if attacker honestly recomputes scenarioDigest, verification must still fail!
                        let s = ScenarioIdentity::new(
                            &r.base_cut_digest,
                            &r.overlay_digest,
                            &r.resolution_profile_digest,
                        )
                        .unwrap();
                        r.scenario_digest = compute_scenario_digest(&s).unwrap().into_inner();
                    }),
                ),
                (
                    "parentArtifactDigest",
                    Box::new(move |r| r.parent_artifact_digest = alt_hex(0x13)),
                ),
                (
                    "baseCutDigest",
                    Box::new(move |r| {
                        r.base_cut_digest = alt_hex(0x14);
                        let s = ScenarioIdentity::new(
                            &r.base_cut_digest,
                            &r.overlay_digest,
                            &r.resolution_profile_digest,
                        )
                        .unwrap();
                        r.scenario_digest = compute_scenario_digest(&s).unwrap().into_inner();
                    }),
                ),
                (
                    "baselineDerivationDigest",
                    Box::new(move |r| r.baseline_derivation_digest = alt_hex(0x15)),
                ),
                (
                    "baselineResultDigest",
                    Box::new(move |r| r.baseline_result_digest = alt_hex(0x16)),
                ),
                (
                    "queryIrDigest",
                    Box::new(move |r| r.query_ir_digest = alt_hex(0x17)),
                ),
                (
                    "catalogDigest",
                    Box::new(move |r| r.catalog_digest = alt_hex(0x18)),
                ),
                (
                    "evidenceCatalogDigest",
                    Box::new(move |r| r.evidence_catalog_digest = alt_hex(0x19)),
                ),
                (
                    "numericProfileDigest",
                    Box::new(move |r| r.numeric_profile_digest = b64_profile_digest.clone()),
                ),
                (
                    "executionProfile",
                    Box::new(|r| r.execution_profile = "ken.exec/v2".to_owned()),
                ),
                (
                    "resolutionProfileDigest",
                    Box::new(move |r| {
                        r.resolution_profile_digest = alt_hex(0x1a);
                        let s = ScenarioIdentity::new(
                            &r.base_cut_digest,
                            &r.overlay_digest,
                            &r.resolution_profile_digest,
                        )
                        .unwrap();
                        r.scenario_digest = compute_scenario_digest(&s).unwrap().into_inner();
                    }),
                ),
                (
                    "scopeDigest",
                    Box::new(move |r| r.scope_digest = alt_hex(0x1b)),
                ),
                (
                    "footprintDigest",
                    Box::new(move |r| r.footprint_digest = alt_hex(0x1c)),
                ),
                (
                    "coverageDecisionDigest",
                    Box::new(move |r| r.coverage_decision_digest = alt_hex(0x1d)),
                ),
                (
                    "resolutionTraceDigest",
                    Box::new(move |r| r.resolution_trace_digest = alt_hex(0x1e)),
                ),
                (
                    "lineageDigest",
                    Box::new(move |r| r.lineage_digest = alt_hex(0x1f)),
                ),
                (
                    "resultDigest",
                    Box::new(move |r| r.result_digest = alt_hex(0x20)),
                ),
                (
                    "deltaStatus",
                    Box::new(|r| r.delta_status = BranchDeltaStatus::EvidenceOnly),
                ),
                (
                    "deltaDigest",
                    Box::new(move |r| r.delta_digest = Some(alt_hex(0x21))),
                ),
            ];

            // Confirm all 23 RFC 13 §3 fields are covered.
            assert_eq!(mutations.len(), 23);

            let mut distinct_digests = BTreeSet::new();
            distinct_digests.insert(orig_digest.clone());

            for (field, mutate) in &mutations {
                let mut mutated = attr.receipt.clone();
                mutate(&mut mutated);
                let new_digest = compute_branch_receipt_digest_hex(&mutated).unwrap();
                assert_ne!(
                    new_digest, orig_digest,
                    "mutating bound field `{field}` MUST change branch receipt digest"
                );
                assert!(
                    distinct_digests.insert(new_digest),
                    "mutating `{field}` collided with another receipt digest"
                );
                assert!(
                    verify_branch_receipt_against_artifacts(&mutated, &inputs).is_err(),
                    "mutating bound field `{field}` MUST fail independent verification"
                );
            }
        }

        #[test]
        fn permuting_evidence_refs_and_trace_lists_preserves_canonical_commitments() {
            // Oracle: flyingrobots/ken#96 Test plan:
            // "Fuzz and stress — Permute references and mutate each bound field independently."
            let base_refs = [
                "parley:a:run-1:1@1111111111111111111111111111111111111111111111111111111111111111",
                "parley:b:run-1:2@2222222222222222222222222222222222222222222222222222222222222222",
                "parley:c:run-2:10@3333333333333333333333333333333333333333333333333333333333333333",
                "parley:d:run-2:2@4444444444444444444444444444444444444444444444444444444444444444",
            ];

            // Deterministic Heap's algorithm over all 24 permutations of 4 refs (plus duplicates).
            let mut perms: Vec<[usize; 4]> = Vec::new();
            for a in 0..4 {
                for b in 0..4 {
                    if b == a {
                        continue;
                    }
                    for c in 0..4 {
                        if c == a || c == b {
                            continue;
                        }
                        let d = 6 - a - b - c;
                        perms.push([a, b, c, d]);
                    }
                }
            }
            assert_eq!(perms.len(), 24);

            let make_row = |indices: &[usize]| {
                let mut refs: Vec<String> =
                    indices.iter().map(|&i| base_refs[i].to_owned()).collect();
                refs.push(base_refs[indices[0]].to_owned()); // intentional duplicate
                Row::with_evidence(
                    BTreeMap::from([("group".to_owned(), Value::String("g1".to_owned()))]),
                    refs,
                )
            };

            let canonical_lineage = BranchLineageRecord::from_rows(&[make_row(&perms[0])]).unwrap();
            let canonical_digest = compute_branch_lineage_digest_hex(&canonical_lineage).unwrap();
            let canonical_jcs = canonical_branch_lineage_jcs(&canonical_lineage).unwrap();

            for perm in &perms {
                let lin = BranchLineageRecord::from_rows(&[make_row(perm)]).unwrap();
                assert_eq!(lin, canonical_lineage);
                assert_eq!(
                    compute_branch_lineage_digest_hex(&lin).unwrap(),
                    canonical_digest
                );
                assert_eq!(canonical_branch_lineage_jcs(&lin).unwrap(), canonical_jcs);
                assert_eq!(verify_branch_lineage(&lin).unwrap(), canonical_digest);
            }

            // Permuting BranchResolutionTrace facts & exclusion lists in input yields identical
            // canonical BranchTraceRecord and digest.
            let base_trace = ken_history::BranchResolutionTrace {
                scenario_id: "perm-test".to_owned(),
                overlay_digest: "22".repeat(32),
                base_cut_id: "11".repeat(32),
                provider: "parley-vous".to_owned(),
                namespace: "ns".to_owned(),
                relation: "items".to_owned(),
                scope_digest: "99".repeat(32),
                facts: vec![
                    ken_history::BranchFactTrace {
                        fact_id: "f2".to_owned(),
                        disposition: ken_history::ResolutionDisposition::Asserted,
                        winner: Some(ken_history::AssertionId::new("run-a", 1)),
                        winning_evidence_sha256: Some("aa".repeat(32)),
                        considered: vec![ken_history::AssertionId::new("run-a", 1)],
                        native_retracted: vec![
                            ken_history::AssertionId::new("run-a", 10),
                            ken_history::AssertionId::new("run-a", 2),
                        ],
                        hypothetical_retracted: vec![
                            ken_history::AssertionId::new("run-b", 20),
                            ken_history::AssertionId::new("run-b", 3),
                        ],
                    },
                    ken_history::BranchFactTrace {
                        fact_id: "f1".to_owned(),
                        disposition: ken_history::ResolutionDisposition::Empty,
                        winner: None,
                        winning_evidence_sha256: None,
                        considered: Vec::new(),
                        native_retracted: Vec::new(),
                        hypothetical_retracted: vec![ken_history::AssertionId::new("run-c", 1)],
                    },
                ],
            };
            let mut reversed_trace = base_trace.clone();
            reversed_trace.facts.reverse();
            reversed_trace.facts[1].native_retracted.reverse();
            reversed_trace.facts[1].hypothetical_retracted.reverse();

            let enc_a = BranchTraceRecord::from_resolution_trace(&base_trace).unwrap();
            let enc_b = BranchTraceRecord::from_resolution_trace(&reversed_trace).unwrap();
            assert_eq!(enc_a, enc_b);
            assert_eq!(
                compute_branch_trace_digest_hex(&enc_a).unwrap(),
                compute_branch_trace_digest_hex(&enc_b).unwrap()
            );
            // Numeric sequence ordering: 2 comes before 10, 3 comes before 20.
            assert_eq!(enc_a.facts[1].native_retracted[0].seq, "2");
            assert_eq!(enc_a.facts[1].native_retracted[1].seq, "10");
            assert_eq!(enc_a.facts[1].hypothetical_retracted[0].seq, "3");
            assert_eq!(enc_a.facts[1].hypothetical_retracted[1].seq, "20");
        }
    }
}
