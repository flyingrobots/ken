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
        BranchAttribution, BranchAttributionRequest, BranchDeltaExplanation, BranchDeltaStatus,
        BranchDeltaStrategy, BranchExpectedBindings, BranchLineageRecord, BranchMeasureAttribution,
        BranchReceipt, BranchReceiptError, BranchReceiptMetadata, BranchTraceAssertionRef,
        BranchTraceDisposition, BranchTraceFactRecord, BranchTraceRecord, BranchTransitionKind,
        BranchUnsupportedDecomposition, BranchVerificationInputs, CODE_DECOMPOSITION_UNSUPPORTED,
        CanonicalAdditiveDelta, CanonicalAvgDelta, CanonicalContribution,
        CanonicalContributionKind, CanonicalContributionReason, CanonicalGroupReconciliation,
        CanonicalOrderStatDelta, CanonicalOrderStatKind, CanonicalRankBoundaryDelta, OrderStatKind,
        SCENARIO_VERSION, ScenarioIdentity, TaggedExactInt, TaggedExactRational,
        attribute_executed_branch, canonical_branch_delta_jcs, canonical_branch_lineage_jcs,
        canonical_branch_receipt_jcs, canonical_branch_trace_jcs,
        canonical_resolution_profile_digest_hex, canonical_scenario_jcs,
        compute_branch_delta_digest_hex, compute_branch_lineage_digest_hex,
        compute_branch_receipt_digest_hex, compute_branch_trace_digest_hex,
        compute_scenario_digest, decode_branch_delta_json, decode_branch_lineage_json,
        decode_branch_trace_json, decode_scenario_json, verify_branch_attribution,
        verify_branch_delta_explanation, verify_branch_lineage, verify_branch_receipt,
        verify_branch_receipt_against_artifacts, verify_branch_receipt_json,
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
        build_trust_and_admit_with_subject(
            ds,
            ir,
            overlay,
            PARLEY_PROVIDER_KIND,
            &ds.namespace,
            RESOLVER_VERSION,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn build_trust_and_admit_with_subject(
        ds: &MountedDataset,
        ir: &QueryIr,
        overlay: &AssertionOverlay,
        provider_kind: &str,
        subject_namespace: &str,
        resolver_version: &str,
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
                    allowed_providers: vec![provider_kind.to_owned()],
                    allowed_namespaces: vec![subject_namespace.to_owned()],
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
            provider_kind: provider_kind.to_owned(),
            namespace: subject_namespace.to_owned(),
            native_cut_digest: ds.cut_id.clone(),
            resolver_version: resolver_version.to_owned(),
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

        let mut store = CutBoundSegmentStore::new(provider_kind, subject_namespace, &ds.cut_id)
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

        fn tagged_int(value: &str) -> TaggedExactInt {
            TaggedExactInt {
                type_tag: ken_canon::EXACT_INT_TAG.to_owned(),
                value: value.to_owned(),
            }
        }

        fn synthetic_explanation(
            baseline_result_digest: &str,
            branch_result_digest: &str,
            measure_attribution: BranchMeasureAttribution,
        ) -> BranchDeltaExplanation {
            BranchDeltaExplanation {
                version: BRANCH_DELTA_VERSION.to_owned(),
                scenario_digest: "11".repeat(32),
                baseline_derivation_digest: "22".repeat(32),
                baseline_result_digest: baseline_result_digest.to_owned(),
                branch_result_digest: branch_result_digest.to_owned(),
                branch_lineage_digest: "33".repeat(32),
                silver_transitions: Vec::new(),
                measure_attribution,
            }
        }

        #[test]
        fn i1_forged_rank_boundary_and_duplicate_rankings_fail_closed() {
            // Oracle: Train I pre-audit I-1 — CanonicalRankBoundaryDelta must derive
            // entered/exited/reordered from (beforeRanking, afterRanking, limit) and
            // reject duplicate keys so forged explanations cannot hide rank flips as zero_delta.
            let d1 = "55".repeat(32);
            let d2 = "cc".repeat(32);

            // 1. Forged RankBoundary hiding a g1 -> g2 rank flip with empty entered/exited/reordered.
            let hidden_flip = synthetic_explanation(
                &d1,
                &d1,
                BranchMeasureAttribution::RankBoundary {
                    rank: CanonicalRankBoundaryDelta {
                        limit: 1,
                        entered: Vec::new(),
                        exited: Vec::new(),
                        reordered: Vec::new(),
                        before_ranking: vec!["g1".to_owned()],
                        after_ranking: vec!["g2".to_owned()],
                    },
                },
            );
            assert!(
                verify_branch_delta_explanation(&hidden_flip).is_err(),
                "forged RankBoundary hiding g1 -> g2 flip with empty entered/exited/reordered must fail closed"
            );

            // 2. Fabricated entered/exited/reordered contradicting unchanged rankings.
            let fabricated = synthetic_explanation(
                &d1,
                &d2,
                BranchMeasureAttribution::RankBoundary {
                    rank: CanonicalRankBoundaryDelta {
                        limit: 2,
                        entered: vec!["g9".to_owned()],
                        exited: Vec::new(),
                        reordered: Vec::new(),
                        before_ranking: vec!["g1".to_owned()],
                        after_ranking: vec!["g1".to_owned()],
                    },
                },
            );
            assert!(
                verify_branch_delta_explanation(&fabricated).is_err(),
                "fabricated entered key contradicting unchanged rankings must fail closed"
            );

            // 3. Duplicate key in beforeRanking.
            let dup_before = synthetic_explanation(
                &d1,
                &d2,
                BranchMeasureAttribution::RankBoundary {
                    rank: CanonicalRankBoundaryDelta {
                        limit: 2,
                        entered: vec!["g2".to_owned()],
                        exited: Vec::new(),
                        reordered: Vec::new(),
                        before_ranking: vec!["g1".to_owned(), "g1".to_owned()],
                        after_ranking: vec!["g1".to_owned(), "g2".to_owned()],
                    },
                },
            );
            assert!(
                verify_branch_delta_explanation(&dup_before).is_err(),
                "duplicate key in beforeRanking must fail closed"
            );

            // 4. Duplicate key in afterRanking.
            let dup_after = synthetic_explanation(
                &d1,
                &d2,
                BranchMeasureAttribution::RankBoundary {
                    rank: CanonicalRankBoundaryDelta {
                        limit: 2,
                        entered: Vec::new(),
                        exited: vec!["g2".to_owned()],
                        reordered: Vec::new(),
                        before_ranking: vec!["g1".to_owned(), "g2".to_owned()],
                        after_ranking: vec!["g1".to_owned(), "g1".to_owned()],
                    },
                },
            );
            assert!(
                verify_branch_delta_explanation(&dup_after).is_err(),
                "duplicate key in afterRanking must fail closed"
            );

            // 5. Legitimate reordered rank boundary passes.
            let valid_reordered = synthetic_explanation(
                &d1,
                &d2,
                BranchMeasureAttribution::RankBoundary {
                    rank: CanonicalRankBoundaryDelta {
                        limit: 2,
                        entered: Vec::new(),
                        exited: Vec::new(),
                        reordered: vec!["g1".to_owned(), "g2".to_owned()],
                        before_ranking: vec!["g1".to_owned(), "g2".to_owned()],
                        after_ranking: vec!["g2".to_owned(), "g1".to_owned()],
                    },
                },
            );
            verify_branch_delta_explanation(&valid_reordered)
                .expect("consistent reordered rank boundary must pass");
        }

        #[test]
        fn i2_zero_delta_with_distinct_result_digests_fails_closed() {
            // Oracle: Train I pre-audit I-2 — ZeroDelta requires baselineResultDigest == resultDigest
            // on both BranchReceipt and BranchDeltaExplanation (E19 uses EvidenceOnly, not ZeroDelta).
            let (_h, attr) = build_ranked_attribution();

            // 1. Receipt claiming zero_delta while baselineResultDigest != resultDigest fails closed.
            let mut mismatched_receipt = attr.receipt.clone();
            mismatched_receipt.delta_status = BranchDeltaStatus::ZeroDelta;
            assert_ne!(
                mismatched_receipt.baseline_result_digest,
                mismatched_receipt.result_digest
            );
            assert!(
                verify_branch_receipt(&mismatched_receipt).is_err(),
                "zero_delta receipt with distinct baselineResultDigest and resultDigest must fail closed"
            );

            // Positive control: zero_delta receipt with matching result digests passes.
            let mut matching_receipt = mismatched_receipt;
            matching_receipt.result_digest = matching_receipt.baseline_result_digest.clone();
            verify_branch_receipt(&matching_receipt)
                .expect("zero_delta receipt with identical result digests must pass");

            // 2. Explanation classifying as zero_delta while baselineResultDigest != branchResultDigest fails closed.
            let mismatched_exp = synthetic_explanation(
                &"55".repeat(32),
                &"cc".repeat(32),
                BranchMeasureAttribution::SilverOnly,
            );
            assert!(
                verify_branch_delta_explanation(&mismatched_exp).is_err(),
                "zero_delta explanation with distinct baselineResultDigest and branchResultDigest must fail closed"
            );

            // Positive control: zero_delta explanation with identical result digests passes.
            let matching_exp = synthetic_explanation(
                &"55".repeat(32),
                &"55".repeat(32),
                BranchMeasureAttribution::SilverOnly,
            );
            verify_branch_delta_explanation(&matching_exp)
                .expect("zero_delta explanation with identical result digests must pass");
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn i3_verify_branch_attribution_rejects_trace_substitution_unsupported_tampering_and_executed_header_mismatch()
         {
            // Oracle: Train I pre-audit I-3 — verify_branch_attribution must enforce
            // executed.resolution_trace equivalence, attribution.unsupported validity, and
            // ExecutedBranch header invariants; adapter must reject blank/NUL unsupported fields.
            let (h, attr) = build_ranked_attribution();
            let bindings = expected_bindings(&h);

            // (a) Trace substitution: mutate a non-excluded fact's winningEvidenceSha256 and
            //     recompute resolutionTraceDigest + receipt_digest so overlay targets still match.
            let mut substituted_trace = attr.clone();
            substituted_trace.trace.facts[1].winning_evidence_sha256 = Some("dd".repeat(32));
            substituted_trace.receipt.resolution_trace_digest =
                compute_branch_trace_digest_hex(&substituted_trace.trace).unwrap();
            substituted_trace.receipt_digest =
                verify_branch_receipt(&substituted_trace.receipt).unwrap();
            assert!(
                verify_branch_attribution(&substituted_trace, &bindings, &h.executed).is_err(),
                "substituted trace diverging from executed.resolution_trace must fail closed"
            );

            // (b1) Explained attribution with bogus Some(unsupported) must fail closed.
            let mut extra_unsup = attr.clone();
            extra_unsup.unsupported = Some(BranchUnsupportedDecomposition::new(
                "MEDIAN",
                &attr.receipt.scenario_digest,
                &attr.receipt.baseline_derivation_digest,
                &attr.receipt.baseline_result_digest,
                &attr.receipt.result_digest,
                "forged refusal on explained branch",
            ));
            assert!(
                verify_branch_attribution(&extra_unsup, &bindings, &h.executed).is_err(),
                "explained attribution carrying Some(unsupported) must fail closed"
            );

            // (b2) UnsupportedDecomposition attribution tampered in every field must fail closed.
            let meta = default_meta(4);
            let unsup_attr = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::Unsupported {
                    measure: "CORRELATION",
                    reason: "unsupported decomposition",
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("valid unsupported attribution");

            let mut missing_unsup = unsup_attr.clone();
            missing_unsup.unsupported = None;
            assert!(
                verify_branch_attribution(&missing_unsup, &bindings, &h.executed).is_err(),
                "unsupported_decomposition with unsupported = None must fail closed"
            );

            let mut bad_code = unsup_attr.clone();
            bad_code.unsupported.as_mut().unwrap().code = "WRONG_CODE".to_owned();
            assert!(verify_branch_attribution(&bad_code, &bindings, &h.executed).is_err());

            let mut blank_measure = unsup_attr.clone();
            blank_measure.unsupported.as_mut().unwrap().measure = "   ".to_owned();
            assert!(verify_branch_attribution(&blank_measure, &bindings, &h.executed).is_err());

            let mut nul_reason = unsup_attr.clone();
            nul_reason.unsupported.as_mut().unwrap().reason = "bad\0reason".to_owned();
            assert!(verify_branch_attribution(&nul_reason, &bindings, &h.executed).is_err());

            let mut bad_scenario = unsup_attr.clone();
            bad_scenario.unsupported.as_mut().unwrap().scenario_digest = "aa".repeat(32);
            assert!(verify_branch_attribution(&bad_scenario, &bindings, &h.executed).is_err());

            let mut bad_base_deriv = unsup_attr.clone();
            bad_base_deriv
                .unsupported
                .as_mut()
                .unwrap()
                .baseline_derivation_digest = "bb".repeat(32);
            assert!(verify_branch_attribution(&bad_base_deriv, &bindings, &h.executed).is_err());

            let mut bad_base_res = unsup_attr.clone();
            bad_base_res
                .unsupported
                .as_mut()
                .unwrap()
                .baseline_result_digest = "cc".repeat(32);
            assert!(verify_branch_attribution(&bad_base_res, &bindings, &h.executed).is_err());

            let mut bad_branch_res = unsup_attr.clone();
            bad_branch_res
                .unsupported
                .as_mut()
                .unwrap()
                .branch_result_digest = "dd".repeat(32);
            assert!(verify_branch_attribution(&bad_branch_res, &bindings, &h.executed).is_err());

            // (b3) Adapter rejects blank/NUL measure or reason for BranchDeltaStrategy::Unsupported.
            for (measure, reason) in [
                ("   ", "valid reason"),
                ("bad\0measure", "valid reason"),
                ("VALID", "   "),
                ("VALID", "bad\0reason"),
            ] {
                let err = attribute_executed_branch(&BranchAttributionRequest {
                    executed: &h.executed,
                    overlay: &h.overlay,
                    admission_token: &h.source_token,
                    parent_artifact_digest: &h.parent_artifact_digest,
                    evidence_catalog_digest: &h.evidence_catalog_digest,
                    resolution_profile_digest: &h.resolution_profile_digest,
                    strategy: BranchDeltaStrategy::Unsupported { measure, reason },
                    budget: ExactBudget::default(),
                    metadata: &meta,
                })
                .expect_err("blank or NUL unsupported measure/reason must fail closed");
                assert!(matches!(
                    err,
                    BranchReceiptError::StructuralViolation { .. }
                ));
            }

            // (c) ExecutedBranch header tampering must fail closed.
            let mut non_cf = h.executed.clone();
            non_cf.is_counterfactual = false;
            assert!(verify_branch_attribution(&attr, &bindings, &non_cf).is_err());

            let mut bad_scenario_id = h.executed.clone();
            bad_scenario_id.scenario_id = "tampered-scenario-id".to_owned();
            assert!(verify_branch_attribution(&attr, &bindings, &bad_scenario_id).is_err());

            let mut bad_overlay_digest = h.executed.clone();
            bad_overlay_digest.overlay_digest = "ee".repeat(32);
            assert!(verify_branch_attribution(&attr, &bindings, &bad_overlay_digest).is_err());

            let mut bad_base_cut = h.executed.clone();
            bad_base_cut.base_cut_id = "ff".repeat(32);
            assert!(verify_branch_attribution(&attr, &bindings, &bad_base_cut).is_err());

            let mut bad_result_digest = h.executed.clone();
            bad_result_digest.branch_result_digest = "12".repeat(32);
            assert!(verify_branch_attribution(&attr, &bindings, &bad_result_digest).is_err());
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn i4_attribute_executed_branch_rejects_unbound_token_subject_fields() {
            // Oracle: Train I pre-audit I-4 — validate_token_against_executed must bind
            // provider_kind, namespace, resolver_version (resolution_profile_digest),
            // source_history_digest, and required evidence_catalog_digest.
            let fix = load_pr03_fixture();
            let ds_cfg = &fix.datasets.ranked151210;
            let ds = mount_files(
                "/pr03-i4",
                &fix.provider,
                &fix.authority_id,
                &ds_cfg.namespace,
                &ds_cfg.relation,
                &ds_cfg.authorization_scope,
                &ds_cfg.files,
            );
            let h = execute_pr03_dataset(
                "/pr03-i4-exec",
                &fix.provider,
                &fix.authority_id,
                &ds_cfg.namespace,
                &ds_cfg.relation,
                &ds_cfg.authorization_scope,
                &ds_cfg.files,
                &ds_cfg.scenario_id,
                &ds_cfg.targets,
                None,
                1,
            );
            let ir = ranked_top_k_query_ir(&ds.relation, None, 1);
            let meta = default_meta(7);

            // 1. Mismatched resolution_profile_digest (request uses resolver v2 while token bound v1).
            let alt_res_profile = canonical_resolution_profile_digest_hex("ken.resolver/v2")
                .expect("alt resolution profile digest");
            let err = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &alt_res_profile,
                strategy: BranchDeltaStrategy::SilverDiffOnly {
                    grain_fields: &["group"],
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect_err(
                "mismatched resolutionProfileDigest vs token resolver_version must fail closed",
            );
            assert!(matches!(
                err,
                BranchReceiptError::BindingMismatch {
                    field: "resolutionProfileDigest",
                    ..
                }
            ));

            // 2. Mismatched evidence_catalog_digest.
            let alt_ev_cat = "aa".repeat(32);
            let err = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &h.source_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &alt_ev_cat,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::SilverDiffOnly {
                    grain_fields: &["group"],
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect_err("mismatched evidenceCatalogDigest must fail closed");
            assert!(matches!(
                err,
                BranchReceiptError::BindingMismatch {
                    field: "evidenceCatalogDigest",
                    ..
                }
            ));

            // 3. Token admitted for a different provider_kind targeting the same overlay digest.
            let (wrong_provider_token, _, _) = build_trust_and_admit_with_subject(
                &ds,
                &ir,
                &h.overlay,
                "other-provider",
                &ds.namespace,
                RESOLVER_VERSION,
            );
            let err = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &wrong_provider_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::SilverDiffOnly {
                    grain_fields: &["group"],
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect_err("token with mismatched provider_kind must fail closed");
            assert!(matches!(
                err,
                BranchReceiptError::BindingMismatch {
                    field: "providerKind",
                    ..
                }
            ));

            // 4. Token admitted for a different namespace targeting the same overlay digest.
            let (wrong_ns_token, _, _) = build_trust_and_admit_with_subject(
                &ds,
                &ir,
                &h.overlay,
                PARLEY_PROVIDER_KIND,
                "other-namespace",
                RESOLVER_VERSION,
            );
            let err = attribute_executed_branch(&BranchAttributionRequest {
                executed: &h.executed,
                overlay: &h.overlay,
                admission_token: &wrong_ns_token,
                parent_artifact_digest: &h.parent_artifact_digest,
                evidence_catalog_digest: &h.evidence_catalog_digest,
                resolution_profile_digest: &h.resolution_profile_digest,
                strategy: BranchDeltaStrategy::SilverDiffOnly {
                    grain_fields: &["group"],
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect_err("token with mismatched namespace must fail closed");
            assert!(matches!(
                err,
                BranchReceiptError::BindingMismatch {
                    field: "namespace",
                    ..
                }
            ));
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn i5_non_canonical_ints_and_additive_avg_order_stat_trace_invariants_fail_closed() {
            // Oracle: Train I pre-audit I-5 — reject non-canonical ken.int/v1 literals,
            // negative AVG denominators, inconsistent additive sign/reason pairs,
            // overlapping order-stat contributor sets, and retraction-free Empty trace facts.
            let d1 = "55".repeat(32);
            let d2 = "cc".repeat(32);

            // (a) Non-canonical ken.int/v1 literals ("0015", "-0") rejected.
            for bad_lit in ["0015", "-0", "00", "-05"] {
                let bad_add = synthetic_explanation(
                    &d1,
                    &d2,
                    BranchMeasureAttribution::AdditiveSum {
                        group_field: "group".to_owned(),
                        measure_field: "value".to_owned(),
                        report: CanonicalAdditiveDelta {
                            contributions: vec![CanonicalContribution {
                                grain_key: "group=g1".to_owned(),
                                group_key: "g1".to_owned(),
                                kind: CanonicalContributionKind::Credit,
                                reason: CanonicalContributionReason::NewArrival,
                                delta: tagged_int(if bad_lit == "-0" || bad_lit == "00" {
                                    "15"
                                } else {
                                    bad_lit
                                }),
                                evidence_refs: vec!["ev-1".to_owned()],
                            }],
                            group_reconciliations: vec![CanonicalGroupReconciliation {
                                group_key: "g1".to_owned(),
                                before_total: Some(tagged_int(
                                    if bad_lit == "-0" || bad_lit == "00" {
                                        bad_lit
                                    } else {
                                        "0"
                                    },
                                )),
                                after_total: Some(tagged_int(if bad_lit == "-05" {
                                    "-5"
                                } else {
                                    "15"
                                })),
                                expected_delta: tagged_int(if bad_lit == "-05" {
                                    "-5"
                                } else {
                                    "15"
                                }),
                                sum_of_contributions: tagged_int(if bad_lit == "-05" {
                                    "-5"
                                } else {
                                    "15"
                                }),
                                reconciled: true,
                            }],
                            all_reconciled: true,
                        },
                    },
                );
                assert!(
                    verify_branch_delta_explanation(&bad_add).is_err(),
                    "non-canonical ken.int/v1 literal {bad_lit:?} must fail closed"
                );
            }

            // (b) Negative AVG denominators rejected.
            let neg_before_den = synthetic_explanation(
                &d1,
                &d2,
                BranchMeasureAttribution::Avg {
                    measure_field: "value".to_owned(),
                    avg: Box::new(CanonicalAvgDelta {
                        before_numerator: tagged_int("10"),
                        before_denominator: tagged_int("-2"),
                        after_numerator: tagged_int("10"),
                        after_denominator: tagged_int("2"),
                        numerator_delta: tagged_int("0"),
                        denominator_delta: tagged_int("4"),
                        before_avg: Some(TaggedExactRational {
                            type_tag: ken_canon::EXACT_RATIONAL_TAG.to_owned(),
                            num: "-5".to_owned(),
                            den: "1".to_owned(),
                        }),
                        after_avg: Some(TaggedExactRational {
                            type_tag: ken_canon::EXACT_RATIONAL_TAG.to_owned(),
                            num: "5".to_owned(),
                            den: "1".to_owned(),
                        }),
                        has_unique_per_row_attribution: false,
                    }),
                },
            );
            assert!(
                verify_branch_delta_explanation(&neg_before_den).is_err(),
                "AVG with negative beforeDenominator must fail closed"
            );

            let neg_after_den = synthetic_explanation(
                &d1,
                &d2,
                BranchMeasureAttribution::Avg {
                    measure_field: "value".to_owned(),
                    avg: Box::new(CanonicalAvgDelta {
                        before_numerator: tagged_int("10"),
                        before_denominator: tagged_int("2"),
                        after_numerator: tagged_int("10"),
                        after_denominator: tagged_int("-2"),
                        numerator_delta: tagged_int("0"),
                        denominator_delta: tagged_int("-4"),
                        before_avg: Some(TaggedExactRational {
                            type_tag: ken_canon::EXACT_RATIONAL_TAG.to_owned(),
                            num: "5".to_owned(),
                            den: "1".to_owned(),
                        }),
                        after_avg: Some(TaggedExactRational {
                            type_tag: ken_canon::EXACT_RATIONAL_TAG.to_owned(),
                            num: "-5".to_owned(),
                            den: "1".to_owned(),
                        }),
                        has_unique_per_row_attribution: false,
                    }),
                },
            );
            assert!(
                verify_branch_delta_explanation(&neg_after_den).is_err(),
                "AVG with negative afterDenominator must fail closed"
            );

            // (c) Additive kind/reason compatibility and count unit-delta invariants.
            let make_single_report =
                |kind: CanonicalContributionKind,
                 reason: CanonicalContributionReason,
                 delta: &str,
                 before: &str,
                 after: &str| CanonicalAdditiveDelta {
                    contributions: vec![CanonicalContribution {
                        grain_key: "group=g1".to_owned(),
                        group_key: "g1".to_owned(),
                        kind,
                        reason,
                        delta: tagged_int(delta),
                        evidence_refs: vec!["ev-1".to_owned()],
                    }],
                    group_reconciliations: vec![CanonicalGroupReconciliation {
                        group_key: "g1".to_owned(),
                        before_total: Some(tagged_int(before)),
                        after_total: Some(tagged_int(after)),
                        expected_delta: tagged_int(delta),
                        sum_of_contributions: tagged_int(delta),
                        reconciled: true,
                    }],
                    all_reconciled: true,
                };
            let make_single_sum_contrib = |kind: CanonicalContributionKind,
                                           reason: CanonicalContributionReason,
                                           delta: &str,
                                           before: &str,
                                           after: &str| {
                synthetic_explanation(
                    &d1,
                    &d2,
                    BranchMeasureAttribution::AdditiveSum {
                        group_field: "group".to_owned(),
                        measure_field: "value".to_owned(),
                        report: make_single_report(kind, reason, delta, before, after),
                    },
                )
            };
            let make_single_count_contrib =
                |kind: CanonicalContributionKind,
                 reason: CanonicalContributionReason,
                 delta: &str,
                 before: &str,
                 after: &str| {
                    synthetic_explanation(
                        &d1,
                        &d2,
                        BranchMeasureAttribution::AdditiveCount {
                            group_field: "group".to_owned(),
                            report: make_single_report(kind, reason, delta, before, after),
                        },
                    )
                };

            // Invalid AdditiveSum kind/reason or non-zero EvidenceOnly must fail closed.
            let invalid_sum_cases = [
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::Removed,
                    "5",
                    "10",
                    "15",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::EvidenceChanged,
                    "5",
                    "10",
                    "15",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::NewArrival,
                    "-5",
                    "10",
                    "5",
                ),
                (
                    CanonicalContributionKind::EvidenceOnly,
                    CanonicalContributionReason::NewArrival,
                    "0",
                    "10",
                    "10",
                ),
                (
                    CanonicalContributionKind::EvidenceOnly,
                    CanonicalContributionReason::EvidenceChanged,
                    "1",
                    "10",
                    "11",
                ),
            ];
            for (kind, reason, delta, before, after) in invalid_sum_cases {
                let exp = make_single_sum_contrib(kind, reason, delta, before, after);
                assert!(
                    verify_branch_delta_explanation(&exp).is_err(),
                    "invalid AdditiveSum contribution ({kind:?}, {reason:?}, delta={delta}) must fail closed"
                );
            }

            // Invalid AdditiveCount unit-delta or kind/reason combinations must fail closed.
            let invalid_count_cases = [
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::NewArrival,
                    "-1",
                    "10",
                    "9",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::NewArrival,
                    "0",
                    "10",
                    "10",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::NewArrival,
                    "2",
                    "10",
                    "12",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::Removed,
                    "1",
                    "10",
                    "11",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::EvidenceChanged,
                    "1",
                    "10",
                    "11",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::Removed,
                    "1",
                    "10",
                    "11",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::Removed,
                    "0",
                    "10",
                    "10",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::Removed,
                    "-2",
                    "10",
                    "8",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::NewArrival,
                    "-1",
                    "10",
                    "9",
                ),
                (
                    CanonicalContributionKind::EvidenceOnly,
                    CanonicalContributionReason::NewArrival,
                    "0",
                    "10",
                    "10",
                ),
                (
                    CanonicalContributionKind::EvidenceOnly,
                    CanonicalContributionReason::EvidenceChanged,
                    "1",
                    "10",
                    "11",
                ),
            ];
            for (kind, reason, delta, before, after) in invalid_count_cases {
                let exp = make_single_count_contrib(kind, reason, delta, before, after);
                assert!(
                    verify_branch_delta_explanation(&exp).is_err(),
                    "invalid AdditiveCount contribution ({kind:?}, {reason:?}, delta={delta}) must fail closed"
                );
            }

            // All 9 valid AdditiveSum (kind, reason) pairings plus signed/zero measures must pass.
            let valid_sum_cases = [
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::NewArrival,
                    "5",
                    "10",
                    "15",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::NewArrival,
                    "-5",
                    "10",
                    "5",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::WhereEntered,
                    "5",
                    "10",
                    "15",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::GroupMoveCredit,
                    "5",
                    "10",
                    "15",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::ValueCorrectedCredit,
                    "5",
                    "10",
                    "15",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::ValueCorrectedCredit,
                    "0",
                    "10",
                    "10",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::Removed,
                    "-5",
                    "10",
                    "5",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::Removed,
                    "5",
                    "10",
                    "15",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::WhereExited,
                    "-5",
                    "10",
                    "5",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::GroupMoveDebit,
                    "-5",
                    "10",
                    "5",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::ValueCorrectedDebit,
                    "-5",
                    "10",
                    "5",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::ValueCorrectedDebit,
                    "0",
                    "10",
                    "10",
                ),
                (
                    CanonicalContributionKind::EvidenceOnly,
                    CanonicalContributionReason::EvidenceChanged,
                    "0",
                    "10",
                    "10",
                ),
            ];
            for (kind, reason, delta, before, after) in valid_sum_cases {
                let exp = make_single_sum_contrib(kind, reason, delta, before, after);
                verify_branch_delta_explanation(&exp).unwrap_or_else(|e| {
                    panic!(
                        "valid AdditiveSum contribution ({kind:?}, {reason:?}, delta={delta}) should pass: {e}"
                    )
                });
            }

            // Valid AdditiveCount (+1 Credit, -1 Debit, 0 EvidenceOnly) must pass.
            let valid_count_cases = [
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::NewArrival,
                    "1",
                    "10",
                    "11",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::WhereEntered,
                    "1",
                    "10",
                    "11",
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::GroupMoveCredit,
                    "1",
                    "10",
                    "11",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::Removed,
                    "-1",
                    "10",
                    "9",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::WhereExited,
                    "-1",
                    "10",
                    "9",
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::GroupMoveDebit,
                    "-1",
                    "10",
                    "9",
                ),
                (
                    CanonicalContributionKind::EvidenceOnly,
                    CanonicalContributionReason::EvidenceChanged,
                    "0",
                    "10",
                    "10",
                ),
            ];
            for (kind, reason, delta, before, after) in valid_count_cases {
                let exp = make_single_count_contrib(kind, reason, delta, before, after);
                verify_branch_delta_explanation(&exp).unwrap_or_else(|e| {
                    panic!(
                        "valid AdditiveCount contribution ({kind:?}, {reason:?}, delta={delta}) should pass: {e}"
                    )
                });
            }

            // (d) Order-stat contributor sets must be pairwise disjoint.
            for (added, removed, changed) in [
                (vec!["g1".to_owned()], vec!["g1".to_owned()], Vec::new()),
                (vec!["g1".to_owned()], Vec::new(), vec!["g1".to_owned()]),
                (Vec::new(), vec!["g1".to_owned()], vec!["g1".to_owned()]),
            ] {
                let exp = synthetic_explanation(
                    &d1,
                    &d2,
                    BranchMeasureAttribution::OrderStat {
                        measure_field: "value".to_owned(),
                        order_stat: CanonicalOrderStatDelta {
                            stat: CanonicalOrderStatKind::Median,
                            before_value: None,
                            after_value: None,
                            added_contributors: added,
                            removed_contributors: removed,
                            changed_contributors: changed,
                            has_unique_per_row_attribution: false,
                        },
                    },
                );
                assert!(
                    verify_branch_delta_explanation(&exp).is_err(),
                    "overlapping order-stat contributor sets must fail closed"
                );
            }

            // (e) Empty trace fact with zero native and zero hypothetical retractions fails closed.
            let bad_empty_trace = BranchTraceRecord {
                version: BRANCH_TRACE_VERSION.to_owned(),
                scenario_id: "empty-without-retractions".to_owned(),
                overlay_digest: "22".repeat(32),
                base_cut_digest: "11".repeat(32),
                provider: "parley-vous".to_owned(),
                namespace: "ns".to_owned(),
                relation: "items".to_owned(),
                scope_digest: "99".repeat(32),
                facts: vec![
                    BranchTraceFactRecord {
                        fact_id: "f1".to_owned(),
                        disposition: BranchTraceDisposition::Empty,
                        winner: None,
                        winning_evidence_sha256: None,
                        considered: Vec::new(),
                        native_retracted: Vec::new(),
                        hypothetical_retracted: Vec::new(),
                    },
                    BranchTraceFactRecord {
                        fact_id: "f2".to_owned(),
                        disposition: BranchTraceDisposition::Asserted,
                        winner: Some(BranchTraceAssertionRef {
                            run: "run-a".to_owned(),
                            seq: "1".to_owned(),
                        }),
                        winning_evidence_sha256: Some("aa".repeat(32)),
                        considered: vec![BranchTraceAssertionRef {
                            run: "run-a".to_owned(),
                            seq: "1".to_owned(),
                        }],
                        native_retracted: Vec::new(),
                        hypothetical_retracted: vec![BranchTraceAssertionRef {
                            run: "run-a".to_owned(),
                            seq: "2".to_owned(),
                        }],
                    },
                ],
            };
            assert!(
                verify_branch_trace(&bad_empty_trace).is_err(),
                "Empty trace fact without any nativeRetracted or hypotheticalRetracted must fail closed"
            );

            // Positive control: Empty trace fact with a native retraction passes.
            let mut valid_empty_trace = bad_empty_trace;
            valid_empty_trace.facts[0]
                .native_retracted
                .push(BranchTraceAssertionRef {
                    run: "run-b".to_owned(),
                    seq: "1".to_owned(),
                });
            verify_branch_trace(&valid_empty_trace)
                .expect("Empty trace fact with native retraction must pass");

            // Keep compute_branch_delta_digest_hex used in this suite for delta digest checks.
            let _ = compute_branch_delta_digest_hex(&synthetic_explanation(
                &d1,
                &d1,
                BranchMeasureAttribution::SilverOnly,
            ))
            .unwrap();
        }

        #[test]
        fn ib1_baseline_receipt_execution_profile_mismatch_fails_closed() {
            // Oracle: Baker Street IB-1 & RFC 13 §3 — `verify_branch_receipt_against_artifacts`
            // must bind `baselineReceipt.executionProfile` to `expected_execution_profile`,
            // rejecting a self-consistent `ken.exec/v2` baseline receipt bound to a `ken.exec/v1`
            // branch receipt.
            let (h, attr) = build_ranked_attribution();
            assert_eq!(
                h.executed.baseline_receipt.execution_profile,
                DEFAULT_EXECUTION_PROFILE
            );
            assert_eq!(attr.receipt.execution_profile, DEFAULT_EXECUTION_PROFILE);

            let mut rogue_ir = ranked_top_k_query_ir("items", None, 1);
            rogue_ir.execution_profile = "ken.exec/v2".to_owned();
            let rogue_plan = AdmittedPlan {
                query_ir_digest: h.executed.baseline_receipt.query_ir_digest.clone(),
                cut_digest: h.executed.baseline_receipt.cut_digest.clone(),
                catalog_digest: h.executed.baseline_receipt.catalog_digest.clone(),
                obligations: Vec::new(),
            };
            let rogue_ctx =
                ExecContext::with_scopes(h.executed.baseline_receipt.authorized_scope.clone());
            let rogue_baseline = emit_derivation_receipt(
                &rogue_plan,
                &rogue_ir,
                &rogue_ctx,
                &h.executed.baseline_rows,
                h.executed.baseline_receipt.metadata.clone(),
            )
            .expect("emit self-consistent rogue baseline receipt");
            verify_derivation_receipt(&rogue_baseline, &h.executed.baseline_rows)
                .expect("rogue baseline receipt must itself pass verify_derivation_receipt");
            assert_eq!(rogue_baseline.execution_profile, "ken.exec/v2");

            // Rebind the branch receipt and its explanation to the rogue baseline digest while
            // keeping the branch receipt's own executionProfile on `ken.exec/v1`.
            let mut rebound_receipt = attr.receipt.clone();
            rebound_receipt.baseline_derivation_digest = rogue_baseline.derivation_digest.clone();
            let mut rebound_explanation = attr.explanation.clone();
            if let Some(exp) = rebound_explanation.as_mut() {
                exp.baseline_derivation_digest = rogue_baseline.derivation_digest.clone();
                rebound_receipt.delta_digest = Some(
                    compute_branch_delta_digest_hex(exp)
                        .expect("recompute delta digest for rebound explanation"),
                );
            }

            let inputs = BranchVerificationInputs {
                expected_parent_artifact_digest: &h.parent_artifact_digest,
                baseline_receipt: &rogue_baseline,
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
                expected_execution_profile: DEFAULT_EXECUTION_PROFILE,
                expected_resolution_profile_digest: &h.resolution_profile_digest,
                expected_scope_digest: h.overlay.scope_digest(),
                expected_footprint_digest: h.source_token.footprint_digest(),
                expected_coverage_decision_digest: &h.source_token.decision_digests()[0],
                explanation: rebound_explanation.as_ref(),
            };

            let err = verify_branch_receipt_against_artifacts(&rebound_receipt, &inputs)
                .expect_err("ken.exec/v2 baseline receipt bound to ken.exec/v1 branch receipt must fail closed");
            assert!(
                matches!(
                    &err,
                    BranchReceiptError::BindingMismatch {
                        field: "baselineReceipt.executionProfile",
                        expected,
                        observed,
                    } if expected == DEFAULT_EXECUTION_PROFILE && observed == "ken.exec/v2"
                ),
                "expected BindingMismatch on baselineReceipt.executionProfile, got {err:?}"
            );
        }

        fn make_single_group_additive_report(
            kind: CanonicalContributionKind,
            reason: CanonicalContributionReason,
            delta: &str,
            before: Option<&str>,
            after: Option<&str>,
        ) -> CanonicalAdditiveDelta {
            CanonicalAdditiveDelta {
                contributions: vec![CanonicalContribution {
                    grain_key: "group=g1".to_owned(),
                    group_key: "g1".to_owned(),
                    kind,
                    reason,
                    delta: tagged_int(delta),
                    evidence_refs: vec!["ev-1".to_owned()],
                }],
                group_reconciliations: vec![CanonicalGroupReconciliation {
                    group_key: "g1".to_owned(),
                    before_total: before.map(tagged_int),
                    after_total: after.map(tagged_int),
                    expected_delta: tagged_int(delta),
                    sum_of_contributions: tagged_int(delta),
                    reconciled: true,
                }],
                all_reconciled: true,
            }
        }

        #[test]
        fn ib2_additive_count_negative_group_totals_fail_closed() {
            // Oracle: Baker Street IB-2 — `AdditiveCount` group totals are cardinalities and
            // must be non-negative (`beforeTotal >= 0` and `afterTotal >= 0`).
            use CanonicalContributionKind as K;
            use CanonicalContributionReason as R;

            let d1 = "11".repeat(32);
            let d2 = "22".repeat(32);

            let negative_count_cases = [
                (
                    K::Credit,
                    R::NewArrival,
                    "1",
                    Some("-5"),
                    Some("-4"),
                    "beforeTotal",
                ),
                (
                    K::Credit,
                    R::NewArrival,
                    "1",
                    Some("-1"),
                    None,
                    "beforeTotal",
                ),
                (
                    K::Debit,
                    R::Removed,
                    "-1",
                    Some("0"),
                    Some("-1"),
                    "afterTotal",
                ),
                (K::Debit, R::Removed, "-1", None, Some("-1"), "afterTotal"),
                (
                    K::EvidenceOnly,
                    R::EvidenceChanged,
                    "0",
                    Some("-2"),
                    Some("-2"),
                    "beforeTotal",
                ),
            ];
            for (kind, reason, delta, before, after, expected_field_suffix) in negative_count_cases
            {
                let report = make_single_group_additive_report(kind, reason, delta, before, after);
                let exp = synthetic_explanation(
                    &d1,
                    &d2,
                    BranchMeasureAttribution::AdditiveCount {
                        group_field: "group".to_owned(),
                        report,
                    },
                );
                let err = verify_branch_delta_explanation(&exp).expect_err(&format!(
                    "AdditiveCount with before={before:?}, after={after:?} must fail closed"
                ));
                assert!(
                    matches!(
                        &err,
                        BranchReceiptError::StructuralViolation { field, .. }
                            if field.ends_with(expected_field_suffix)
                    ),
                    "expected StructuralViolation ending with {expected_field_suffix}, got {err:?}"
                );
            }

            // Zero/positive boundary counts remain valid.
            for (kind, reason, delta, before, after) in [
                (K::Credit, R::NewArrival, "1", Some("0"), Some("1")),
                (K::Credit, R::NewArrival, "1", None, Some("1")),
                (K::Debit, R::Removed, "-1", Some("1"), Some("0")),
                (K::Debit, R::Removed, "-1", Some("1"), None),
            ] {
                let report = make_single_group_additive_report(kind, reason, delta, before, after);
                let exp = synthetic_explanation(
                    &d1,
                    &d2,
                    BranchMeasureAttribution::AdditiveCount {
                        group_field: "group".to_owned(),
                        report,
                    },
                );
                verify_branch_delta_explanation(&exp).unwrap_or_else(|e| {
                    panic!(
                        "valid AdditiveCount boundary before={before:?}, after={after:?} should pass: {e}"
                    )
                });
            }
        }

        #[test]
        fn ib2_additive_sum_negative_group_totals_remain_accepted() {
            // Oracle: Baker Street IB-2 — unlike `AdditiveCount`, `AdditiveSum` permits signed
            // (negative) group totals so refunds/credits continue to verify.
            let d1 = "11".repeat(32);
            let d2 = "22".repeat(32);

            for (kind, reason, delta, before, after) in [
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::NewArrival,
                    "1",
                    Some("-5"),
                    Some("-4"),
                ),
                (
                    CanonicalContributionKind::Debit,
                    CanonicalContributionReason::Removed,
                    "-5",
                    Some("0"),
                    Some("-5"),
                ),
                (
                    CanonicalContributionKind::Credit,
                    CanonicalContributionReason::NewArrival,
                    "5",
                    Some("-5"),
                    None,
                ),
            ] {
                let report = make_single_group_additive_report(kind, reason, delta, before, after);
                let exp = synthetic_explanation(
                    &d1,
                    &d2,
                    BranchMeasureAttribution::AdditiveSum {
                        group_field: "group".to_owned(),
                        measure_field: "value".to_owned(),
                        report,
                    },
                );
                verify_branch_delta_explanation(&exp).unwrap_or_else(|e| {
                    panic!(
                        "AdditiveSum with negative totals before={before:?}, after={after:?} should pass: {e}"
                    )
                });
            }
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

        #[test]
        fn i13_additive_sum_retraction_of_negative_refund_succeeds_and_verifies() {
            // Oracle: Baker Street I-13 & additive.rs:217-304 — retracting a negative
            // refund row (`value = -50`) emits `Debit` + `Removed` with `delta = +50`
            // (`after - before = 0 - (-50) = +50`) and must pass branch attribution
            // and receipt verification.
            let files = vec![FixtureFile {
                logical_name: "history/01_base.jsonl".to_owned(),
                source: CutFileSource::History,
                lines: vec![
                    r#"{"run":"run-a","seq":1,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":-50}}"#.to_owned(),
                    r#"{"run":"run-a","seq":2,"fact_id":"r2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":100}}"#.to_owned(),
                ],
            }];
            let targets = vec![FixtureTarget {
                fact_id: "r1".to_owned(),
                run: "run-a".to_owned(),
                seq: 1,
            }];
            let h = execute_pr03_dataset(
                "/i13-neg-refund",
                "parley-vous",
                "parley-vous.inventory/v1",
                "i13-neg-refund",
                "items",
                "scope:i13:neg-refund",
                &files,
                "retract-negative-refund-row",
                &targets,
                None,
                10,
            );
            let meta = default_meta(13);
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
            .expect("retracting negative refund row must succeed under AdditiveSum");

            assert_eq!(attr.receipt.delta_status, BranchDeltaStatus::Explained);
            let exp = attr.explanation.as_ref().expect("explanation present");
            match &exp.measure_attribution {
                BranchMeasureAttribution::AdditiveSum { report, .. } => {
                    assert!(report.all_reconciled);
                    assert_eq!(report.contributions.len(), 1);
                    let c = &report.contributions[0];
                    assert_eq!(c.group_key, "g1");
                    assert_eq!(c.kind, CanonicalContributionKind::Debit);
                    assert_eq!(c.reason, CanonicalContributionReason::Removed);
                    assert_eq!(c.delta.value, "50");

                    let g1 = report
                        .group_reconciliations
                        .iter()
                        .find(|g| g.group_key == "g1")
                        .expect("g1 reconciliation present");
                    assert_eq!(g1.before_total.as_ref().unwrap().value, "-50");
                    assert!(g1.after_total.is_none());
                    assert_eq!(g1.expected_delta.value, "50");
                    assert_eq!(g1.sum_of_contributions.value, "50");
                    assert!(g1.reconciled);
                }
                other => panic!("expected AdditiveSum, got {other:?}"),
            }

            verify_branch_attribution(&attr, &expected_bindings(&h), &h.executed)
                .expect("negative refund attribution must verify");
        }

        #[test]
        fn i13_additive_sum_correction_to_zero_succeeds_and_verifies() {
            // Oracle: Baker Street I-13 & additive.rs:217-304 — correcting a row from
            // `15` back to `0` emits `ValueCorrectedDebit (-15)` and
            // `ValueCorrectedCredit (0)` and must pass branch attribution and verification.
            let files = vec![
                FixtureFile {
                    logical_name: "history/01_base.jsonl".to_owned(),
                    source: CutFileSource::History,
                    lines: vec![
                        r#"{"run":"run-a","seq":1,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":0}}"#.to_owned(),
                        r#"{"run":"run-a","seq":3,"fact_id":"r2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":12}}"#.to_owned(),
                    ],
                },
                FixtureFile {
                    logical_name: "history/02_corrections.jsonl".to_owned(),
                    source: CutFileSource::History,
                    lines: vec![
                        r#"{"run":"run-a","seq":2,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":20,"payload":{"group":"g1","value":15}}"#.to_owned(),
                    ],
                },
            ];
            let targets = vec![FixtureTarget {
                fact_id: "r1".to_owned(),
                run: "run-a".to_owned(),
                seq: 2,
            }];
            let h = execute_pr03_dataset(
                "/i13-zero-corr",
                "parley-vous",
                "parley-vous.inventory/v1",
                "i13-zero-corr",
                "items",
                "scope:i13:zero-corr",
                &files,
                "retract-r1-restores-zero-value",
                &targets,
                None,
                10,
            );
            let meta = default_meta(14);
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
            .expect("zero-valued correction must succeed under AdditiveSum");

            assert_eq!(attr.receipt.delta_status, BranchDeltaStatus::Explained);
            let exp = attr.explanation.as_ref().expect("explanation present");
            match &exp.measure_attribution {
                BranchMeasureAttribution::AdditiveSum { report, .. } => {
                    assert!(report.all_reconciled);
                    assert_eq!(report.contributions.len(), 2);
                    assert_eq!(
                        report.contributions[0].kind,
                        CanonicalContributionKind::Debit
                    );
                    assert_eq!(
                        report.contributions[0].reason,
                        CanonicalContributionReason::ValueCorrectedDebit
                    );
                    assert_eq!(report.contributions[0].delta.value, "-15");
                    assert_eq!(
                        report.contributions[1].kind,
                        CanonicalContributionKind::Credit
                    );
                    assert_eq!(
                        report.contributions[1].reason,
                        CanonicalContributionReason::ValueCorrectedCredit
                    );
                    assert_eq!(report.contributions[1].delta.value, "0");

                    let g1 = report
                        .group_reconciliations
                        .iter()
                        .find(|g| g.group_key == "g1")
                        .expect("g1 reconciliation present");
                    assert_eq!(g1.before_total.as_ref().unwrap().value, "15");
                    assert_eq!(g1.after_total.as_ref().unwrap().value, "0");
                    assert_eq!(g1.expected_delta.value, "-15");
                    assert_eq!(g1.sum_of_contributions.value, "-15");
                    assert!(g1.reconciled);
                }
                other => panic!("expected AdditiveSum, got {other:?}"),
            }

            verify_branch_attribution(&attr, &expected_bindings(&h), &h.executed)
                .expect("zero-valued correction attribution must verify");
        }

        #[test]
        fn i13_additive_with_rank_boundary_correction_to_zero_succeeds_and_verifies() {
            // Oracle: Baker Street I-13 — `AdditiveWithRankBoundary` uses `AdditiveSum`
            // semantics (`is_count = false`), so restoring `15 -> 0` under TOP-1 ranking
            // must succeed and verify cleanly.
            let files = vec![
                FixtureFile {
                    logical_name: "history/01_base.jsonl".to_owned(),
                    source: CutFileSource::History,
                    lines: vec![
                        r#"{"run":"run-a","seq":1,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g1","value":0}}"#.to_owned(),
                        r#"{"run":"run-a","seq":3,"fact_id":"r2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"group":"g2","value":12}}"#.to_owned(),
                    ],
                },
                FixtureFile {
                    logical_name: "history/02_corrections.jsonl".to_owned(),
                    source: CutFileSource::History,
                    lines: vec![
                        r#"{"run":"run-a","seq":2,"fact_id":"r1","kind":"assert","effective_at":1,"observed_at":20,"payload":{"group":"g1","value":15}}"#.to_owned(),
                    ],
                },
            ];
            let targets = vec![FixtureTarget {
                fact_id: "r1".to_owned(),
                run: "run-a".to_owned(),
                seq: 2,
            }];
            let h = execute_pr03_dataset(
                "/i13-rank-zero",
                "parley-vous",
                "parley-vous.inventory/v1",
                "i13-rank-zero",
                "items",
                "scope:i13:rank-zero",
                &files,
                "retract-r1-restores-zero-promotes-g2",
                &targets,
                None,
                1,
            );
            let meta = default_meta(15);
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
                    predicate: None,
                    rank_field: "group",
                    limit: 1,
                },
                budget: ExactBudget::default(),
                metadata: &meta,
            })
            .expect("zero-valued correction must succeed under AdditiveWithRankBoundary");

            assert_eq!(attr.receipt.delta_status, BranchDeltaStatus::Explained);
            let exp = attr.explanation.as_ref().expect("explanation present");
            match &exp.measure_attribution {
                BranchMeasureAttribution::AdditiveWithRankBoundary { additive, rank, .. } => {
                    assert!(additive.all_reconciled);
                    assert_eq!(rank.before_ranking, vec!["g1".to_owned()]);
                    assert_eq!(rank.after_ranking, vec!["g2".to_owned()]);
                    assert_eq!(rank.entered, vec!["g2".to_owned()]);
                    assert_eq!(rank.exited, vec!["g1".to_owned()]);
                }
                other => panic!("expected AdditiveWithRankBoundary, got {other:?}"),
            }

            verify_branch_attribution(&attr, &expected_bindings(&h), &h.executed)
                .expect("zero-valued AdditiveWithRankBoundary attribution must verify");
        }
    }
}
