//! Acceptance contract tests for `V07` — Re-admit both join inputs after a source
//! retraction (`RFC-11` §J07; `RFC-13` §2–§3; `ADR-0002`; `ADR-0004`; `flyingrobots/ken#126`).
//!
//! Structured into `ken_v07_contract::golden` and `ken_v07_contract::boundary`
//! so `cargo test --test ken_v07_contract`, `cargo test ken_v07_contract::golden`,
//! and `cargo test ken_v07_contract::boundary` run the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_v07_contract {
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    use ken_canon::domain_digest_hex;
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget,
        SegmentRow, canonical_segment_rows_digest_hex,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageDecisionStatus,
        CoverageManifest, CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind,
        EvidenceLimits, EvidenceSubject, ObservationKind, PopulationDomain, SegmentDescriptor,
        TypedFieldRef, WitnessCheckResult, manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintLimits;
    use ken_compiler::join_coverage::{
        JOIN_DECISION_DOMAIN, JOIN_MATCH_WITNESS_DOMAIN, JoinEvidenceProducerAuth,
        JoinEvidenceProvider, JoinKeyDomainBinding, JoinKeyMultiplicity, JoinKeyScalar,
        JoinKeyTuple, JoinMatchCoverageMode, JoinMatchWitness, JoinMatchWitnessProof,
        JoinProducerSigningMode, JoinProviderError, JoinProviderScanMode, JoinProviderScanRequest,
        JoinSubjectBinding, OfflineJoinWitnessVerifier, RightMatchEvidence,
        compute_demanded_keys_digest, compute_local_predicates_digest,
        join_match_witness_digest_hex,
    };
    use ken_compiler::operations::{
        DEFAULT_SOURCE_REHEARSAL_VERSION, NativeAssertionRef, OperationAdmissionOutcome,
        OperationAdmissionRequest, OperationAdmissionToken, OperationEvidenceBundle,
        OperationFootprintVariant, SourceHistoryInventory, SourceHistoryRole, SourceRehearsalSpec,
        SourceRetractionTarget, SourceRoleCoverageState, SourceRoleEntry, admit_operation,
    };
    use ken_compiler::sql::parse_sql_to_ir;
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
        TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AggregateOp, AudienceGrant, CheckedAuthorization, DATA_QUERY_IR_V2_VERSION,
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy, ExprV2,
        FieldMeta, JOIN_EXECUTION_PROFILE_V2, JoinAuthorizationPolicy, JoinDirection,
        JoinEqualityPair, JoinKind, JoinNode, JoinOperand, JoinSide, Layer, MeasureLaw, MeasureV2,
        ProjectedFieldV2, QueryIr, QueryIrV2, QueryNode, QueryNodeV2, RelationMeta, RelationRef,
        SemanticType, decode_query_ir_json, query_ir_v2_digest_hex,
    };
    use ken_exec::{
        BranchRelationSchema, CutProvider, ExecContext, ExecError, ExecutionMetadata,
        JOIN_BRANCH_ID_PREFIX, JOIN_RECEIPT_VERSION, JOIN_RESOLUTION_PROFILE_DOMAIN,
        JOIN_SCENARIO_DOMAIN, JoinBranchBudgets, JoinBranchCoverageSource, JoinBranchExecError,
        JoinBranchExecutionOutput, JoinBranchOutcome, JoinBranchParleyInputs,
        JoinBranchPolicyInputs, JoinBranchProvider, JoinBranchRefusalReason,
        JoinBranchWitnessStore, JoinReceiptComparisonKind, JoinReceiptEvidenceState,
        JoinReceiptSubjectKind, OBSERVED_JOIN_BRANCH_ID, ParleyJoinBaselineRequest,
        ParleyJoinBranchRequest, Row, SuppliedJoinBranchWitnesses, branch_id_for_scenario,
        canonical_join_lineage_digest_hex, compute_join_receipt_digest_hex,
        compute_join_scenario_digest, decode_join_receipt_json, encode_join_receipt_json,
        execute_parley_join_baseline, orchestrate_parley_join_branch,
        orchestrate_parley_join_branch_with_store, verify_join_receipt, verify_join_receipt_json,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, AuthoritativeInventory, CaptureInput,
        CutFileSource, CutManifest, OverlayBinding, PARLEY_PROVIDER_KIND, ScenarioRefusalReason,
        build_source_history_inventory_from_cut, capture_manifest,
        compute_assertion_overlay_digest, compute_inventory_scope_digest,
        pin_authoritative_inventory, scan_verified_cut,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID, NumericProfile, profile_digest_hex,
    };
    use parley_vous_core::digest::sha256_hex;
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{
        Access, ByteWindow, Filesystem, FsError, IfAbsent, Metadata, UnixNanos,
    };
    use serde::Deserialize;
    use serde_json::json;

    const BASE_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const COMPANION_CATALOG_JSON: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const V07_FIXTURE_JSON: &str =
        include_str!("../../../fixtures/joins/j07_join_branch_earlier_buyer_cases.json");

    const ADMISSION_POLICY_DIGEST: &str =
        "7777777777777777777777777777777777777777777777777777777777777777";
    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const ISSUER_ID: &str = "ken.join-evidence-attester/v1";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const AUDIENCE: &str = "audience:internal-analytics";
    const KEY_ID: &str = "key-v07-active-2026";
    const SECRET_HEX: &str = "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff";

    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const CUT_TIME: &str = "2026-06-15T12:00:00Z";
    const EVAL_TIME: &str = "2026-06-15T12:00:00Z";
    const DISPATCH_TIME: &str = "2026-06-15T12:05:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";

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
    struct SingleExpected {
        baseline_forward_demanded_keys: Vec<String>,
        branch_forward_demanded_keys: Vec<String>,
        baseline_left_join_sum_cents: i64,
        branch_left_join_sum_cents: i64,
        baseline_reverse_anti_customers: Vec<String>,
        branch_reverse_anti_customers: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SingleDataset {
        namespace: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenario_id: String,
        target_relation: String,
        targets: Vec<FixtureTarget>,
        expected: SingleExpected,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SiblingScenarioSpec {
        scenario_id: String,
        target_relation: String,
        targets: Vec<FixtureTarget>,
        expected_forward_demanded_keys: Vec<String>,
        expected_left_join_sum_cents: i64,
        expected_reverse_anti_customers: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SiblingDataset {
        namespace: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenarios: Vec<SiblingScenarioSpec>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct V07Datasets {
        earlier_buyer: SingleDataset,
        tombstone_restore: SingleDataset,
        sibling_scenarios: SiblingDataset,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct V07Fixture {
        provider: String,
        authority_id: String,
        datasets: V07Datasets,
    }

    struct MountedCut {
        fs: MemoryFilesystem,
        root: String,
        namespace: String,
        authorization_scope: String,
        inventory: AuthoritativeInventory,
        manifest: CutManifest,
        cut_id: String,
        scope_digest: String,
        source_snapshots: BTreeMap<String, (Vec<u8>, String)>,
    }

    fn load_fixture() -> V07Fixture {
        serde_json::from_str(V07_FIXTURE_JSON).expect("parse J07 fixture JSON")
    }

    fn load_catalog_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(BASE_CATALOG_JSON, COMPANION_CATALOG_JSON)
            .expect("valid RFC 11 Customer/Order catalog pair")
    }

    fn ts(raw: &str) -> UtcTimestamp {
        UtcTimestamp::parse(raw).expect("valid UTC timestamp")
    }

    fn default_metadata(tag: &str) -> ExecutionMetadata {
        ExecutionMetadata {
            invocation_id: format!("inv-v07-{tag}"),
            physical_plan_id: format!("plan-v07-{tag}"),
            elapsed_ms: 4,
            cache_hit: false,
        }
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

    fn mount_cut(
        root: &str,
        authority_id: &str,
        namespace: &str,
        authorization_scope: &str,
        files: &[FixtureFile],
    ) -> MountedCut {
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
                .expect("write fixture file");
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
        let source_snapshots = snapshot_source_files(&fs, root, &names);

        MountedCut {
            fs,
            root: root.to_owned(),
            namespace: namespace.to_owned(),
            authorization_scope: authorization_scope.to_owned(),
            inventory,
            manifest,
            cut_id: scanned.cut_id,
            scope_digest,
            source_snapshots,
        }
    }

    fn assert_source_files_unchanged(mounted: &MountedCut) {
        let names: Vec<String> = mounted.source_snapshots.keys().cloned().collect();
        let after = snapshot_source_files(&mounted.fs, &mounted.root, &names);
        assert_eq!(
            after, mounted.source_snapshots,
            "immutable Parley-vous source bytes must never be mutated by branch execution"
        );
    }

    fn build_overlay(
        mounted: &MountedCut,
        provider: &str,
        scenario_id: &str,
        relation: &str,
        targets: &[FixtureTarget],
    ) -> AssertionOverlay {
        let overlay_targets: Vec<AssertionOverlayTarget> = targets
            .iter()
            .map(|t| {
                AssertionOverlayTarget::new(t.fact_id.clone(), t.run.clone(), t.seq)
                    .expect("valid overlay target")
            })
            .collect();
        AssertionOverlay::new(
            scenario_id,
            OverlayBinding {
                base_cut_digest: mounted.cut_id.clone(),
                provider: provider.to_owned(),
                namespace: mounted.namespace.clone(),
                relation: relation.to_owned(),
                scope_digest: mounted.scope_digest.clone(),
            },
            overlay_targets,
        )
        .expect("valid assertion overlay")
    }

    fn typed_field(field_id: &str, semantic_type: SemanticType) -> TypedFieldRef {
        TypedFieldRef {
            field_id: field_id.to_owned(),
            semantic_type,
            unit: None,
            currency: None,
            temporal_role: None,
        }
    }

    fn customer_schema() -> BranchRelationSchema {
        BranchRelationSchema {
            relation: "Customer".to_owned(),
            fact_id_field: None,
            fields: vec![
                typed_field("id", SemanticType::String),
                typed_field("region", SemanticType::String),
            ],
        }
    }

    fn order_schema() -> BranchRelationSchema {
        BranchRelationSchema {
            relation: "Order".to_owned(),
            fact_id_field: None,
            fields: vec![
                typed_field("id", SemanticType::String),
                typed_field("buyer", SemanticType::String),
                typed_field("cents", SemanticType::ExactInt),
            ],
        }
    }

    fn build_trust_and_verifiers(
        namespace: &str,
    ) -> (
        TrustSnapshot,
        String,
        OfflineTrustVerifier,
        OfflineJoinWitnessVerifier,
    ) {
        let mut ev_verifier = OfflineTrustVerifier::new();
        let ev_key_digest = ev_verifier
            .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
            .expect("register trust key");
        let mut match_verifier = OfflineJoinWitnessVerifier::new();
        let match_key_digest = match_verifier
            .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
            .expect("register match key");
        assert_eq!(ev_key_digest, match_key_digest);

        let scope = AuthorityScope {
            allowed_authority_kinds: vec![AuthorityKind::Attested, AuthorityKind::Reconstructed],
            allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
            allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
            allowed_namespaces: vec![namespace.to_owned()],
            allowed_audiences: vec![AUDIENCE.to_owned()],
            allowed_layers: vec![Layer::Silver],
            allowed_relations: vec!["Customer".to_owned(), "Order".to_owned()],
            allowed_claim_kinds: vec![
                CompletenessKind::CompleteRelation,
                CompletenessKind::CompleteKeySet,
                CompletenessKind::EmptyCompleteRange,
            ],
            allowed_scope_digests: Vec::new(),
        };
        let snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "trust-v07-2026".to_owned(),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: ISSUER_ID.to_owned(),
                scope,
                pinned_keys: vec![TrustedKey {
                    key_id: KEY_ID.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest: ev_key_digest,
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
        let digest = trust_snapshot_digest_hex(&snapshot).expect("trust snapshot digest");
        (snapshot, digest, ev_verifier, match_verifier)
    }

    fn build_producer_auth(trust_snapshot_digest: &str) -> JoinEvidenceProducerAuth {
        JoinEvidenceProducerAuth {
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            trust_snapshot_digest: trust_snapshot_digest.to_owned(),
            valid_from: ts(VALID_FROM),
            valid_until: ts(VALID_UNTIL),
            signing_mode: JoinProducerSigningMode::Attested {
                key_id: KEY_ID.to_owned(),
                algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                secret_hex: SECRET_HEX.to_owned(),
            },
        }
    }

    fn build_checked_auth(
        population_scope: &str,
        disclosure_policy: DiagnosticDisclosurePolicy,
    ) -> CheckedAuthorization {
        CheckedAuthorization {
            audience: AUDIENCE.to_owned(),
            grant: AudienceGrant::Entitled,
            population_scope: population_scope.to_owned(),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ]),
            authorized_relations: BTreeSet::from(["Customer".to_owned(), "Order".to_owned()]),
            disclosure_policy,
        }
    }

    fn build_join_auth() -> JoinAuthorizationPolicy {
        JoinAuthorizationPolicy::deny_all()
            .with_allowed("purchase", JoinKind::Inner, JoinDirection::Forward)
            .with_allowed("purchase", JoinKind::Left, JoinDirection::Forward)
            .with_allowed("purchase", JoinKind::Anti, JoinDirection::Forward)
            .with_allowed("purchase", JoinKind::Anti, JoinDirection::Reverse)
    }

    fn forward_left_sum_cents_ir(catalog_pair: &CheckedCatalogPair) -> QueryIrV2 {
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: catalog_pair.companion_digest().to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNodeV2::Group {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Left,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Forward,
                    left: JoinOperand::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "Order".to_owned(),
                            schema_digest: None,
                        },
                    },
                    right: JoinOperand::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "Customer".to_owned(),
                            schema_digest: None,
                        },
                    },
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "buyer".to_owned(),
                        right_field: "id".to_owned(),
                    }],
                })),
                keys: Vec::new(),
                measures: vec![MeasureV2 {
                    alias: "total_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        }
    }

    fn forward_inner_sum_cents_ir(catalog_pair: &CheckedCatalogPair) -> QueryIrV2 {
        let mut ir = forward_left_sum_cents_ir(catalog_pair);
        if let QueryNodeV2::Group { input, .. } = &mut ir.root
            && let QueryNodeV2::Join(join) = input.as_mut()
        {
            join.kind = JoinKind::Inner;
        }
        ir
    }

    fn reverse_anti_nonbuyers_ir(catalog_pair: &CheckedCatalogPair) -> QueryIrV2 {
        QueryIrV2 {
            version: DATA_QUERY_IR_V2_VERSION.to_owned(),
            companion_digest: catalog_pair.companion_digest().to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNodeV2::Project {
                input: Box::new(QueryNodeV2::Join(JoinNode {
                    kind: JoinKind::Anti,
                    relationship: "purchase".to_owned(),
                    direction: JoinDirection::Reverse,
                    left: JoinOperand::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "Customer".to_owned(),
                            schema_digest: None,
                        },
                    },
                    right: JoinOperand::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "Order".to_owned(),
                            schema_digest: None,
                        },
                    },
                    equality_pairs: vec![JoinEqualityPair {
                        left_field: "id".to_owned(),
                        right_field: "buyer".to_owned(),
                    }],
                })),
                fields: vec![ProjectedFieldV2 {
                    alias: "customer_id".to_owned(),
                    expr: ExprV2::JoinField {
                        side: JoinSide::Left,
                        field_id: "id".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        }
    }

    fn keys_as_strings(keys: &[JoinKeyTuple]) -> Vec<String> {
        keys.iter()
            .map(|tuple| match tuple.components.as_slice() {
                [JoinKeyScalar::String(s)] => s.clone(),
                other => panic!("expected single string key tuple, got {other:?}"),
            })
            .collect()
    }

    fn extract_sum_cents(receipt: &ken_exec::JoinReceipt) -> i64 {
        assert_eq!(receipt.rows.len(), 1, "expected 1 ungrouped sum row");
        match receipt.rows[0].fields.get("total_cents") {
            Some(CanonicalValue::ExactInt(i)) => {
                i.as_str().parse::<i64>().expect("parse exact sum cents")
            }
            other => panic!("expected ExactInt total_cents, got {other:?}"),
        }
    }

    fn extract_customer_ids(receipt: &ken_exec::JoinReceipt) -> Vec<String> {
        receipt
            .rows
            .iter()
            .map(|row| match row.fields.get("customer_id") {
                Some(CanonicalValue::String(s)) => s.clone(),
                other => panic!("expected String customer_id, got {other:?}"),
            })
            .collect()
    }

    mod golden {
        use super::*;

        /// Acceptance probe (`flyingrobots/ken#126` `ken_v07_contract::golden`; `RFC-11` §J07):
        /// Retracting the latest order 2 observation restores buyer B. Reverse anti changes
        /// from B and C to C alone while the left-join total stays 600 cents.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "end-to-end J07 acceptance probe verifying both forward left and reverse anti branches"
        )]
        fn earlier_buyer_retraction_changes_reverse_anti_to_c_while_left_join_stays_600() {
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-earlier-buyer",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );

            // 1. Forward LEFT join: Order LEFT JOIN Customer + SUM(cents)
            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };

            let left_baseline = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("left-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline forward left join succeeds");

            assert_eq!(
                keys_as_strings(&left_baseline.demanded_keys),
                ds.expected.baseline_forward_demanded_keys
            );
            assert_eq!(
                extract_sum_cents(&left_baseline.receipt),
                ds.expected.baseline_left_join_sum_cents
            );
            assert_eq!(
                left_baseline.receipt.subject_kind,
                JoinReceiptSubjectKind::Observed
            );
            let baseline_left_bytes = left_baseline.canonical_receipt_json.clone();
            let baseline_left_digest = left_baseline.receipt.receipt_digest.clone();

            let left_branch_outcome = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &left_baseline.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("left-branch"),
                },
                &ev_verifier,
                &match_verifier,
            );

            let left_branch = left_branch_outcome
                .as_executed()
                .expect("regenerated forward left join branch must execute cleanly");
            assert!(left_branch.is_counterfactual);
            assert_eq!(
                keys_as_strings(&left_branch.baseline_demanded_keys),
                ds.expected.baseline_forward_demanded_keys
            );
            assert_eq!(
                keys_as_strings(&left_branch.branch_demanded_keys),
                ds.expected.branch_forward_demanded_keys
            );
            assert_eq!(
                extract_sum_cents(&left_branch.branch_receipt),
                ds.expected.branch_left_join_sum_cents
            );
            assert_eq!(
                left_branch.receipt_comparison.kind,
                JoinReceiptComparisonKind::EqualValuesDistinctEvidence
            );
            assert!(left_branch.receipt_comparison.result_digests_equal);
            assert!(!left_branch.receipt_comparison.lineage_digests_equal);
            assert!(!left_branch.receipt_comparison.receipt_digests_equal);

            let expected_overlay_digest =
                compute_assertion_overlay_digest(&overlay).expect("overlay digest");
            let expected_scenario_digest = compute_join_scenario_digest(
                &mounted.cut_id,
                &expected_overlay_digest,
                RESOLVER_VERSION,
            )
            .expect("scenario digest");
            let expected_branch_id =
                branch_id_for_scenario(&expected_scenario_digest).expect("branch id");
            assert_eq!(left_branch.branch_id, expected_branch_id);
            assert_ne!(left_branch.branch_id, OBSERVED_JOIN_BRANCH_ID);
            assert_eq!(
                left_branch.branch_receipt.subject_kind,
                JoinReceiptSubjectKind::Hypothetical {
                    scenario_id: ds.scenario_id.clone(),
                    scenario_digest: expected_scenario_digest.clone(),
                    baseline_receipt_digest: baseline_left_digest.clone(),
                }
            );
            assert_eq!(
                left_branch.branch_receipt.ordered_subjects[0].branch_id,
                expected_branch_id
            );
            assert_eq!(
                left_branch.branch_receipt.ordered_subjects[1].branch_id,
                expected_branch_id
            );
            assert_eq!(
                left_branch.branch_receipt.ordered_subjects[0].native_cut_digest,
                mounted.cut_id
            );

            // Verify Order 2 lineage restored buyer B (run-j07:11) and matched Customer B.
            let ord2_contrib = left_branch.branch_receipt.row_lineages[0]
                .contributors
                .iter()
                .find(|c| {
                    c.left_grain.values == vec![ken_exec::GrainScalar::String("2".to_owned())]
                })
                .expect("Order 2 contributor present in grouped left-join lineage");
            assert!(
                ord2_contrib
                    .left_evidence_refs
                    .iter()
                    .any(|r| r.starts_with("parley:ord-2:run-j07:11@")),
                "Order 2 must cite earlier buyer-B assertion seq 11, got {:?}",
                ord2_contrib.left_evidence_refs
            );
            assert!(
                ord2_contrib
                    .right_evidence_refs
                    .iter()
                    .any(|r| r.starts_with("parley:cust-B:run-j07:2@")),
                "Order 2 must now match Customer B, got {:?}",
                ord2_contrib.right_evidence_refs
            );
            assert_eq!(
                ord2_contrib.evidence,
                JoinReceiptEvidenceState::Matched {
                    right_grain: ken_exec::GrainKey {
                        fields: vec!["id".to_owned()],
                        values: vec![ken_exec::GrainScalar::String("B".to_owned())],
                    }
                }
            );

            // Canonical JSON verification & immutable baseline check.
            verify_join_receipt(&left_branch.branch_receipt).expect("branch receipt self-verifies");
            let round_tripped =
                verify_join_receipt_json(&left_branch.canonical_branch_receipt_json)
                    .expect("branch receipt JSON round-trips");
            assert_eq!(round_tripped, left_branch.branch_receipt);
            assert_eq!(
                encode_join_receipt_json(&left_baseline.receipt).expect("re-encode baseline"),
                baseline_left_bytes
            );
            assert_eq!(left_baseline.receipt.receipt_digest, baseline_left_digest);

            // 2. Reverse ANTI join: Customer ANTI JOIN Order (reversed)
            let anti_ir = reverse_anti_nonbuyers_ir(&catalog_pair);
            let anti_policy = JoinBranchPolicyInputs {
                ir: &anti_ir,
                ..left_policy
            };

            let anti_baseline = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &cust_schema,
                    right_schema: &ord_schema,
                    policy: anti_policy,
                    desired_mode: JoinMatchCoverageMode::FullRightRelation,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("anti-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline reverse anti join succeeds");

            assert_eq!(
                extract_customer_ids(&anti_baseline.receipt),
                ds.expected.baseline_reverse_anti_customers
            );
            let baseline_anti_bytes = anti_baseline.canonical_receipt_json.clone();
            let baseline_anti_digest = anti_baseline.receipt.receipt_digest.clone();

            let anti_branch_outcome = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &cust_schema,
                        right_schema: &ord_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: anti_policy,
                    baseline_receipt: &anti_baseline.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::FullRightRelation,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("anti-branch"),
                },
                &ev_verifier,
                &match_verifier,
            );

            let anti_branch = anti_branch_outcome
                .as_executed()
                .expect("regenerated reverse anti branch must execute cleanly");
            assert_eq!(
                extract_customer_ids(&anti_branch.branch_receipt),
                ds.expected.branch_reverse_anti_customers
            );
            assert_eq!(
                anti_branch.receipt_comparison.kind,
                JoinReceiptComparisonKind::ValuesDiffer
            );
            assert!(matches!(
                anti_branch.execution_output,
                JoinBranchExecutionOutput::Anti(_)
            ));
            assert_eq!(
                anti_branch.branch_receipt.subject_kind,
                JoinReceiptSubjectKind::Hypothetical {
                    scenario_id: ds.scenario_id.clone(),
                    scenario_digest: expected_scenario_digest,
                    baseline_receipt_digest: baseline_anti_digest.clone(),
                }
            );
            // Multiplicity for B changed 0 -> 1, A changed 2 -> 1, C stayed 0.
            let mult_map: BTreeMap<String, u64> = anti_branch
                .branch_key_multiplicities
                .iter()
                .map(|m| match m.key.components.as_slice() {
                    [JoinKeyScalar::String(s)] => (s.clone(), m.right_match_count),
                    other => panic!("unexpected key tuple {other:?}"),
                })
                .collect();
            assert_eq!(
                mult_map,
                BTreeMap::from([
                    ("A".to_owned(), 1),
                    ("B".to_owned(), 1),
                    ("C".to_owned(), 0),
                ])
            );

            assert_eq!(
                encode_join_receipt_json(&anti_baseline.receipt).expect("re-encode anti baseline"),
                baseline_anti_bytes
            );
            assert_eq!(anti_baseline.receipt.receipt_digest, baseline_anti_digest);
            assert_source_files_unchanged(&mounted);
        }

        /// Fuzz/stress requirement (`flyingrobots/ken#126`): retracting a winning tombstone on
        /// Order 2 restores buyer B, expanding K from {A} to {A, B}, raising left-join sum
        /// from 400 to 600, and narrowing reverse anti from [B, C] to [C].
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "end-to-end tombstone restoration probe verifying both forward left and reverse anti"
        )]
        fn tombstone_restoration_rebuilds_keys_and_updates_left_and_anti_joins() {
            let fixture = load_fixture();
            let ds = &fixture.datasets.tombstone_restore;
            let mounted = mount_cut(
                "/j07-tombstone",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );

            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };

            let left_base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("tomb-left-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("tombstone baseline forward left join succeeds");
            assert_eq!(
                extract_sum_cents(&left_base.receipt),
                ds.expected.baseline_left_join_sum_cents
            );
            assert_eq!(
                keys_as_strings(&left_base.demanded_keys),
                ds.expected.baseline_forward_demanded_keys
            );

            let left_branch = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &left_base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("tomb-left-branch"),
                },
                &ev_verifier,
                &match_verifier,
            );
            let left_exec = left_branch
                .as_executed()
                .expect("tombstone restoration forward left branch executes");
            assert_eq!(
                keys_as_strings(&left_exec.branch_demanded_keys),
                ds.expected.branch_forward_demanded_keys
            );
            assert_eq!(
                extract_sum_cents(&left_exec.branch_receipt),
                ds.expected.branch_left_join_sum_cents
            );
            assert_eq!(
                left_exec.receipt_comparison.kind,
                JoinReceiptComparisonKind::ValuesDiffer
            );

            // Reverse anti on tombstone restore: [B, C] -> [C]
            let anti_ir = reverse_anti_nonbuyers_ir(&catalog_pair);
            let anti_policy = JoinBranchPolicyInputs {
                ir: &anti_ir,
                ..left_policy
            };
            let anti_base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &cust_schema,
                    right_schema: &ord_schema,
                    policy: anti_policy,
                    desired_mode: JoinMatchCoverageMode::FullRightRelation,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("tomb-anti-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("tombstone baseline reverse anti succeeds");
            assert_eq!(
                extract_customer_ids(&anti_base.receipt),
                ds.expected.baseline_reverse_anti_customers
            );

            let anti_branch = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &cust_schema,
                        right_schema: &ord_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: anti_policy,
                    baseline_receipt: &anti_base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::FullRightRelation,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("tomb-anti-branch"),
                },
                &ev_verifier,
                &match_verifier,
            );
            let anti_exec = anti_branch
                .as_executed()
                .expect("tombstone restoration reverse anti executes");
            assert_eq!(
                extract_customer_ids(&anti_exec.branch_receipt),
                ds.expected.branch_reverse_anti_customers
            );
            assert_source_files_unchanged(&mounted);
        }

        /// Fuzz/stress & Risks (`flyingrobots/ken#126`):
        /// Alternate sibling scenarios S1 and S2 sharing ONE observed cut and ONE
        /// `JoinBranchWitnessStore`, observing every witness lookup key to prove distinct
        /// branch-scoped keys and zero stale cut-only cache reuse.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "alternating sibling-scenario probe auditing witness lookup keys across two rounds"
        )]
        fn alternating_sibling_scenarios_sharing_one_cut_observe_distinct_lookup_keys() {
            let fixture = load_fixture();
            let ds = &fixture.datasets.sibling_scenarios;
            let mounted = mount_cut(
                "/j07-siblings",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();

            let s1_spec = &ds.scenarios[0];
            let s2_spec = &ds.scenarios[1];
            let overlay_s1 = build_overlay(
                &mounted,
                &fixture.provider,
                &s1_spec.scenario_id,
                &s1_spec.target_relation,
                &s1_spec.targets,
            );
            let overlay_s2 = build_overlay(
                &mounted,
                &fixture.provider,
                &s2_spec.scenario_id,
                &s2_spec.target_relation,
                &s2_spec.targets,
            );

            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };
            let anti_ir = reverse_anti_nonbuyers_ir(&catalog_pair);
            let anti_policy = JoinBranchPolicyInputs {
                ir: &anti_ir,
                ..left_policy
            };

            let left_base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("sib-left-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("sibling baseline left join");

            let anti_base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &cust_schema,
                    right_schema: &ord_schema,
                    policy: anti_policy,
                    desired_mode: JoinMatchCoverageMode::FullRightRelation,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("sib-anti-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("sibling baseline reverse anti");

            // Seed store with baseline witnesses to prove branches NEVER hit baseline keys.
            let mut store = JoinBranchWitnessStore::new();
            store.insert(
                left_base.witness_lookup_key.clone(),
                left_base.produced_evidence.clone(),
                "baseline_seed",
            );
            store.insert(
                anti_base.witness_lookup_key.clone(),
                anti_base.produced_evidence.clone(),
                "baseline_seed",
            );

            // Alternate S1 -> S2 -> S1 -> S2 on both forward left and reverse anti!
            let mut s1_left_digests = Vec::new();
            let mut s2_left_digests = Vec::new();
            let mut s1_anti_digests = Vec::new();
            let mut s2_anti_digests = Vec::new();

            for round in 0..2 {
                for (spec, overlay, left_acc, anti_acc) in [
                    (
                        s1_spec,
                        &overlay_s1,
                        &mut s1_left_digests,
                        &mut s1_anti_digests,
                    ),
                    (
                        s2_spec,
                        &overlay_s2,
                        &mut s2_left_digests,
                        &mut s2_anti_digests,
                    ),
                ] {
                    let left_out = orchestrate_parley_join_branch_with_store(
                        &mounted.fs,
                        &mounted.root,
                        &ParleyJoinBranchRequest {
                            parley: JoinBranchParleyInputs {
                                inventory: &mounted.inventory,
                                manifest: &mounted.manifest,
                                overlay,
                                authorization_scope: &mounted.authorization_scope,
                                left_schema: &ord_schema,
                                right_schema: &cust_schema,
                                targeted_source_history: None,
                                sibling_source_history: None,
                                admission_token: None,
                            },
                            policy: left_policy,
                            baseline_receipt: &left_base.receipt,
                            coverage_source: JoinBranchCoverageSource::Regenerate {
                                desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                                producer_auth: &producer_auth,
                            },
                            exec_ctx: &exec_ctx,
                            budgets: JoinBranchBudgets::DEFAULT,
                            metadata: default_metadata(&format!("sib-left-r{round}")),
                        },
                        &ev_verifier,
                        &match_verifier,
                        Some(&mut store),
                    );
                    let left_exec = left_out
                        .as_executed()
                        .expect("sibling left branch executes");
                    assert_eq!(
                        keys_as_strings(&left_exec.branch_demanded_keys),
                        spec.expected_forward_demanded_keys
                    );
                    assert_eq!(
                        extract_sum_cents(&left_exec.branch_receipt),
                        spec.expected_left_join_sum_cents
                    );
                    assert_eq!(
                        left_exec.receipt_comparison.kind,
                        JoinReceiptComparisonKind::EqualValuesDistinctEvidence
                    );
                    left_acc.push((
                        left_exec.branch_receipt.receipt_digest.clone(),
                        left_exec.witness_lookup_key.clone(),
                    ));

                    let anti_out = orchestrate_parley_join_branch_with_store(
                        &mounted.fs,
                        &mounted.root,
                        &ParleyJoinBranchRequest {
                            parley: JoinBranchParleyInputs {
                                inventory: &mounted.inventory,
                                manifest: &mounted.manifest,
                                overlay,
                                authorization_scope: &mounted.authorization_scope,
                                left_schema: &cust_schema,
                                right_schema: &ord_schema,
                                targeted_source_history: None,
                                sibling_source_history: None,
                                admission_token: None,
                            },
                            policy: anti_policy,
                            baseline_receipt: &anti_base.receipt,
                            coverage_source: JoinBranchCoverageSource::Regenerate {
                                desired_mode: JoinMatchCoverageMode::FullRightRelation,
                                producer_auth: &producer_auth,
                            },
                            exec_ctx: &exec_ctx,
                            budgets: JoinBranchBudgets::DEFAULT,
                            metadata: default_metadata(&format!("sib-anti-r{round}")),
                        },
                        &ev_verifier,
                        &match_verifier,
                        Some(&mut store),
                    );
                    let anti_exec = anti_out
                        .as_executed()
                        .expect("sibling anti branch executes");
                    assert_eq!(
                        extract_customer_ids(&anti_exec.branch_receipt),
                        spec.expected_reverse_anti_customers
                    );
                    anti_acc.push((
                        anti_exec.branch_receipt.receipt_digest.clone(),
                        anti_exec.witness_lookup_key.clone(),
                    ));
                }
            }

            // S1 and S2 share one observed cut, yet produce distinct lookup keys and receipts!
            assert_eq!(s1_left_digests[0], s1_left_digests[1]);
            assert_eq!(s2_left_digests[0], s2_left_digests[1]);
            assert_ne!(s1_left_digests[0].0, s2_left_digests[0].0);
            assert_ne!(s1_left_digests[0].1, s2_left_digests[0].1);
            assert_eq!(
                s1_left_digests[0].1.native_cut_digest,
                s2_left_digests[0].1.native_cut_digest
            );
            assert_ne!(
                s1_left_digests[0].1.branch_id,
                s2_left_digests[0].1.branch_id
            );
            assert_ne!(
                s1_left_digests[0].1.demanded_keys_digest,
                s2_left_digests[0].1.demanded_keys_digest
            );

            assert_eq!(s1_anti_digests[0], s1_anti_digests[1]);
            assert_eq!(s2_anti_digests[0], s2_anti_digests[1]);
            assert_ne!(s1_anti_digests[0].0, s2_anti_digests[0].0);
            assert_ne!(
                s1_anti_digests[0].1.branch_id,
                s2_anti_digests[0].1.branch_id
            );

            // Store holds 6 distinct keys: 2 baseline + 2 S1 + 2 S2 (never collapsed by cut).
            assert_eq!(store.entry_count(), 6);
            let store_lookups: Vec<_> = store
                .lookup_events()
                .iter()
                .filter(|e| e.source_label == "store_lookup")
                .collect();
            // Round 0: 4 misses (S1 left, S1 anti, S2 left, S2 anti); Round 1: 4 exact branch hits.
            assert_eq!(store_lookups.len(), 8);
            assert!(store_lookups[..4].iter().all(|e| !e.hit));
            assert!(store_lookups[4..].iter().all(|e| e.hit));
            assert_source_files_unchanged(&mounted);
        }

        /// Fuzz/stress requirement (`flyingrobots/ken#126`): permute Bronze history record
        /// ordering across multiple permutations and verify branch key sets, multiplicities,
        /// output rows, and canonical value/lineage semantics remain invariant.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "history-permutation invariance probe across forward left and reverse anti"
        )]
        fn permuted_history_lines_yield_invariant_branch_keys_and_results() {
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let anti_ir = reverse_anti_nonbuyers_ir(&catalog_pair);

            let base_lines: Vec<String> = ds
                .files
                .iter()
                .flat_map(|f| f.lines.iter().cloned())
                .collect();

            // Deterministic permutations (forward, reversed, rotated by 2, interleaved).
            let permutations: Vec<Vec<String>> = vec![
                base_lines.clone(),
                base_lines.iter().rev().cloned().collect(),
                {
                    let mut rot = base_lines.clone();
                    rot.rotate_left(2);
                    rot
                },
                {
                    let mut inter = Vec::with_capacity(base_lines.len());
                    for step in [0, 3, 6, 1, 4, 2, 5] {
                        if let Some(line) = base_lines.get(step) {
                            inter.push(line.clone());
                        }
                    }
                    inter
                },
            ];

            let mut expected_left_result_digest: Option<String> = None;
            let mut expected_anti_result_digest: Option<String> = None;

            for (idx, perm_lines) in permutations.iter().enumerate() {
                let single_file = vec![FixtureFile {
                    logical_name: "history/all_events.jsonl".to_owned(),
                    source: CutFileSource::History,
                    lines: perm_lines.clone(),
                }];
                let mounted = mount_cut(
                    &format!("/j07-perm-{idx}"),
                    &fixture.authority_id,
                    &ds.namespace,
                    &ds.authorization_scope,
                    &single_file,
                );
                let overlay = build_overlay(
                    &mounted,
                    &fixture.provider,
                    &ds.scenario_id,
                    &ds.target_relation,
                    &ds.targets,
                );

                let left_policy = JoinBranchPolicyInputs {
                    ir: &left_ir,
                    catalog_pair: &catalog_pair,
                    join_authorization: &join_auth,
                    checked_authorization: &checked_auth,
                    trust_snapshot: &trust_snapshot,
                    admission_policy_digest: ADMISSION_POLICY_DIGEST,
                    cut_timestamp: ts(CUT_TIME),
                    resolver_version: RESOLVER_VERSION,
                    evaluation_time: ts(EVAL_TIME),
                    dispatch_time: ts(DISPATCH_TIME),
                    live_revocation_verified: false,
                };
                let left_base = execute_parley_join_baseline(
                    &mounted.fs,
                    &mounted.root,
                    &ParleyJoinBaselineRequest {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        policy: left_policy,
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                        exec_ctx: &exec_ctx,
                        budgets: JoinBranchBudgets::DEFAULT,
                        metadata: default_metadata("perm-left-base"),
                    },
                    &ev_verifier,
                    &match_verifier,
                )
                .expect("perm baseline left join");

                let left_branch = orchestrate_parley_join_branch(
                    &mounted.fs,
                    &mounted.root,
                    &ParleyJoinBranchRequest {
                        parley: JoinBranchParleyInputs {
                            inventory: &mounted.inventory,
                            manifest: &mounted.manifest,
                            overlay: &overlay,
                            authorization_scope: &mounted.authorization_scope,
                            left_schema: &ord_schema,
                            right_schema: &cust_schema,
                            targeted_source_history: None,
                            sibling_source_history: None,
                            admission_token: None,
                        },
                        policy: left_policy,
                        baseline_receipt: &left_base.receipt,
                        coverage_source: JoinBranchCoverageSource::Regenerate {
                            desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                            producer_auth: &producer_auth,
                        },
                        exec_ctx: &exec_ctx,
                        budgets: JoinBranchBudgets::DEFAULT,
                        metadata: default_metadata("perm-left-branch"),
                    },
                    &ev_verifier,
                    &match_verifier,
                );
                let left_exec = left_branch.as_executed().expect("perm left executes");
                assert_eq!(
                    keys_as_strings(&left_exec.branch_demanded_keys),
                    vec!["A".to_owned(), "B".to_owned()]
                );
                assert_eq!(extract_sum_cents(&left_exec.branch_receipt), 600);
                if let Some(ref exp) = expected_left_result_digest {
                    assert_eq!(&left_exec.branch_receipt.result_digest, exp);
                } else {
                    expected_left_result_digest =
                        Some(left_exec.branch_receipt.result_digest.clone());
                }

                let anti_policy = JoinBranchPolicyInputs {
                    ir: &anti_ir,
                    ..left_policy
                };
                let anti_base = execute_parley_join_baseline(
                    &mounted.fs,
                    &mounted.root,
                    &ParleyJoinBaselineRequest {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        left_schema: &cust_schema,
                        right_schema: &ord_schema,
                        policy: anti_policy,
                        desired_mode: JoinMatchCoverageMode::FullRightRelation,
                        producer_auth: &producer_auth,
                        exec_ctx: &exec_ctx,
                        budgets: JoinBranchBudgets::DEFAULT,
                        metadata: default_metadata("perm-anti-base"),
                    },
                    &ev_verifier,
                    &match_verifier,
                )
                .expect("perm baseline reverse anti");

                let anti_branch = orchestrate_parley_join_branch(
                    &mounted.fs,
                    &mounted.root,
                    &ParleyJoinBranchRequest {
                        parley: JoinBranchParleyInputs {
                            inventory: &mounted.inventory,
                            manifest: &mounted.manifest,
                            overlay: &overlay,
                            authorization_scope: &mounted.authorization_scope,
                            left_schema: &cust_schema,
                            right_schema: &ord_schema,
                            targeted_source_history: None,
                            sibling_source_history: None,
                            admission_token: None,
                        },
                        policy: anti_policy,
                        baseline_receipt: &anti_base.receipt,
                        coverage_source: JoinBranchCoverageSource::Regenerate {
                            desired_mode: JoinMatchCoverageMode::FullRightRelation,
                            producer_auth: &producer_auth,
                        },
                        exec_ctx: &exec_ctx,
                        budgets: JoinBranchBudgets::DEFAULT,
                        metadata: default_metadata("perm-anti-branch"),
                    },
                    &ev_verifier,
                    &match_verifier,
                );
                let anti_exec = anti_branch.as_executed().expect("perm anti executes");
                assert_eq!(
                    extract_customer_ids(&anti_exec.branch_receipt),
                    vec!["C".to_owned()]
                );
                if let Some(ref exp) = expected_anti_result_digest {
                    assert_eq!(&anti_exec.branch_receipt.result_digest, exp);
                } else {
                    expected_anti_result_digest =
                        Some(anti_exec.branch_receipt.result_digest.clone());
                }
            }
        }

        /// Verifies forward `INNER` join also re-admits cleanly when Order 2 restores buyer B
        /// (inner sum stays 300 cents while Order 2 matches Customer B instead of Customer A).
        #[test]
        fn forward_inner_join_re_admits_earlier_buyer_with_distinct_lineage() {
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-inner",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );

            let inner_ir = forward_inner_sum_cents_ir(&catalog_pair);
            let policy = JoinBranchPolicyInputs {
                ir: &inner_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };

            let base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("inner-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline forward inner join");
            assert_eq!(extract_sum_cents(&base.receipt), 300);

            let out = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("inner-branch"),
                },
                &ev_verifier,
                &match_verifier,
            );
            let exec = out.as_executed().expect("forward inner branch executes");
            assert_eq!(extract_sum_cents(&exec.branch_receipt), 300);
            assert_eq!(
                keys_as_strings(&exec.branch_demanded_keys),
                vec!["A".to_owned(), "B".to_owned()]
            );
            assert_eq!(
                exec.receipt_comparison.kind,
                JoinReceiptComparisonKind::EqualValuesDistinctEvidence
            );
        }
    }

    mod boundary {
        use super::*;

        /// Acceptance probe (`flyingrobots/ken#126` `ken_v07_contract::boundary`; `RFC-11` §J07):
        /// A baseline-only witness for A cannot cover the newly required forward lookup for B.
        /// The branch remains unverified and the baseline receipt stays identical.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "J07 boundary probe constructing both raw baseline and branch-bound partial A-only witnesses"
        )]
        fn baseline_only_witness_for_a_cannot_cover_newly_required_forward_lookup_for_b() {
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-boundary-witness",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );

            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };

            let baseline = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("bound-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline forward left join succeeds");
            assert_eq!(
                keys_as_strings(&baseline.demanded_keys),
                vec!["A".to_owned()]
            );
            let baseline_bytes_before = baseline.canonical_receipt_json.clone();
            let baseline_digest_before = baseline.receipt.receipt_digest.clone();

            // Subcase A: Supply the raw baseline-only witness verbatim (branch:main, K = {A}).
            let raw_baseline_outcome = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &baseline.receipt,
                    coverage_source: JoinBranchCoverageSource::Supplied(
                        SuppliedJoinBranchWitnesses {
                            left_witness: &baseline.produced_evidence.left_witness,
                            left_proof: &baseline.produced_evidence.left_proof,
                            right_evidence: RightMatchEvidence::Witnessed {
                                witness: &baseline.produced_evidence.match_witness,
                                proof: &baseline.produced_evidence.match_proof,
                                full_right_coverage: None,
                            },
                        },
                    ),
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("bound-raw-stale"),
                },
                &ev_verifier,
                &match_verifier,
            );

            assert!(raw_baseline_outcome.as_executed().is_none());
            assert_eq!(raw_baseline_outcome.counts().branch_join_executions, 0);
            assert_eq!(raw_baseline_outcome.counts().branch_left_exec_scans, 0);
            assert_eq!(raw_baseline_outcome.counts().branch_right_exec_scans, 0);
            match &raw_baseline_outcome {
                JoinBranchOutcome::Rejected {
                    reason:
                        JoinBranchRefusalReason::CoverageRejected {
                            rejections, gaps, ..
                        },
                    baseline_demanded_keys,
                    branch_demanded_keys,
                    ..
                } => {
                    assert_eq!(
                        keys_as_strings(baseline_demanded_keys),
                        vec!["A".to_owned()]
                    );
                    assert_eq!(
                        keys_as_strings(branch_demanded_keys),
                        vec!["A".to_owned(), "B".to_owned()]
                    );
                    assert!(
                        !rejections.is_empty(),
                        "stale baseline witness must trigger branch/content rejections"
                    );
                    assert!(
                        gaps.iter().any(|g| matches!(
                            g,
                            ken_compiler::join_coverage::JoinCoverageGapReason::MissingDemandedKeys { missing_keys }
                                if keys_as_strings(missing_keys) == vec!["B".to_owned()]
                        )),
                        "gaps must also identify newly required missing key B, got {gaps:?}"
                    );
                }
                other => {
                    panic!("expected Rejected with CoverageRejected + missing key B, got {other:?}")
                }
            }

            // Subcase B: Even with a valid branch-bound left witness AND a validly signed
            // branch-bound match witness covering ONLY key A (withholding buyer B), offline
            // admission MUST return RequiresEvidence naming missing key B!
            let regen_ref = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &baseline.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("bound-ref"),
                },
                &ev_verifier,
                &match_verifier,
            );
            let ref_exec = regen_ref.as_executed().expect("reference branch");

            let scope_binding = checked_auth.scope_binding().expect("scope binding");
            let numeric_digest =
                profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");
            let left_content_digest = ref_exec
                .branch_receipt
                .match_evidence
                .left_input_content_digest
                .clone();

            // Sign a valid F05 left witness for the branch's complete left rows.
            let branch_left_witness = CoverageWitness {
                format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                witness_id: "w-left-branch-only-a-test".to_owned(),
                subject: EvidenceSubject {
                    provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
                    namespace: ds.namespace.clone(),
                    native_cut_digest: mounted.cut_id.clone(),
                    resolver_version: RESOLVER_VERSION.to_owned(),
                    catalog_digest: catalog_pair.base_digest().to_owned(),
                    evidence_catalog_digest: Some(catalog_pair.companion_digest().to_owned()),
                    numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                    numeric_profile_digest: numeric_digest.clone(),
                    execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                    scope_digest: scope_binding.scope_digest().to_owned(),
                },
                layer: Layer::Silver,
                relation: "Order".to_owned(),
                claim_kind: CompletenessKind::CompleteRelation,
                domain: PopulationDomain {
                    equalities: Vec::new(),
                    key_sets: Vec::new(),
                    intervals: Vec::new(),
                    null_constraints: Vec::new(),
                    temporal_role: None,
                    unrestricted: true,
                },
                check_result: WitnessCheckResult::Verified,
                covered_content_digests: vec![left_content_digest.clone()],
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: ISSUER_ID.to_owned(),
                    verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                    trust_snapshot_digest: Some(trust_digest.clone()),
                    valid_from: Some(VALID_FROM.to_owned()),
                    valid_until: Some(VALID_UNTIL.to_owned()),
                },
                instantiated_requirement_digest: None,
                derivation_digest: None,
                witness_digest: None,
                signatures: Vec::new(),
                metadata: None,
            };
            let branch_left_proof = WitnessProof::Attestation(
                OfflineTrustVerifier::sign_attestation(
                    &branch_left_witness,
                    &trust_digest,
                    AUDIENCE,
                    KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    SECRET_HEX,
                )
                .expect("sign branch left witness"),
            );

            // Build a branch-bound match witness covering ONLY buyer A (withholding buyer B).
            let key_a_only: Vec<JoinKeyMultiplicity> = ref_exec
                .branch_key_multiplicities
                .iter()
                .filter(|m| m.key.components == vec![JoinKeyScalar::String("A".to_owned())])
                .cloned()
                .collect();
            assert_eq!(key_a_only.len(), 1);
            let left_pred =
                compute_local_predicates_digest("Order", &[], &BTreeMap::new()).expect("left pred");
            let right_pred = compute_local_predicates_digest("Customer", &[], &BTreeMap::new())
                .expect("right pred");
            let key_domains = vec![JoinKeyDomainBinding {
                left_field: "buyer".to_owned(),
                right_field: "id".to_owned(),
                physical_type: "String".to_owned(),
                identity_domain: "storeA.customer/v1".to_owned(),
            }];
            let demanded_a_only_digest = compute_demanded_keys_digest(
                "Order",
                "Customer",
                &key_domains,
                &left_pred,
                &[key_a_only[0].key.clone()],
            )
            .expect("digest K={A}");
            let ir_digest = query_ir_v2_digest_hex(&left_ir).expect("ir v2 digest");
            let mut partial_match_witness = JoinMatchWitness {
                format: JOIN_MATCH_WITNESS_DOMAIN.to_owned(),
                witness_id: "w-match-branch-only-a".to_owned(),
                obligation_id: ref_exec.branch_receipt.match_evidence.obligation_id.clone(),
                query_ir_digest: ir_digest,
                relationship: "purchase".to_owned(),
                join_kind: JoinKind::Left,
                direction: JoinDirection::Forward,
                ordered_subjects: [
                    ref_exec.left_subject.clone(),
                    ref_exec.right_subject.clone(),
                ],
                base_catalog_digest: catalog_pair.base_digest().to_owned(),
                evidence_catalog_digest: catalog_pair.companion_digest().to_owned(),
                numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
                numeric_profile_digest: numeric_digest,
                execution_profile: JOIN_EXECUTION_PROFILE_V2.to_owned(),
                audience: AUDIENCE.to_owned(),
                scope_digest: scope_binding.scope_digest().to_owned(),
                effective_valid_from: ts(VALID_FROM),
                effective_valid_until: ts(VALID_UNTIL),
                left_predicates_digest: left_pred,
                right_predicates_digest: right_pred,
                key_domains,
                left_input_content_digest: left_content_digest,
                left_filtered_row_count: 3,
                demanded_keys_digest: demanded_a_only_digest,
                coverage_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                right_full_content_digest: None,
                right_total_row_count: None,
                key_multiplicities: key_a_only,
                check_result: WitnessCheckResult::Verified,
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: ISSUER_ID.to_owned(),
                    verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                    trust_snapshot_digest: Some(trust_digest.clone()),
                    valid_from: Some(VALID_FROM.to_owned()),
                    valid_until: Some(VALID_UNTIL.to_owned()),
                },
                witness_digest: None,
                metadata: None,
            };
            let partial_digest = join_match_witness_digest_hex(
                &partial_match_witness,
                &ken_compiler::JoinCoverageBudget::DEFAULT,
            )
            .expect("partial witness digest");
            partial_match_witness.witness_digest = Some(partial_digest);
            let partial_proof = JoinMatchWitnessProof::Attestation(
                OfflineJoinWitnessVerifier::sign_match_attestation(
                    &partial_match_witness,
                    &trust_digest,
                    AUDIENCE,
                    KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    SECRET_HEX,
                    &ken_compiler::JoinCoverageBudget::DEFAULT,
                )
                .expect("sign partial branch match witness"),
            );

            let withheld_b_outcome = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &baseline.receipt,
                    coverage_source: JoinBranchCoverageSource::Supplied(
                        SuppliedJoinBranchWitnesses {
                            left_witness: &branch_left_witness,
                            left_proof: &branch_left_proof,
                            right_evidence: RightMatchEvidence::Witnessed {
                                witness: &partial_match_witness,
                                proof: &partial_proof,
                                full_right_coverage: None,
                            },
                        },
                    ),
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("bound-withheld-b"),
                },
                &ev_verifier,
                &match_verifier,
            );

            assert_eq!(
                withheld_b_outcome.status(),
                CoverageDecisionStatus::RequiresEvidence
            );
            assert!(withheld_b_outcome.as_executed().is_none());
            assert_eq!(withheld_b_outcome.counts().branch_join_executions, 0);
            assert_eq!(withheld_b_outcome.counts().branch_left_exec_scans, 0);
            assert_eq!(withheld_b_outcome.counts().branch_right_exec_scans, 0);
            match &withheld_b_outcome {
                JoinBranchOutcome::RequiresEvidence {
                    reason:
                        JoinBranchRefusalReason::CoverageGap {
                            missing_demanded_keys,
                            ..
                        },
                    baseline_demanded_keys,
                    branch_demanded_keys,
                    ..
                } => {
                    assert_eq!(
                        keys_as_strings(baseline_demanded_keys),
                        vec!["A".to_owned()]
                    );
                    assert_eq!(
                        keys_as_strings(branch_demanded_keys),
                        vec!["A".to_owned(), "B".to_owned()]
                    );
                    assert_eq!(
                        keys_as_strings(missing_demanded_keys),
                        vec!["B".to_owned()],
                        "newly required buyer B must be reported as uncovered"
                    );
                }
                other => panic!("expected RequiresEvidence naming missing buyer B, got {other:?}"),
            }

            // Baseline receipt bytes and digest remain 100% identical!
            assert_eq!(
                encode_join_receipt_json(&baseline.receipt).expect("re-encode baseline"),
                baseline_bytes_before
            );
            assert_eq!(baseline.receipt.receipt_digest, baseline_digest_before);
            verify_join_receipt(&baseline.receipt).expect("baseline receipt remains valid");
            assert_source_files_unchanged(&mounted);
        }

        /// Known failure mode (`flyingrobots/ken#126`): supplying a baseline reverse-anti
        /// witness (even though K={A,B,C} did not change) or a sibling branch's witness
        /// sharing the same observed cut MUST fail closed with zero join executions.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "stale reverse-anti and cross-sibling witness refusal probe"
        )]
        fn baseline_reverse_anti_and_sibling_branch_witnesses_refused() {
            let fixture = load_fixture();
            let ds = &fixture.datasets.sibling_scenarios;
            let mounted = mount_cut(
                "/j07-boundary-sibling",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();

            let overlay_s1 = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenarios[0].scenario_id,
                &ds.scenarios[0].target_relation,
                &ds.scenarios[0].targets,
            );
            let overlay_s2 = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenarios[1].scenario_id,
                &ds.scenarios[1].target_relation,
                &ds.scenarios[1].targets,
            );

            let anti_ir = reverse_anti_nonbuyers_ir(&catalog_pair);
            let anti_policy = JoinBranchPolicyInputs {
                ir: &anti_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };
            let anti_base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &cust_schema,
                    right_schema: &ord_schema,
                    policy: anti_policy,
                    desired_mode: JoinMatchCoverageMode::FullRightRelation,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("sib-refuse-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline reverse anti");

            // Supplying baseline reverse-anti witness to S1 must be rejected (branch_id mismatch).
            let stale_anti = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay_s1,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &cust_schema,
                        right_schema: &ord_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: anti_policy,
                    baseline_receipt: &anti_base.receipt,
                    coverage_source: JoinBranchCoverageSource::Supplied(
                        SuppliedJoinBranchWitnesses {
                            left_witness: &anti_base.produced_evidence.left_witness,
                            left_proof: &anti_base.produced_evidence.left_proof,
                            right_evidence: RightMatchEvidence::Witnessed {
                                witness: &anti_base.produced_evidence.match_witness,
                                proof: &anti_base.produced_evidence.match_proof,
                                full_right_coverage: anti_base
                                    .produced_evidence
                                    .right_full_witness
                                    .as_ref()
                                    .map(|(w, p)| (w, p)),
                            },
                        },
                    ),
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("sib-stale-anti"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert_eq!(stale_anti.status(), CoverageDecisionStatus::Rejected);
            assert_eq!(stale_anti.counts().branch_join_executions, 0);

            // Capture S1's verified witness in a store and attempt to supply it to S2.
            let mut store = JoinBranchWitnessStore::new();
            let s1_out = orchestrate_parley_join_branch_with_store(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay_s1,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &cust_schema,
                        right_schema: &ord_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: anti_policy,
                    baseline_receipt: &anti_base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::FullRightRelation,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("sib-s1-capture"),
                },
                &ev_verifier,
                &match_verifier,
                Some(&mut store),
            );
            let s1_exec = s1_out.as_executed().expect("S1 executes");
            let s1_evidence = store
                .lookup(&s1_exec.witness_lookup_key)
                .expect("S1 witness captured in store")
                .clone();

            // Supplying S1's witness to sibling S2 sharing the same observed cut MUST reject.
            let cross_sibling = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay_s2,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &cust_schema,
                        right_schema: &ord_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: anti_policy,
                    baseline_receipt: &anti_base.receipt,
                    coverage_source: JoinBranchCoverageSource::Supplied(
                        SuppliedJoinBranchWitnesses {
                            left_witness: &s1_evidence.left_witness,
                            left_proof: &s1_evidence.left_proof,
                            right_evidence: RightMatchEvidence::Witnessed {
                                witness: &s1_evidence.match_witness,
                                proof: &s1_evidence.match_proof,
                                full_right_coverage: s1_evidence
                                    .right_full_witness
                                    .as_ref()
                                    .map(|(w, p)| (w, p)),
                            },
                        },
                    ),
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("sib-s1-onto-s2"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert_eq!(cross_sibling.status(), CoverageDecisionStatus::Rejected);
            assert_eq!(cross_sibling.counts().branch_join_executions, 0);
        }

        /// Safe intermediate state (`flyingrobots/ken#126`):
        /// The initial single-relation profile continues to refuse joined rehearsals, and
        /// nested hypothetical branching / unrelated overlay relations / cancellation fail closed.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "v1 closure and v2 guard boundary probe covering profile, nesting, relation, and cancel"
        )]
        fn single_relation_v1_remains_closed_and_invalid_v2_requests_fail_closed() {
            // V1 IR and SQL frontends remain strictly closed to JOIN.
            let v1_join_json = r#"{
                "version": "data-query-ir/v1",
                "numericProfile": "bunny.exact/v1",
                "executionProfile": "ken.exec/v1",
                "parameters": {},
                "root": {"op": "join"}
            }"#;
            assert!(
                decode_query_ir_json(v1_join_json).is_err(),
                "v1 QueryIr must continue refusing join nodes"
            );
            assert!(
                parse_sql_to_ir("SELECT * FROM Order JOIN Customer ON Order.buyer = Customer.id")
                    .is_err(),
                "v1 SQL frontend must continue refusing JOIN"
            );
            // V2 join receipt decoder continues refusing legacy v1 receipts.
            let legacy_v1_receipt = br#"{"version": "ken.derivation-receipt/v1"}"#;
            assert!(decode_join_receipt_json(legacy_v1_receipt).is_err());
            assert_eq!(JOIN_RECEIPT_VERSION, "ken.join-receipt/v1");

            // Mount J07 earlier-buyer fixture to test v2 refusal boundaries.
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-boundary-guards",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );

            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };

            let base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("guard-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline succeeds");

            // 1. Non-v2 execution profile rejected with zero scans.
            let mut v1_profile_ir = left_ir.clone();
            v1_profile_ir.execution_profile = "ken.exec/v1".to_owned();
            let v1_profile_out = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: JoinBranchPolicyInputs {
                        ir: &v1_profile_ir,
                        ..left_policy
                    },
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("guard-v1"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(matches!(
                v1_profile_out,
                JoinBranchOutcome::Rejected {
                    reason: JoinBranchRefusalReason::UnsupportedProfile { .. },
                    ..
                }
            ));
            assert_eq!(v1_profile_out.counts().branch_join_executions, 0);

            // 2. Nested hypothetical branching (passing a hypothetical receipt as baseline) refused.
            let branch_once = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("guard-branch-once"),
                },
                &ev_verifier,
                &match_verifier,
            );
            let branch_receipt = &branch_once
                .as_executed()
                .expect("branch once")
                .branch_receipt;

            let nested_out = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: branch_receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("guard-nested"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(matches!(
                nested_out,
                JoinBranchOutcome::Rejected {
                    reason: JoinBranchRefusalReason::InvalidBaselineReceipt { .. },
                    ..
                }
            ));
            assert_eq!(nested_out.counts().branch_join_executions, 0);

            // 3. Unrelated overlay relation refused with zero scans, and redacted diagnostic leaks nothing.
            let bad_rel_overlay = build_overlay(
                &mounted,
                &fixture.provider,
                "j07-unrelated-relation",
                "Invoice",
                &ds.targets,
            );
            let bad_rel_out = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &bad_rel_overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("guard-bad-rel"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(matches!(
                bad_rel_out,
                JoinBranchOutcome::Rejected {
                    reason: JoinBranchRefusalReason::ScopeBindingMismatch {
                        field: "overlay.relation",
                        ..
                    },
                    ..
                }
            ));
            let diag = bad_rel_out.consumer_diagnostic();
            assert!(!diag.message.contains("Invoice"));
            assert!(!diag.message.contains("ord-2"));
            assert!(!diag.message.contains(&mounted.cut_id));

            // 4. Cooperative cancellation stops immediately before any scan.
            let cancelled_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            cancelled_ctx.cancel();
            let cancelled_out = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &cancelled_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("guard-cancel"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(matches!(
                cancelled_out,
                JoinBranchOutcome::Failed {
                    error: JoinBranchExecError::Cancelled,
                    ..
                }
            ));
            assert_eq!(cancelled_out.counts().branch_join_executions, 0);
            assert_eq!(cancelled_out.counts().evidence_left_scans, 0);
        }

        /// Verifies F08 source-history role completeness on BOTH targeted (`Order`) and
        /// sibling (`Customer`) join operands, and confirms `RedactedGeneric` diagnostics
        /// hide private keys and fact identifiers on missing coverage.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "F08 dual-operand source-history completeness and redaction boundary probe"
        )]
        fn redacted_sibling_or_targeted_source_history_blocks_before_join_execution() {
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-boundary-history",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );

            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };

            let base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("hist-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline succeeds");

            let order_hist = build_source_history_inventory_from_cut(
                &mounted.fs,
                &mounted.root,
                &mounted.inventory,
                &mounted.manifest,
                "Order",
            )
            .expect("build Order source history");
            let cust_hist = build_source_history_inventory_from_cut(
                &mounted.fs,
                &mounted.root,
                &mounted.inventory,
                &mounted.manifest,
                "Customer",
            )
            .expect("build Customer source history");

            // Complete histories on both operands execute cleanly.
            let ok_out = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&order_hist),
                        sibling_source_history: Some(&cust_hist),
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("hist-ok"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(ok_out.as_executed().is_some());

            // Redact a role on sibling relation Customer -> RequiresEvidence, zero join scans,
            // and redacted consumer diagnostic leaks no fact_id or relation detail.
            let mut redacted_cust = cust_hist;
            for entry in &mut redacted_cust.entries {
                if entry.fact_id == "cust-B" && entry.role == SourceHistoryRole::Considered {
                    entry.state = SourceRoleCoverageState::Redacted;
                }
            }
            let blocked_out = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&order_hist),
                        sibling_source_history: Some(&redacted_cust),
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("hist-redacted"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert_eq!(
                blocked_out.status(),
                CoverageDecisionStatus::RequiresEvidence
            );
            assert_eq!(blocked_out.counts().branch_join_executions, 0);
            assert_eq!(blocked_out.counts().evidence_left_scans, 0);
            let diag = blocked_out.consumer_diagnostic();
            assert!(!diag.message.contains("cust-B"));
            assert!(!diag.message.contains("Customer"));
        }

        #[test]
        fn join_scenario_digest_matches_rfc13_t04_schema_exactly() {
            // I-8: compute_join_scenario_digest MUST match RFC-13 §3 / T04 ScenarioIdentity
            // (hashing resolutionProfileDigest under ken.resolution-profile/v1, then
            // {version, baseCutDigest, overlayDigest, resolutionProfileDigest} under ken.scenario/v1).
            let base_cut = "1111111111111111111111111111111111111111111111111111111111111111";
            let overlay_digest = "2222222222222222222222222222222222222222222222222222222222222222";
            let actual = compute_join_scenario_digest(base_cut, overlay_digest, RESOLVER_VERSION)
                .expect("compute RFC-13 scenario digest");

            let expected_res_profile = domain_digest_hex(
                JOIN_RESOLUTION_PROFILE_DOMAIN,
                &json!({
                    "resolverVersion": RESOLVER_VERSION,
                    "version": JOIN_RESOLUTION_PROFILE_DOMAIN,
                }),
            )
            .expect("resolution profile digest");
            let expected_t04_scenario = domain_digest_hex(
                JOIN_SCENARIO_DOMAIN,
                &json!({
                    "version": JOIN_SCENARIO_DOMAIN,
                    "baseCutDigest": base_cut,
                    "overlayDigest": overlay_digest,
                    "resolutionProfileDigest": expected_res_profile,
                }),
            )
            .expect("RFC-13 T04 scenario digest");
            assert_eq!(actual, expected_t04_scenario);
            assert_ne!(actual, base_cut);

            // Must NOT match the retired colliding {baseCutDigest, overlayDigest, resolverVersion} payload.
            let legacy_colliding = domain_digest_hex(
                JOIN_SCENARIO_DOMAIN,
                &json!({
                    "baseCutDigest": base_cut,
                    "overlayDigest": overlay_digest,
                    "resolverVersion": RESOLVER_VERSION,
                }),
            )
            .expect("legacy payload digest");
            assert_ne!(actual, legacy_colliding);

            // Changing resolverVersion changes the scenario digest.
            let v2_digest =
                compute_join_scenario_digest(base_cut, overlay_digest, "ken.resolver/v2")
                    .expect("resolver v2 digest");
            assert_ne!(actual, v2_digest);

            // Invalid inputs fail closed.
            assert!(matches!(
                compute_join_scenario_digest("not-hex", overlay_digest, RESOLVER_VERSION),
                Err(JoinBranchExecError::InvalidIdentity { .. })
            ));
            assert!(matches!(
                compute_join_scenario_digest(base_cut, "not-hex", RESOLVER_VERSION),
                Err(JoinBranchExecError::InvalidIdentity { .. })
            ));
            assert!(matches!(
                compute_join_scenario_digest(base_cut, overlay_digest, "   "),
                Err(JoinBranchExecError::InvalidIdentity { .. })
            ));
            assert!(matches!(
                compute_join_scenario_digest(base_cut, overlay_digest, "ken.resolver\0v1"),
                Err(JoinBranchExecError::InvalidIdentity { .. })
            ));
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn witness_store_isolates_coverage_mode_audience_catalog_resolver_issuer_and_expiry() {
            // I-9: JoinBranchWitnessStore lookup key + secondary compatibility guard must prevent
            // coverage-mode downgrade, cross-audience cache poisoning, issuer mismatch, and expired cache reuse.
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-i9-store",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let second_audience = "audience:partner-analytics";
            let second_issuer = "ken.join-evidence-attester-v2/v1";
            let second_key_id = "key-v07-issuer2-2026";
            let second_secret_hex =
                "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa";

            let mut ev_verifier = OfflineTrustVerifier::new();
            let key1_digest = ev_verifier
                .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
                .expect("register key 1");
            let key2_digest = ev_verifier
                .register_key(second_key_id, KEN_HMAC_SHA256_ALG, second_secret_hex)
                .expect("register key 2");
            let mut match_verifier = OfflineJoinWitnessVerifier::new();
            match_verifier
                .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
                .expect("register match key 1");
            match_verifier
                .register_key(second_key_id, KEN_HMAC_SHA256_ALG, second_secret_hex)
                .expect("register match key 2");

            let shared_scope = AuthorityScope {
                allowed_authority_kinds: vec![
                    AuthorityKind::Attested,
                    AuthorityKind::Reconstructed,
                ],
                allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
                allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                allowed_namespaces: vec![ds.namespace.clone()],
                allowed_audiences: vec![AUDIENCE.to_owned(), second_audience.to_owned()],
                allowed_layers: vec![Layer::Silver],
                allowed_relations: vec!["Customer".to_owned(), "Order".to_owned()],
                allowed_claim_kinds: vec![
                    CompletenessKind::CompleteRelation,
                    CompletenessKind::CompleteKeySet,
                    CompletenessKind::EmptyCompleteRange,
                ],
                allowed_scope_digests: Vec::new(),
            };
            let trust_snapshot = TrustSnapshot {
                format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
                snapshot_id: "trust-v07-i9-multi".to_owned(),
                valid_from: VALID_FROM.to_owned(),
                valid_until: VALID_UNTIL.to_owned(),
                freshness_policy: FreshnessPolicy::OfflinePinned,
                require_pinned_snapshot_digest: true,
                require_witness_expiry: true,
                authorities: vec![
                    TrustedAuthority {
                        issuer_id: ISSUER_ID.to_owned(),
                        scope: shared_scope.clone(),
                        pinned_keys: vec![TrustedKey {
                            key_id: KEY_ID.to_owned(),
                            algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                            key_digest: key1_digest,
                            status: KeyStatus::Active,
                        }],
                        valid_from: Some(VALID_FROM.to_owned()),
                        valid_until: Some(VALID_UNTIL.to_owned()),
                        revoked: false,
                    },
                    TrustedAuthority {
                        issuer_id: second_issuer.to_owned(),
                        scope: shared_scope,
                        pinned_keys: vec![TrustedKey {
                            key_id: second_key_id.to_owned(),
                            algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                            key_digest: key2_digest,
                            status: KeyStatus::Active,
                        }],
                        valid_from: Some(VALID_FROM.to_owned()),
                        valid_until: Some(VALID_UNTIL.to_owned()),
                        revoked: false,
                    },
                ],
                revoked_issuers: Vec::new(),
                revoked_key_ids: Vec::new(),
                snapshot_digest: None,
            };
            let trust_digest =
                trust_snapshot_digest_hex(&trust_snapshot).expect("trust snapshot digest");
            let producer_auth_1 = build_producer_auth(&trust_digest);
            let producer_auth_2 = JoinEvidenceProducerAuth {
                issuer_id: second_issuer.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: trust_digest.clone(),
                valid_from: ts(VALID_FROM),
                valid_until: ts(VALID_UNTIL),
                signing_mode: JoinProducerSigningMode::Attested {
                    key_id: second_key_id.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    secret_hex: second_secret_hex.to_owned(),
                },
            };

            let join_auth = build_join_auth();
            let auth_1 = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let mut auth_2 = auth_1.clone();
            auth_2.audience = second_audience.to_owned();
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );
            let left_ir = forward_left_sum_cents_ir(&catalog_pair);

            let policy_1 = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &auth_1,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };
            let base_1 = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: policy_1,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth_1,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-base-1"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline 1");

            let mut store = JoinBranchWitnessStore::new();

            // 1. Run KeyScopedMultiplicities and populate store.
            let ks_out = orchestrate_parley_join_branch_with_store(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: policy_1,
                    baseline_receipt: &base_1.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth_1,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-ks"),
                },
                &ev_verifier,
                &match_verifier,
                Some(&mut store),
            );
            let ks_exec = ks_out.as_executed().expect("key-scoped branch executes");
            assert_eq!(
                ks_exec.witness_lookup_key.coverage_mode,
                Some(JoinMatchCoverageMode::KeyScopedMultiplicities)
            );
            assert_eq!(
                ks_exec.witness_lookup_key.base_catalog_digest,
                catalog_pair.base_digest()
            );
            assert_eq!(
                ks_exec.witness_lookup_key.evidence_catalog_digest,
                catalog_pair.companion_digest()
            );
            assert_eq!(ks_exec.witness_lookup_key.audience, AUDIENCE);
            assert_eq!(
                ks_exec.witness_lookup_key.resolver_version,
                RESOLVER_VERSION
            );
            assert_eq!(ks_exec.counts.evidence_left_scans, 1);

            // 2. Request FullRightRelation on the SAME store -> MUST NOT reuse KeyScopedMultiplicities!
            let full_out = orchestrate_parley_join_branch_with_store(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: policy_1,
                    baseline_receipt: &base_1.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::FullRightRelation,
                        producer_auth: &producer_auth_1,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-full"),
                },
                &ev_verifier,
                &match_verifier,
                Some(&mut store),
            );
            let full_exec = full_out
                .as_executed()
                .expect("full-right branch must regenerate instead of downgrading");
            assert_eq!(
                full_exec.branch_receipt.coverage.coverage_mode,
                JoinMatchCoverageMode::FullRightRelation
            );
            assert!(
                full_exec
                    .branch_receipt
                    .match_evidence
                    .right_full_content_digest
                    .is_some()
            );
            assert_eq!(full_exec.counts.evidence_left_scans, 1);
            assert_ne!(ks_exec.witness_lookup_key, full_exec.witness_lookup_key);

            // 3. Even if a poisoned KeyScopedMultiplicities bundle is inserted directly under the
            //    FullRightRelation lookup key, the secondary compatibility guard MUST regenerate!
            let ks_cached = store
                .lookup(&ks_exec.witness_lookup_key)
                .expect("key-scoped cached entry")
                .clone();
            store.insert(
                full_exec.witness_lookup_key.clone(),
                ks_cached,
                "poisoned_mode_entry",
            );
            let full_guard_out = orchestrate_parley_join_branch_with_store(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: policy_1,
                    baseline_receipt: &base_1.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::FullRightRelation,
                        producer_auth: &producer_auth_1,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-full-guard"),
                },
                &ev_verifier,
                &match_verifier,
                Some(&mut store),
            );
            let full_guard_exec = full_guard_out
                .as_executed()
                .expect("secondary guard must reject mode-poisoned cache and regenerate");
            assert_eq!(
                full_guard_exec.branch_receipt.coverage.coverage_mode,
                JoinMatchCoverageMode::FullRightRelation
            );
            assert_eq!(full_guard_exec.counts.evidence_left_scans, 1);

            // 4. Different audience sharing the SAME store must get distinct key & zero cross-audience reuse.
            let policy_2 = JoinBranchPolicyInputs {
                checked_authorization: &auth_2,
                ..policy_1
            };
            let base_2 = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: policy_2,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth_1,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-base-2"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline 2");
            let aud2_out = orchestrate_parley_join_branch_with_store(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: policy_2,
                    baseline_receipt: &base_2.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth_1,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-aud2"),
                },
                &ev_verifier,
                &match_verifier,
                Some(&mut store),
            );
            let aud2_exec = aud2_out
                .as_executed()
                .expect("second audience branch must execute without cross-audience poisoning");
            assert_eq!(aud2_exec.witness_lookup_key.audience, second_audience);
            assert_ne!(
                aud2_exec.witness_lookup_key.scope_digest,
                ks_exec.witness_lookup_key.scope_digest
            );
            assert_eq!(aud2_exec.counts.evidence_left_scans, 1);

            // 5. Different issuer in Regenerate must NOT reuse issuer 1's cached witness -> regenerates!
            let issuer2_out = orchestrate_parley_join_branch_with_store(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: policy_1,
                    baseline_receipt: &base_1.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth_2,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-issuer2"),
                },
                &ev_verifier,
                &match_verifier,
                Some(&mut store),
            );
            let issuer2_exec = issuer2_out
                .as_executed()
                .expect("issuer 2 request must regenerate instead of reusing issuer 1");
            assert_eq!(issuer2_exec.counts.evidence_left_scans, 1);

            // 6. Expired cached witness at evaluation_time must NOT be reused -> regenerates fresh!
            let mut short_auth = producer_auth_1.clone();
            short_auth.valid_until = ts("2026-06-15T12:30:00Z");
            let mut expiry_store = JoinBranchWitnessStore::new();
            let first_short = orchestrate_parley_join_branch_with_store(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: policy_1,
                    baseline_receipt: &base_1.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &short_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-short-1"),
                },
                &ev_verifier,
                &match_verifier,
                Some(&mut expiry_store),
            );
            assert!(first_short.as_executed().is_some());

            // Advance evaluation_time past short_auth.valid_until with refreshed producer_auth_1.
            let later_policy = JoinBranchPolicyInputs {
                evaluation_time: ts("2026-06-15T13:00:00Z"),
                dispatch_time: ts("2026-06-15T13:05:00Z"),
                ..policy_1
            };
            let refreshed_out = orchestrate_parley_join_branch_with_store(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: later_policy,
                    baseline_receipt: &base_1.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth_1,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i9-short-refreshed"),
                },
                &ev_verifier,
                &match_verifier,
                Some(&mut expiry_store),
            );
            let refreshed_exec = refreshed_out
                .as_executed()
                .expect("expired cached witness must be bypassed and regenerated");
            assert_eq!(refreshed_exec.counts.evidence_left_scans, 1);
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn sibling_source_history_enforces_rejected_over_requires_evidence_precedence() {
            // I-10: Rejected MUST win over RequiresEvidence when:
            // (a) targeted history is incomplete AND sibling history has invalid/mismatched header,
            // (b) sibling history has a tampered Complete role AND a Redacted/Missing role,
            // (c) sibling history has an unexpected extra fact AND a Redacted/Missing role.
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-i10-precedence",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );
            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };
            let base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i10-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline");

            let order_hist = build_source_history_inventory_from_cut(
                &mounted.fs,
                &mounted.root,
                &mounted.inventory,
                &mounted.manifest,
                "Order",
            )
            .expect("Order history");
            let cust_hist = build_source_history_inventory_from_cut(
                &mounted.fs,
                &mounted.root,
                &mounted.inventory,
                &mounted.manifest,
                "Customer",
            )
            .expect("Customer history");

            // Case (a): targeted Order is Redacted (would yield RequiresEvidence) AND sibling has wrong relation.
            let mut redacted_order = order_hist.clone();
            for entry in &mut redacted_order.entries {
                if entry.fact_id == "ord-2" && entry.role == SourceHistoryRole::Considered {
                    entry.state = SourceRoleCoverageState::Redacted;
                }
            }
            let mut wrong_rel_sibling = cust_hist.clone();
            wrong_rel_sibling.relation = "Order".to_owned();
            let out_a = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&redacted_order),
                        sibling_source_history: Some(&wrong_rel_sibling),
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i10-a"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    out_a,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::InvalidSourceHistoryInventory { .. }
                        ),
                        ..
                    }
                ),
                "Case (a): malformed/mismatched sibling header must return Rejected over RequiresEvidence, got {out_a:?}"
            );
            assert_eq!(out_a.counts().branch_join_executions, 0);

            // Case (b): sibling Customer has BOTH a Redacted role AND a tampered Complete role.
            let mut tampered_and_redacted_cust = cust_hist.clone();
            for entry in &mut tampered_and_redacted_cust.entries {
                if entry.fact_id == "cust-B" && entry.role == SourceHistoryRole::Considered {
                    entry.state = SourceRoleCoverageState::Redacted;
                }
                if entry.fact_id == "cust-A" && entry.role == SourceHistoryRole::Winning {
                    entry.assertion_ids.push(NativeAssertionRef {
                        run: "run-forged".to_owned(),
                        seq: 999,
                    });
                }
            }
            let out_b = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&order_hist),
                        sibling_source_history: Some(&tampered_and_redacted_cust),
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i10-b"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    out_b,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::InvalidSourceHistoryInventory { .. }
                        ),
                        ..
                    }
                ),
                "Case (b): tampered Complete sibling entry + Redacted role must return Rejected, got {out_b:?}"
            );
            assert_eq!(out_b.counts().branch_join_executions, 0);

            // Case (c): sibling Customer has BOTH a Redacted role AND an unexpected extra fact.
            let mut extra_fact_and_redacted_cust = cust_hist.clone();
            for entry in &mut extra_fact_and_redacted_cust.entries {
                if entry.fact_id == "cust-B" && entry.role == SourceHistoryRole::Considered {
                    entry.state = SourceRoleCoverageState::Redacted;
                }
            }
            extra_fact_and_redacted_cust.entries.push(SourceRoleEntry {
                fact_id: "cust-FORGED".to_owned(),
                role: SourceHistoryRole::Winning,
                state: SourceRoleCoverageState::Complete,
                assertion_ids: vec![NativeAssertionRef {
                    run: "run-forged".to_owned(),
                    seq: 1,
                }],
            });
            let out_c = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&order_hist),
                        sibling_source_history: Some(&extra_fact_and_redacted_cust),
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i10-c"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    out_c,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::InvalidSourceHistoryInventory { .. }
                        ),
                        ..
                    }
                ),
                "Case (c): unexpected extra sibling fact + Redacted role must return Rejected, got {out_c:?}"
            );
            assert_eq!(out_c.counts().branch_join_executions, 0);

            // Case (d): IB-5 cross-operand Rejected-over-RequiresEvidence precedence:
            // targeted Order is Redacted or Missing (would yield RequiresEvidence) while
            // sibling Customer has a valid header but a tampered Complete entry or extra fact.
            let mut tampered_complete_cust = cust_hist.clone();
            for entry in &mut tampered_complete_cust.entries {
                if entry.fact_id == "cust-A" && entry.role == SourceHistoryRole::Winning {
                    entry.assertion_ids.push(NativeAssertionRef {
                        run: "run-forged".to_owned(),
                        seq: 999,
                    });
                }
            }
            let out_d1 = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&redacted_order),
                        sibling_source_history: Some(&tampered_complete_cust),
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib5-d1"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    out_d1,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::InvalidSourceHistoryInventory { .. }
                        ),
                        ..
                    }
                ),
                "Case (d1): targeted Redacted + sibling tampered Complete must return Rejected over RequiresEvidence, got {out_d1:?}"
            );
            assert_eq!(out_d1.counts().branch_join_executions, 0);

            let mut missing_order = order_hist.clone();
            for entry in &mut missing_order.entries {
                if entry.fact_id == "ord-2" && entry.role == SourceHistoryRole::Considered {
                    entry.state = SourceRoleCoverageState::Missing;
                }
            }
            let mut extra_fact_cust = cust_hist.clone();
            extra_fact_cust.entries.push(SourceRoleEntry {
                fact_id: "cust-FORGED".to_owned(),
                role: SourceHistoryRole::Winning,
                state: SourceRoleCoverageState::Complete,
                assertion_ids: vec![NativeAssertionRef {
                    run: "run-forged".to_owned(),
                    seq: 1,
                }],
            });
            let out_d2 = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&missing_order),
                        sibling_source_history: Some(&extra_fact_cust),
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib5-d2"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    out_d2,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::InvalidSourceHistoryInventory { .. }
                        ),
                        ..
                    }
                ),
                "Case (d2): targeted Missing + sibling unexpected extra fact must return Rejected over RequiresEvidence, got {out_d2:?}"
            );
            assert_eq!(out_d2.counts().branch_join_executions, 0);

            // Control check: targeted Redacted + valid complete sibling still returns RequiresEvidence.
            let out_d_ctrl = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&redacted_order),
                        sibling_source_history: Some(&cust_hist),
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib5-d-ctrl"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    out_d_ctrl,
                    JoinBranchOutcome::RequiresEvidence {
                        reason: JoinBranchRefusalReason::ScenarioResolution(
                            ScenarioRefusalReason::RedactedSourceHistory { .. }
                        ),
                        ..
                    }
                ),
                "Control: targeted Redacted + valid sibling must still return RequiresEvidence, got {out_d_ctrl:?}"
            );
            assert_eq!(out_d_ctrl.counts().branch_join_executions, 0);
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn provider_enforces_subject_pair_and_single_scan_and_dispatch_rejection_is_rejected_zero_execs()
         {
            // I-11:
            // 1. JoinBranchProvider constructors reject mismatched branch_id, mismatched cut, or duplicate relations.
            // 2. JoinBranchProvider enforces single-scan on both JoinEvidenceProvider and CutProvider.
            // 3. Pre-scan dispatch rejections (Forward & Anti) return Rejected(DispatchRejected) with
            //    counts.branch_join_executions == 0 (never Failed and never inflating executions).
            let cut_a = "1111111111111111111111111111111111111111111111111111111111111111";
            let cut_b = "2222222222222222222222222222222222222222222222222222222222222222";
            let scen_digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            let branch_a = format!("{JOIN_BRANCH_ID_PREFIX}{scen_digest}");
            let make_subj = |rel: &str, cut: &str, branch: &str| JoinSubjectBinding {
                relation: rel.to_owned(),
                layer: Layer::Silver,
                provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "storeA".to_owned(),
                native_cut_digest: cut.to_owned(),
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION.to_owned(),
                branch_id: branch.to_owned(),
            };

            // Constructor guards on both for_observed_baseline and for_counterfactual_branch.
            assert!(matches!(
                JoinBranchProvider::for_observed_baseline(
                    make_subj("Order", cut_a, OBSERVED_JOIN_BRANCH_ID),
                    make_subj("Customer", cut_a, &branch_a),
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                ),
                Err(JoinBranchExecError::InvalidIdentity { .. })
            ));
            assert!(matches!(
                JoinBranchProvider::for_observed_baseline(
                    make_subj("Order", cut_a, OBSERVED_JOIN_BRANCH_ID),
                    make_subj("Customer", cut_b, OBSERVED_JOIN_BRANCH_ID),
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                ),
                Err(JoinBranchExecError::InvalidIdentity { .. })
            ));
            assert!(matches!(
                JoinBranchProvider::for_observed_baseline(
                    make_subj("Order", cut_a, OBSERVED_JOIN_BRANCH_ID),
                    make_subj("Order", cut_a, OBSERVED_JOIN_BRANCH_ID),
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                ),
                Err(JoinBranchExecError::InvalidIdentity { .. })
            ));
            assert!(matches!(
                JoinBranchProvider::for_counterfactual_branch(
                    make_subj("Order", cut_a, &branch_a),
                    make_subj("Customer", cut_b, &branch_a),
                    "s1",
                    scen_digest,
                    cut_b,
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                ),
                Err(JoinBranchExecError::InvalidIdentity { .. })
            ));

            // Single-scan enforcement on both JoinEvidenceProvider::scan_relation and CutProvider::scan.
            let left_subj = make_subj("Order", cut_a, &branch_a);
            let right_subj = make_subj("Customer", cut_a, &branch_a);
            let provider = JoinBranchProvider::for_counterfactual_branch(
                left_subj.clone(),
                right_subj.clone(),
                "s1",
                scen_digest,
                cut_b,
                vec![Row::new(BTreeMap::new())],
                vec![Row::new(BTreeMap::new())],
                vec![SegmentRow {
                    values: BTreeMap::new(),
                }],
                vec![SegmentRow {
                    values: BTreeMap::new(),
                }],
            )
            .expect("valid provider");

            let auth_rels = BTreeSet::from(["Order".to_owned(), "Customer".to_owned()]);
            let cancelled = AtomicBool::new(false);
            let left_ev_req = JoinProviderScanRequest {
                subject: &left_subj,
                authorized_relations: &auth_rels,
                mode: &JoinProviderScanMode::FullRelation,
                max_rows: 100,
                cancelled: &cancelled,
            };
            assert!(provider.scan_relation(&left_ev_req).is_ok());
            assert_eq!(provider.evidence_left_scans(), 1);
            assert!(matches!(
                provider.scan_relation(&left_ev_req),
                Err(JoinProviderError::HistoryUnavailable { .. })
            ));
            assert_eq!(provider.evidence_left_scans(), 1);

            let right_ev_req = JoinProviderScanRequest {
                subject: &right_subj,
                authorized_relations: &auth_rels,
                mode: &JoinProviderScanMode::FullRelation,
                max_rows: 100,
                cancelled: &cancelled,
            };
            assert!(provider.scan_relation(&right_ev_req).is_ok());
            assert_eq!(provider.evidence_right_scans(), 1);
            assert!(matches!(
                provider.scan_relation(&right_ev_req),
                Err(JoinProviderError::HistoryUnavailable { .. })
            ));
            assert_eq!(provider.evidence_right_scans(), 1);

            let exec_ctx = ExecContext::with_scopes(["Order", "Customer"]);
            let ord_ref = RelationRef {
                layer: Layer::Silver,
                name: "Order".to_owned(),
                schema_digest: None,
            };
            let cust_ref = RelationRef {
                layer: Layer::Silver,
                name: "Customer".to_owned(),
                schema_digest: None,
            };
            // Wrong cut digest on right side fails without consuming scan allowance.
            assert!(matches!(
                provider.scan(&cust_ref, cut_b, &exec_ctx),
                Err(ExecError::HistoryUnavailable { .. })
            ));
            assert_eq!(provider.exec_right_scans(), 0);
            assert!(provider.scan(&ord_ref, cut_a, &exec_ctx).is_ok());
            assert_eq!(provider.exec_left_scans(), 1);
            assert!(matches!(
                provider.scan(&ord_ref, cut_a, &exec_ctx),
                Err(ExecError::HistoryUnavailable { .. })
            ));
            assert_eq!(provider.exec_left_scans(), 1);
            assert!(provider.scan(&cust_ref, cut_a, &exec_ctx).is_ok());
            assert_eq!(provider.exec_right_scans(), 1);
            assert!(matches!(
                provider.scan(&cust_ref, cut_a, &exec_ctx),
                Err(ExecError::HistoryUnavailable { .. })
            ));
            assert_eq!(provider.exec_right_scans(), 1);

            // End-to-end pre-scan dispatch rejection on Forward Left and Reverse Anti joins.
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-i11-dispatch",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );

            // Forward Left join: valid evaluation_time, expired dispatch_time -> Rejected(DispatchRejected), 0 executions!
            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };
            let left_base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i11-left-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("left baseline");

            let expired_dispatch_left_policy = JoinBranchPolicyInputs {
                dispatch_time: ts("2027-01-01T00:00:00Z"),
                ..left_policy
            };
            let left_rejected = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: expired_dispatch_left_policy,
                    baseline_receipt: &left_base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i11-left-expired-dispatch"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    left_rejected,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::DispatchRejected(_),
                        ..
                    }
                ),
                "forward pre-scan dispatch rejection must map to Rejected(DispatchRejected), got {left_rejected:?}"
            );
            assert_eq!(left_rejected.counts().branch_join_executions, 0);
            assert_eq!(left_rejected.counts().branch_left_exec_scans, 0);
            assert_eq!(left_rejected.counts().branch_right_exec_scans, 0);

            // Reverse Anti join: valid evaluation_time, expired dispatch_time -> Rejected(DispatchRejected), 0 executions!
            let anti_ir = reverse_anti_nonbuyers_ir(&catalog_pair);
            let anti_policy = JoinBranchPolicyInputs {
                ir: &anti_ir,
                ..left_policy
            };
            let anti_base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &cust_schema,
                    right_schema: &ord_schema,
                    policy: anti_policy,
                    desired_mode: JoinMatchCoverageMode::FullRightRelation,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i11-anti-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("anti baseline");
            let expired_dispatch_anti_policy = JoinBranchPolicyInputs {
                dispatch_time: ts("2027-01-01T00:00:00Z"),
                ..anti_policy
            };
            let anti_rejected = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &cust_schema,
                        right_schema: &ord_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: expired_dispatch_anti_policy,
                    baseline_receipt: &anti_base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::FullRightRelation,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i11-anti-expired-dispatch"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    anti_rejected,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::DispatchRejected(_),
                        ..
                    }
                ),
                "anti pre-scan dispatch rejection must map to Rejected(DispatchRejected), got {anti_rejected:?}"
            );
            assert_eq!(anti_rejected.counts().branch_join_executions, 0);
            assert_eq!(anti_rejected.counts().branch_left_exec_scans, 0);
            assert_eq!(anti_rejected.counts().branch_right_exec_scans, 0);
        }

        #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
        fn mint_v07_source_rehearsal_token(
            mounted: &MountedCut,
            overlay: &AssertionOverlay,
            order_hist: &SourceHistoryInventory,
            base_catalog_digest: &str,
            evidence_catalog_digest: &str,
            numeric_profile_id: &str,
            resolver_version: &str,
            trust_snapshot: &TrustSnapshot,
            trust_digest: &str,
            ev_verifier: &OfflineTrustVerifier,
        ) -> OperationAdmissionToken {
            let scope_binding =
                ScopeBinding::new(AUDIENCE, &mounted.authorization_scope).expect("scope binding");
            let num_profile = match numeric_profile_id {
                EXACT_PROFILE_ID => NumericProfile::ExactV1,
                KEN_BINARY64_PROFILE_ID => NumericProfile::Binary64FiniteV1,
                other => panic!("unexpected numeric profile {other}"),
            };
            let num_digest = profile_digest_hex(num_profile).expect("numeric profile digest");
            let subject = EvidenceSubject {
                provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: mounted.namespace.clone(),
                native_cut_digest: mounted.cut_id.clone(),
                resolver_version: resolver_version.to_owned(),
                catalog_digest: base_catalog_digest.to_owned(),
                evidence_catalog_digest: Some(evidence_catalog_digest.to_owned()),
                numeric_profile_id: numeric_profile_id.to_owned(),
                numeric_profile_digest: num_digest,
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                scope_digest: scope_binding.scope_digest().to_owned(),
            };
            let overlay_digest = compute_assertion_overlay_digest(overlay).expect("overlay digest");

            let mut seg_store = CutBoundSegmentStore::new(
                PARLEY_PROVIDER_KIND,
                &mounted.namespace,
                &mounted.cut_id,
            )
            .expect("cut store");
            let sample_rows = vec![SegmentRow {
                values: BTreeMap::from([
                    ("id".to_owned(), CanonicalValue::String("1".to_owned())),
                    ("buyer".to_owned(), CanonicalValue::String("A".to_owned())),
                    (
                        "cents".to_owned(),
                        CanonicalValue::ExactInt(ken_canon::ExactInt::parse("100").expect("100")),
                    ),
                ]),
            }];
            let (silver_digest, silver_len) = seg_store
                .register_segment_rows("seg-order-silver", sample_rows.clone())
                .expect("register silver");
            let bronze_digest = order_hist
                .canonical_digest_hex()
                .expect("order history digest");
            seg_store
                .register_verified_segment("seg-order-bronze", &bronze_digest, sample_rows)
                .expect("register bronze");

            let unrestricted = PopulationDomain {
                equalities: Vec::new(),
                key_sets: Vec::new(),
                intervals: Vec::new(),
                null_constraints: Vec::new(),
                temporal_role: None,
                unrestricted: true,
            };
            let make_claim = |wid: &str, layer: Layer, kind: CompletenessKind, digest: &str| {
                let mut w = CoverageWitness {
                    format: COVERAGE_WITNESS_DOMAIN.to_owned(),
                    witness_id: wid.to_owned(),
                    subject: subject.clone(),
                    layer,
                    relation: "Order".to_owned(),
                    claim_kind: kind,
                    domain: unrestricted.clone(),
                    check_result: WitnessCheckResult::Verified,
                    covered_content_digests: vec![digest.to_owned()],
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
                    signatures: vec![],
                    metadata: None,
                };
                let wd = witness_digest_hex(&w).expect("witness digest");
                w.witness_digest = Some(wd.clone());
                let att = OfflineTrustVerifier::sign_attestation(
                    &w,
                    trust_digest,
                    AUDIENCE,
                    KEY_ID,
                    KEN_HMAC_SHA256_ALG,
                    SECRET_HEX,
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
            let (silver_wd, silver_claim) = make_claim(
                "w-i12-silver",
                Layer::Silver,
                CompletenessKind::CompleteRelation,
                &silver_digest,
            );
            let (bronze_wd, bronze_claim) = make_claim(
                "w-i12-bronze",
                Layer::Bronze,
                CompletenessKind::ResolutionHistory,
                &bronze_digest,
            );
            let ord_fields = vec![
                TypedFieldRef {
                    field_id: "id".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: Some("dimension".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "buyer".to_owned(),
                    semantic_type: SemanticType::String,
                    unit: Some("dimension".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                    unit: Some("cents".to_owned()),
                    currency: Some("USD".to_owned()),
                    temporal_role: None,
                },
            ];
            let make_seg = |id: &str, layer: Layer, kind: CompletenessKind, d: String, len: u64| {
                SegmentDescriptor {
                    segment_id: id.to_owned(),
                    layer,
                    relation: "Order".to_owned(),
                    grain: vec!["id".to_owned()],
                    fields: ord_fields.clone(),
                    domain: unrestricted.clone(),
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
                        "seg-order-bronze",
                        Layer::Bronze,
                        CompletenessKind::ResolutionHistory,
                        bronze_digest,
                        silver_len,
                    ),
                    make_seg(
                        "seg-order-silver",
                        Layer::Silver,
                        CompletenessKind::CompleteRelation,
                        silver_digest,
                        silver_len,
                    ),
                ],
                coverage_claims: vec![
                    CoverageClaim {
                        claim_id: "claim:bronze".to_owned(),
                        segment_id: "seg-order-bronze".to_owned(),
                        witness_digest: Some(bronze_wd),
                        establishment_kind: EstablishmentKind::Attested,
                    },
                    CoverageClaim {
                        claim_id: "claim:silver".to_owned(),
                        segment_id: "seg-order-silver".to_owned(),
                        witness_digest: Some(silver_wd),
                        establishment_kind: EstablishmentKind::Attested,
                    },
                ],
                issuer_id: ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                manifest_digest: None,
                signatures: vec![],
                metadata: None,
            };
            cov_manifest.manifest_digest = Some(manifest_digest_hex(&cov_manifest).expect("md"));
            let claim_inputs = BTreeMap::from([
                ("claim:bronze".to_owned(), bronze_claim),
                ("claim:silver".to_owned(), silver_claim),
            ]);
            let v1_ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                root: QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "Order".to_owned(),
                        schema_digest: None,
                    },
                },
                parameters: BTreeMap::new(),
                numeric_profile: numeric_profile_id.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            };
            let catalog = BTreeMap::from([(
                "Order".to_owned(),
                RelationMeta {
                    name: "Order".to_owned(),
                    grain: vec!["id".to_owned()],
                    fields: BTreeMap::from([
                        (
                            "id".to_owned(),
                            FieldMeta {
                                field_id: "id".to_owned(),
                                quantity_kind: "OrderId".to_owned(),
                                unit: "dimension".to_owned(),
                                currency: None,
                                temporal_role: None,
                                law: MeasureLaw::NonAdditive,
                                additive_across: BTreeSet::new(),
                            },
                        ),
                        (
                            "buyer".to_owned(),
                            FieldMeta {
                                field_id: "buyer".to_owned(),
                                quantity_kind: "CustomerId".to_owned(),
                                unit: "dimension".to_owned(),
                                currency: None,
                                temporal_role: None,
                                law: MeasureLaw::NonAdditive,
                                additive_across: BTreeSet::new(),
                            },
                        ),
                        (
                            "cents".to_owned(),
                            FieldMeta {
                                field_id: "cents".to_owned(),
                                quantity_kind: "Money".to_owned(),
                                unit: "cents".to_owned(),
                                currency: Some("USD".to_owned()),
                                temporal_role: None,
                                law: MeasureLaw::Sum,
                                additive_across: BTreeSet::from(["id".to_owned()]),
                            },
                        ),
                    ]),
                },
            )]);
            let pinned_pair = PinnedCatalogPair::new(base_catalog_digest, evidence_catalog_digest)
                .expect("pinned catalog pair");
            let auth = CheckedAuthorization {
                audience: AUDIENCE.to_owned(),
                grant: AudienceGrant::Entitled,
                population_scope: mounted.authorization_scope.clone(),
                authorized_relations: BTreeSet::from(["Order".to_owned()]),
                permitted_observations: BTreeSet::from([
                    ObservationKind::Values,
                    ObservationKind::RowMultiplicity,
                    ObservationKind::RowOrder,
                    ObservationKind::Lineage,
                    ObservationKind::ResolutionHistory,
                ]),
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
            };
            let solver_config = CoverageSolverConfig {
                admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
                trust_profile_digest: trust_digest.to_owned(),
                proof_budget: ProofBudget::DEFAULT,
                evidence_limits: EvidenceLimits::DEFAULT,
            };
            let competing: Vec<String> = order_hist
                .entries
                .iter()
                .map(|e| e.fact_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let variant = OperationFootprintVariant::SourceRehearsal {
                spec: SourceRehearsalSpec {
                    baseline_subject: subject,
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
                    competing_fact_ids: competing,
                },
            };
            let field_types = BTreeMap::new();
            let disjoint = BTreeSet::new();
            let req = OperationAdmissionRequest {
                ir: &v1_ir,
                variant: &variant,
                catalog: &catalog,
                catalog_pair: &pinned_pair,
                field_types: &field_types,
                evidence: OperationEvidenceBundle::SingleSubject {
                    manifest: &cov_manifest,
                    claim_inputs: &claim_inputs,
                    content_adapter: &seg_store,
                    source_history: Some(order_hist),
                },
                trust_snapshot,
                authorization: &auth,
                evaluation_time: ts(EVAL_TIME),
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &disjoint,
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &solver_config,
            };
            match admit_operation(&req, ev_verifier) {
                OperationAdmissionOutcome::Admitted(tok) => *tok,
                other => panic!("expected SourceRehearsal token admission, got {other:?}"),
            }
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn optional_admission_token_binds_policy_headers_before_scanning() {
            // I-12: When ParleyJoinBranchRequest carries Some(admission_token), prepare_branch_bindings
            // must bind base_catalog_digest, evidence_catalog_digest, numeric_profile, and resolver_version
            // BEFORE any history scan (failing closed with Rejected and zero scans on any mismatch).
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-i12-token",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();

            // Build trust snapshot permitting both Silver + Bronze and ResolutionHistory for F08 token.
            let mut ev_verifier = OfflineTrustVerifier::new();
            let key_digest = ev_verifier
                .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
                .expect("register trust key");
            let mut match_verifier = OfflineJoinWitnessVerifier::new();
            match_verifier
                .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
                .expect("register match key");
            let mut trust_snapshot = TrustSnapshot {
                format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
                snapshot_id: "trust-v07-i12".to_owned(),
                valid_from: VALID_FROM.to_owned(),
                valid_until: VALID_UNTIL.to_owned(),
                freshness_policy: FreshnessPolicy::OfflinePinned,
                require_pinned_snapshot_digest: true,
                require_witness_expiry: true,
                authorities: vec![TrustedAuthority {
                    issuer_id: ISSUER_ID.to_owned(),
                    scope: AuthorityScope {
                        allowed_authority_kinds: vec![
                            AuthorityKind::Attested,
                            AuthorityKind::Reconstructed,
                        ],
                        allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
                        allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                        allowed_namespaces: vec![ds.namespace.clone()],
                        allowed_audiences: vec![AUDIENCE.to_owned()],
                        allowed_layers: vec![Layer::Silver, Layer::Bronze],
                        allowed_relations: vec!["Customer".to_owned(), "Order".to_owned()],
                        allowed_claim_kinds: vec![
                            CompletenessKind::CompleteRelation,
                            CompletenessKind::CompleteKeySet,
                            CompletenessKind::EmptyCompleteRange,
                            CompletenessKind::ResolutionHistory,
                        ],
                        allowed_scope_digests: Vec::new(),
                    },
                    pinned_keys: vec![TrustedKey {
                        key_id: KEY_ID.to_owned(),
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
            let trust_digest =
                trust_snapshot_digest_hex(&trust_snapshot).expect("trust snapshot digest");
            trust_snapshot.snapshot_digest = Some(trust_digest.clone());
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();

            // Bind overlay scope_digest to ScopeBinding(AUDIENCE, authorization_scope) so F08 token matches!
            let scope_binding =
                ScopeBinding::new(AUDIENCE, &mounted.authorization_scope).expect("scope binding");
            let overlay = AssertionOverlay::new(
                &ds.scenario_id,
                OverlayBinding {
                    provider: fixture.provider.clone(),
                    namespace: mounted.namespace.clone(),
                    relation: ds.target_relation.clone(),
                    base_cut_digest: mounted.cut_id.clone(),
                    scope_digest: scope_binding.scope_digest().to_owned(),
                },
                ds.targets
                    .iter()
                    .map(|t| {
                        AssertionOverlayTarget::new(&t.fact_id, &t.run, t.seq).expect("target")
                    })
                    .collect(),
            )
            .expect("valid bound overlay");

            let order_hist = build_source_history_inventory_from_cut(
                &mounted.fs,
                &mounted.root,
                &mounted.inventory,
                &mounted.manifest,
                "Order",
            )
            .expect("Order history");

            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };
            let base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i12-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline");

            // 1. Valid bound Some(token) executes cleanly!
            let valid_token = mint_v07_source_rehearsal_token(
                &mounted,
                &overlay,
                &order_hist,
                catalog_pair.base_digest(),
                catalog_pair.companion_digest(),
                EXACT_PROFILE_ID,
                RESOLVER_VERSION,
                &trust_snapshot,
                &trust_digest,
                &ev_verifier,
            );
            let ok_out = orchestrate_parley_join_branch(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&order_hist),
                        sibling_source_history: None,
                        admission_token: Some(&valid_token),
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("i12-valid-token"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                ok_out.as_executed().is_some(),
                "valid bound admission_token must execute cleanly, got {ok_out:?}"
            );

            // 2. Mismatched tokens MUST fail closed in prepare_branch_bindings with Rejected & ZERO history scans!
            //    Use an empty MemoryFilesystem to prove history is NEVER even touched before rejection.
            let empty_fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
            let wrong_base_cat = "a".repeat(64);
            let wrong_comp_cat = "b".repeat(64);
            let mismatch_cases = [
                (
                    "mismatched base_catalog_digest",
                    mint_v07_source_rehearsal_token(
                        &mounted,
                        &overlay,
                        &order_hist,
                        &wrong_base_cat,
                        catalog_pair.companion_digest(),
                        EXACT_PROFILE_ID,
                        RESOLVER_VERSION,
                        &trust_snapshot,
                        &trust_digest,
                        &ev_verifier,
                    ),
                    "admissionToken.catalogDigest",
                ),
                (
                    "mismatched evidence_catalog_digest",
                    mint_v07_source_rehearsal_token(
                        &mounted,
                        &overlay,
                        &order_hist,
                        catalog_pair.base_digest(),
                        &wrong_comp_cat,
                        EXACT_PROFILE_ID,
                        RESOLVER_VERSION,
                        &trust_snapshot,
                        &trust_digest,
                        &ev_verifier,
                    ),
                    "admissionToken.evidenceCatalogDigest",
                ),
                (
                    "mismatched numeric_profile",
                    mint_v07_source_rehearsal_token(
                        &mounted,
                        &overlay,
                        &order_hist,
                        catalog_pair.base_digest(),
                        catalog_pair.companion_digest(),
                        KEN_BINARY64_PROFILE_ID,
                        RESOLVER_VERSION,
                        &trust_snapshot,
                        &trust_digest,
                        &ev_verifier,
                    ),
                    "admissionToken.numericProfile",
                ),
                (
                    "mismatched resolver_version",
                    mint_v07_source_rehearsal_token(
                        &mounted,
                        &overlay,
                        &order_hist,
                        catalog_pair.base_digest(),
                        catalog_pair.companion_digest(),
                        EXACT_PROFILE_ID,
                        "ken.resolver/v2",
                        &trust_snapshot,
                        &trust_digest,
                        &ev_verifier,
                    ),
                    "admissionToken.resolverVersion",
                ),
            ];

            for (label, bad_token, expected_field) in &mismatch_cases {
                let out = orchestrate_parley_join_branch(
                    &empty_fs,
                    &mounted.root,
                    &ParleyJoinBranchRequest {
                        parley: JoinBranchParleyInputs {
                            inventory: &mounted.inventory,
                            manifest: &mounted.manifest,
                            overlay: &overlay,
                            authorization_scope: &mounted.authorization_scope,
                            left_schema: &ord_schema,
                            right_schema: &cust_schema,
                            targeted_source_history: Some(&order_hist),
                            sibling_source_history: None,
                            admission_token: Some(bad_token),
                        },
                        policy: left_policy,
                        baseline_receipt: &base.receipt,
                        coverage_source: JoinBranchCoverageSource::Regenerate {
                            desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                            producer_auth: &producer_auth,
                        },
                        exec_ctx: &exec_ctx,
                        budgets: JoinBranchBudgets::DEFAULT,
                        metadata: default_metadata("i12-mismatch"),
                    },
                    &ev_verifier,
                    &match_verifier,
                );
                assert!(
                    matches!(
                        &out,
                        JoinBranchOutcome::Rejected {
                            reason: JoinBranchRefusalReason::ScopeBindingMismatch { field, .. },
                            ..
                        } if *field == *expected_field
                    ),
                    "{label}: expected Rejected(ScopeBindingMismatch({expected_field})) before scanning, got {out:?}"
                );
                assert_eq!(out.counts().evidence_left_scans, 0);
                assert_eq!(out.counts().evidence_right_scans, 0);
                assert_eq!(out.counts().branch_join_executions, 0);
            }
        }

        struct CancellingFilesystem<'a> {
            inner: &'a MemoryFilesystem,
            read_calls: Cell<u64>,
            metadata_calls: Cell<u64>,
            paths_read: RefCell<BTreeSet<String>>,
            cancel_on_read_call: Option<(u64, Arc<AtomicBool>)>,
        }

        impl<'a> CancellingFilesystem<'a> {
            fn new(inner: &'a MemoryFilesystem) -> Self {
                Self {
                    inner,
                    read_calls: Cell::new(0),
                    metadata_calls: Cell::new(0),
                    paths_read: RefCell::new(BTreeSet::new()),
                    cancel_on_read_call: None,
                }
            }

            fn with_cancel_on_read_call(
                inner: &'a MemoryFilesystem,
                trigger_call: u64,
                flag: Arc<AtomicBool>,
            ) -> Self {
                Self {
                    inner,
                    read_calls: Cell::new(0),
                    metadata_calls: Cell::new(0),
                    paths_read: RefCell::new(BTreeSet::new()),
                    cancel_on_read_call: Some((trigger_call, flag)),
                }
            }

            fn read_calls(&self) -> u64 {
                self.read_calls.get()
            }

            fn metadata_calls(&self) -> u64 {
                self.metadata_calls.get()
            }

            fn paths_read(&self) -> BTreeSet<String> {
                self.paths_read.borrow().clone()
            }
        }

        impl Filesystem for CancellingFilesystem<'_> {
            fn read(&self, path: &str) -> Result<Vec<u8>, FsError> {
                let next_call = self.read_calls.get() + 1;
                self.read_calls.set(next_call);
                self.paths_read.borrow_mut().insert(path.to_owned());
                if let Some((trigger, ref flag)) = self.cancel_on_read_call
                    && next_call == trigger
                {
                    flag.store(true, AtomicOrdering::SeqCst);
                }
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
                self.inner.read_at(path, window)
            }

            fn metadata(&self, path: &str) -> Result<Metadata, FsError> {
                self.metadata_calls.set(self.metadata_calls.get() + 1);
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

        #[test]
        #[allow(clippy::too_many_lines)]
        fn parley_authorization_scope_mismatch_rejected_before_scanning_for_none_and_some_token() {
            // Oracle: IB-3 — request.parley.authorization_scope MUST equal
            // request.policy.checked_authorization.population_scope before any history scan,
            // both when admission_token is None AND when admission_token is Some(...).
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-ib3-auth-scope",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();

            let mut ev_verifier = OfflineTrustVerifier::new();
            let key_digest = ev_verifier
                .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
                .expect("register trust key");
            let mut match_verifier = OfflineJoinWitnessVerifier::new();
            match_verifier
                .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
                .expect("register match key");
            let mut trust_snapshot = TrustSnapshot {
                format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
                snapshot_id: "trust-v07-ib3".to_owned(),
                valid_from: VALID_FROM.to_owned(),
                valid_until: VALID_UNTIL.to_owned(),
                freshness_policy: FreshnessPolicy::OfflinePinned,
                require_pinned_snapshot_digest: true,
                require_witness_expiry: true,
                authorities: vec![TrustedAuthority {
                    issuer_id: ISSUER_ID.to_owned(),
                    scope: AuthorityScope {
                        allowed_authority_kinds: vec![
                            AuthorityKind::Attested,
                            AuthorityKind::Reconstructed,
                        ],
                        allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
                        allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                        allowed_namespaces: vec![ds.namespace.clone()],
                        allowed_audiences: vec![AUDIENCE.to_owned()],
                        allowed_layers: vec![Layer::Silver, Layer::Bronze],
                        allowed_relations: vec!["Customer".to_owned(), "Order".to_owned()],
                        allowed_claim_kinds: vec![
                            CompletenessKind::CompleteRelation,
                            CompletenessKind::CompleteKeySet,
                            CompletenessKind::EmptyCompleteRange,
                            CompletenessKind::ResolutionHistory,
                        ],
                        allowed_scope_digests: Vec::new(),
                    },
                    pinned_keys: vec![TrustedKey {
                        key_id: KEY_ID.to_owned(),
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
            let trust_digest =
                trust_snapshot_digest_hex(&trust_snapshot).expect("trust snapshot digest");
            trust_snapshot.snapshot_digest = Some(trust_digest.clone());
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };
            let base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib3-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline");

            let foreign_scope = "storeB;relations=Customer,Order;layer=silver";
            assert_ne!(foreign_scope, mounted.authorization_scope);

            // Case (a): admission_token == None with foreign-tenant overlay + foreign authorization_scope.
            let foreign_scope_digest =
                compute_inventory_scope_digest(&mounted.inventory.digest, foreign_scope)
                    .expect("foreign scope digest");
            let foreign_overlay = AssertionOverlay::new(
                &ds.scenario_id,
                OverlayBinding {
                    provider: fixture.provider.clone(),
                    namespace: mounted.namespace.clone(),
                    relation: ds.target_relation.clone(),
                    base_cut_digest: mounted.cut_id.clone(),
                    scope_digest: foreign_scope_digest,
                },
                ds.targets
                    .iter()
                    .map(|t| {
                        AssertionOverlayTarget::new(&t.fact_id, &t.run, t.seq).expect("target")
                    })
                    .collect(),
            )
            .expect("foreign overlay");

            let spy_none = CancellingFilesystem::new(&mounted.fs);
            let out_none = orchestrate_parley_join_branch(
                &spy_none,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &foreign_overlay,
                        authorization_scope: foreign_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib3-none"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    &out_none,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::ScopeBindingMismatch {
                            field: "authorizationScope",
                            ..
                        },
                        ..
                    }
                ),
                "IB-3 (admission_token: None): foreign authorization_scope must fail closed with ScopeBindingMismatch(\"authorizationScope\"), got {out_none:?}"
            );
            assert_eq!(spy_none.read_calls(), 0, "must perform zero history reads");
            assert_eq!(
                spy_none.metadata_calls(),
                0,
                "must perform zero history metadata checks"
            );
            assert_eq!(out_none.counts().evidence_left_scans, 0);
            assert_eq!(out_none.counts().evidence_right_scans, 0);
            assert_eq!(out_none.counts().branch_join_executions, 0);

            // Case (b): admission_token == Some(&valid_token) with mismatched parley.authorization_scope.
            let scope_binding =
                ScopeBinding::new(AUDIENCE, &mounted.authorization_scope).expect("scope binding");
            let token_overlay = AssertionOverlay::new(
                &ds.scenario_id,
                OverlayBinding {
                    provider: fixture.provider.clone(),
                    namespace: mounted.namespace.clone(),
                    relation: ds.target_relation.clone(),
                    base_cut_digest: mounted.cut_id.clone(),
                    scope_digest: scope_binding.scope_digest().to_owned(),
                },
                ds.targets
                    .iter()
                    .map(|t| {
                        AssertionOverlayTarget::new(&t.fact_id, &t.run, t.seq).expect("target")
                    })
                    .collect(),
            )
            .expect("token overlay");
            let order_hist = build_source_history_inventory_from_cut(
                &mounted.fs,
                &mounted.root,
                &mounted.inventory,
                &mounted.manifest,
                "Order",
            )
            .expect("Order history");
            let valid_token = mint_v07_source_rehearsal_token(
                &mounted,
                &token_overlay,
                &order_hist,
                catalog_pair.base_digest(),
                catalog_pair.companion_digest(),
                EXACT_PROFILE_ID,
                RESOLVER_VERSION,
                &trust_snapshot,
                &trust_digest,
                &ev_verifier,
            );

            let spy_some = CancellingFilesystem::new(&mounted.fs);
            let out_some = orchestrate_parley_join_branch(
                &spy_some,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &token_overlay,
                        authorization_scope: foreign_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: Some(&order_hist),
                        sibling_source_history: None,
                        admission_token: Some(&valid_token),
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &exec_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib3-some"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    &out_some,
                    JoinBranchOutcome::Rejected {
                        reason: JoinBranchRefusalReason::ScopeBindingMismatch {
                            field: "authorizationScope",
                            ..
                        },
                        ..
                    }
                ),
                "IB-3 (admission_token: Some): mismatched authorization_scope must fail closed with ScopeBindingMismatch(\"authorizationScope\"), got {out_some:?}"
            );
            assert_eq!(spy_some.read_calls(), 0, "must perform zero history reads");
            assert_eq!(
                spy_some.metadata_calls(),
                0,
                "must perform zero history metadata checks"
            );
            assert_eq!(out_some.counts().evidence_left_scans, 0);
            assert_eq!(out_some.counts().evidence_right_scans, 0);
            assert_eq!(out_some.counts().branch_join_executions, 0);
        }

        fn reseal_forged_baseline(receipt: &mut ken_exec::JoinReceipt) {
            receipt.coverage.decision_digest = domain_digest_hex(
                JOIN_DECISION_DOMAIN,
                &json!({
                    "queryIrDigest": receipt.query_ir_digest,
                    "status": "established",
                    "leftWitnessDigest": receipt.coverage.left_witness_digest,
                    "matchWitnessDigest": receipt.coverage.match_witness_digest,
                    "demandedKeysDigest": receipt.coverage.demanded_keys_digest,
                    "coverageMode": receipt.coverage.coverage_mode,
                    "trustSnapshotDigest": receipt.coverage.trust_snapshot_digest,
                    "admissionPolicyDigest": receipt.coverage.admission_policy_digest,
                }),
            )
            .expect("recompute decision digest");
            receipt.lineage_digest = canonical_join_lineage_digest_hex(
                &receipt.row_lineages,
                &receipt.lineage_refs,
                &receipt.match_evidence,
            )
            .expect("recompute lineage digest");
            receipt.receipt_digest =
                compute_join_receipt_digest_hex(receipt).expect("recompute receipt digest");
            verify_join_receipt(receipt)
                .expect("forged baseline receipt must remain self-consistent");
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn forged_baseline_receipt_demand_and_multiplicities_rejected_before_branch_execution() {
            // Oracle: IB-4 — verified baseline Silver rows MUST be cross-checked against
            // baseline_receipt coverage (demandedKeysDigest, leftFilteredRowCount) and
            // match_evidence (keyMultiplicities, rightTotalRowCount for FullRightRelation)
            // before branch evidence/execution, in BOTH KeyScopedMultiplicities and
            // FullRightRelation modes.
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            let mounted = mount_cut(
                "/j07-ib4-forged-baseline",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let exec_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );
            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };

            let (empty_bag_digest, _) =
                canonical_segment_rows_digest_hex(&[]).expect("empty bag digest");
            let key_a =
                JoinKeyTuple::new(vec![JoinKeyScalar::String("A".to_owned())]).expect("key A");
            let key_b =
                JoinKeyTuple::new(vec![JoinKeyScalar::String("B".to_owned())]).expect("key B");

            for (mode_label, desired_mode) in [
                (
                    "KeyScopedMultiplicities",
                    JoinMatchCoverageMode::KeyScopedMultiplicities,
                ),
                (
                    "FullRightRelation",
                    JoinMatchCoverageMode::FullRightRelation,
                ),
            ] {
                let base = execute_parley_join_baseline(
                    &mounted.fs,
                    &mounted.root,
                    &ParleyJoinBaselineRequest {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        policy: left_policy,
                        desired_mode,
                        producer_auth: &producer_auth,
                        exec_ctx: &exec_ctx,
                        budgets: JoinBranchBudgets::DEFAULT,
                        metadata: default_metadata(mode_label),
                    },
                    &ev_verifier,
                    &match_verifier,
                )
                .expect("baseline");

                // 1. Tampered left_filtered_row_count (keep left_input_content_digest intact).
                let mut forged_left_count = base.receipt.clone();
                forged_left_count.coverage.left_filtered_row_count += 1;
                reseal_forged_baseline(&mut forged_left_count);

                // 2. Tampered demanded_keys_digest + extra key in key_multiplicities.
                let mut forged_demanded_keys = base.receipt.clone();
                forged_demanded_keys
                    .match_evidence
                    .key_multiplicities
                    .push(JoinKeyMultiplicity {
                        key: key_b.clone(),
                        right_match_count: 0,
                        right_bag_digest: empty_bag_digest.clone(),
                    });
                forged_demanded_keys.coverage.demanded_keys_digest = compute_demanded_keys_digest(
                    "Order",
                    "Customer",
                    &forged_demanded_keys.coverage.key_domains,
                    &forged_demanded_keys.coverage.left_predicates_digest,
                    &[key_a.clone(), key_b.clone()],
                )
                .expect("forged demanded keys digest");
                reseal_forged_baseline(&mut forged_demanded_keys);

                // 3. Tampered key_multiplicities right_bag_digest while keeping demanded_keys_digest
                //    and left_filtered_row_count and left_input_content_digest identical.
                let mut forged_mult_digest = base.receipt.clone();
                forged_mult_digest.match_evidence.key_multiplicities[0].right_bag_digest =
                    "d".repeat(64);
                reseal_forged_baseline(&mut forged_mult_digest);

                let mut forged_cases: Vec<(&str, ken_exec::JoinReceipt)> = vec![
                    ("tampered left_filtered_row_count", forged_left_count),
                    ("tampered demanded_keys_digest", forged_demanded_keys),
                    ("tampered key_multiplicities", forged_mult_digest),
                ];

                // 4. In FullRightRelation mode, also test tampered right_total_row_count
                //    while keeping right_full_content_digest and key_multiplicities intact.
                if desired_mode == JoinMatchCoverageMode::FullRightRelation {
                    let mut forged_right_total = base.receipt.clone();
                    forged_right_total.match_evidence.right_total_row_count = Some(99);
                    reseal_forged_baseline(&mut forged_right_total);
                    forged_cases.push(("tampered right_total_row_count", forged_right_total));
                }

                for (case_label, forged_receipt) in &forged_cases {
                    let out = orchestrate_parley_join_branch(
                        &mounted.fs,
                        &mounted.root,
                        &ParleyJoinBranchRequest {
                            parley: JoinBranchParleyInputs {
                                inventory: &mounted.inventory,
                                manifest: &mounted.manifest,
                                overlay: &overlay,
                                authorization_scope: &mounted.authorization_scope,
                                left_schema: &ord_schema,
                                right_schema: &cust_schema,
                                targeted_source_history: None,
                                sibling_source_history: None,
                                admission_token: None,
                            },
                            policy: left_policy,
                            baseline_receipt: forged_receipt,
                            coverage_source: JoinBranchCoverageSource::Regenerate {
                                desired_mode,
                                producer_auth: &producer_auth,
                            },
                            exec_ctx: &exec_ctx,
                            budgets: JoinBranchBudgets::DEFAULT,
                            metadata: default_metadata(case_label),
                        },
                        &ev_verifier,
                        &match_verifier,
                    );
                    assert!(
                        matches!(
                            &out,
                            JoinBranchOutcome::Rejected {
                                reason: JoinBranchRefusalReason::InvalidBaselineReceipt { .. },
                                ..
                            }
                        ),
                        "IB-4 ({mode_label} / {case_label}): forged baseline receipt must fail closed with InvalidBaselineReceipt, got {out:?}"
                    );
                    assert_eq!(out.counts().evidence_left_scans, 0);
                    assert_eq!(out.counts().evidence_right_scans, 0);
                    assert_eq!(out.counts().branch_join_executions, 0);
                }
            }
        }

        #[test]
        #[allow(clippy::too_many_lines)]
        fn targeted_and_sibling_history_scans_honor_mid_scan_cancellation() {
            // Oracle: IB-6 (RFC 11 §J08, RFC 13 §3) — cancelling exec_ctx on the first
            // targeted history file read MUST abort immediately with Failed(Cancelled)
            // without reading remaining files; cancelling on the first sibling history
            // file read MUST likewise abort immediately without reading remaining files.
            let fixture = load_fixture();
            let ds = &fixture.datasets.earlier_buyer;
            assert!(
                ds.files.len() >= 3,
                "fixture must span multiple history files"
            );
            let mounted = mount_cut(
                "/j07-ib6-cancel",
                &fixture.authority_id,
                &ds.namespace,
                &ds.authorization_scope,
                &ds.files,
            );
            let catalog_pair = load_catalog_pair();
            let (trust_snapshot, trust_digest, ev_verifier, match_verifier) =
                build_trust_and_verifiers(&ds.namespace);
            let producer_auth = build_producer_auth(&trust_digest);
            let join_auth = build_join_auth();
            let checked_auth = build_checked_auth(
                &ds.authorization_scope,
                DiagnosticDisclosurePolicy::FullInternal,
            );
            let base_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let cust_schema = customer_schema();
            let ord_schema = order_schema();
            let overlay = build_overlay(
                &mounted,
                &fixture.provider,
                &ds.scenario_id,
                &ds.target_relation,
                &ds.targets,
            );
            let left_ir = forward_left_sum_cents_ir(&catalog_pair);
            let left_policy = JoinBranchPolicyInputs {
                ir: &left_ir,
                catalog_pair: &catalog_pair,
                join_authorization: &join_auth,
                checked_authorization: &checked_auth,
                trust_snapshot: &trust_snapshot,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                cut_timestamp: ts(CUT_TIME),
                resolver_version: RESOLVER_VERSION,
                evaluation_time: ts(EVAL_TIME),
                dispatch_time: ts(DISPATCH_TIME),
                live_revocation_verified: false,
            };
            let base = execute_parley_join_baseline(
                &mounted.fs,
                &mounted.root,
                &ParleyJoinBaselineRequest {
                    inventory: &mounted.inventory,
                    manifest: &mounted.manifest,
                    left_schema: &ord_schema,
                    right_schema: &cust_schema,
                    policy: left_policy,
                    desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                    producer_auth: &producer_auth,
                    exec_ctx: &base_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib6-base"),
                },
                &ev_verifier,
                &match_verifier,
            )
            .expect("baseline");

            // Case (a): Cancel on read call #1 (during targeted history scan).
            let targeted_cancel_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let targeted_spy = CancellingFilesystem::with_cancel_on_read_call(
                &mounted.fs,
                1,
                Arc::clone(&targeted_cancel_ctx.cancelled),
            );
            let out_targeted = orchestrate_parley_join_branch(
                &targeted_spy,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &targeted_cancel_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib6-targeted"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    out_targeted,
                    JoinBranchOutcome::Failed {
                        error: JoinBranchExecError::Cancelled,
                        ..
                    }
                ),
                "IB-6 (targeted): mid-scan cancellation must return Failed(Cancelled), got {out_targeted:?}"
            );
            assert_eq!(
                targeted_spy.paths_read().len(),
                1,
                "IB-6 (targeted): remaining history files must NEVER be read after cancellation; read {:?}",
                targeted_spy.paths_read()
            );
            assert_eq!(targeted_spy.read_calls(), 1);
            assert_eq!(out_targeted.counts().branch_join_executions, 0);

            // Case (b): Cancel on the first sibling history file read (read call #4, right after
            // targeted resolution finishes its 3 files).
            let sibling_cancel_ctx = ExecContext::with_scopes(["Customer", "Order"]);
            let sibling_trigger = u64::try_from(ds.files.len()).expect("len") + 1;
            let sibling_spy = CancellingFilesystem::with_cancel_on_read_call(
                &mounted.fs,
                sibling_trigger,
                Arc::clone(&sibling_cancel_ctx.cancelled),
            );
            let out_sibling = orchestrate_parley_join_branch(
                &sibling_spy,
                &mounted.root,
                &ParleyJoinBranchRequest {
                    parley: JoinBranchParleyInputs {
                        inventory: &mounted.inventory,
                        manifest: &mounted.manifest,
                        overlay: &overlay,
                        authorization_scope: &mounted.authorization_scope,
                        left_schema: &ord_schema,
                        right_schema: &cust_schema,
                        targeted_source_history: None,
                        sibling_source_history: None,
                        admission_token: None,
                    },
                    policy: left_policy,
                    baseline_receipt: &base.receipt,
                    coverage_source: JoinBranchCoverageSource::Regenerate {
                        desired_mode: JoinMatchCoverageMode::KeyScopedMultiplicities,
                        producer_auth: &producer_auth,
                    },
                    exec_ctx: &sibling_cancel_ctx,
                    budgets: JoinBranchBudgets::DEFAULT,
                    metadata: default_metadata("ib6-sibling"),
                },
                &ev_verifier,
                &match_verifier,
            );
            assert!(
                matches!(
                    out_sibling,
                    JoinBranchOutcome::Failed {
                        error: JoinBranchExecError::Cancelled,
                        ..
                    }
                ),
                "IB-6 (sibling): mid-scan cancellation must return Failed(Cancelled), got {out_sibling:?}"
            );
            assert_eq!(
                sibling_spy.read_calls(),
                sibling_trigger,
                "IB-6 (sibling): remaining sibling history files must NEVER be read after cancellation"
            );
            assert_eq!(out_sibling.counts().branch_join_executions, 0);
        }
    }
}
