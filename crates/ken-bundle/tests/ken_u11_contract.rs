//! Contract tests for `U11` — Prove concurrent publishers cannot both release
//! conflicting totals (`RFC 12` §4–§6, `DC06`, `flyingrobots/ken#116`).
//!
//! Structured into `ken_u11_contract::golden` and `ken_u11_contract::boundary` so:
//! - `cargo test -p ken-bundle --test ken_u11_contract`
//! - `cargo test -p ken-bundle --test ken_u11_contract ken_u11_contract::golden`
//! - `cargo test -p ken-bundle --test ken_u11_contract ken_u11_contract::boundary`
//!
//! execute the exact acceptance probes for `flyingrobots/ken#116`.
//!
//! Uses synthetic records, independent `PublisherStore` connections per writer,
//! shared start barriers (both in-process `std::sync::Barrier` and cross-process
//! readiness barriers), and separate counting `InstrumentedSink`s per audience.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_u11_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io::{ErrorKind, Read};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Barrier, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use ken_bundle::publisher::{
        AnalysisLimits, AudienceRecord, BranchValueBasis, CandidateCellComponent,
        CandidateCellRole, CandidateQuerySpec, CatalogPairBinding, CellResolutionRequest,
        CheckedCellContributions, CommitCandidateInput, CommitConflictPolicy, CommitOutcome,
        ContributionBounds, ContributionRecord, DeliveryError, DeliveryHandoffOutcome,
        DeliveryIntentState, DisclosureClassifier, DisclosureContext, EffectiveInterval,
        ExactContributionBounds, ExpectedDeliverySubject, FieldClassification, GrantEffect,
        HandoffRequest, HistoryAvailability, HistoryQueryRequest, HistoryResolutionOutcome,
        HistoryWatermarkCheck, InstrumentedSink, OverlapEdge, OverlapIndex, OverlapIndexSpec,
        OverlapResolution, PreaggregationMode, ProtectionUnitSpec, PublicReleaseStatus,
        PublisherDeliveryWorker, PublisherStore, QueryAccessState, RELEASE_BLOCKED_CODE,
        ReleaseAuthRequest, ReleaseAuthorizer, ReleaseCoverageBinding, ReleaseGrant, ReleaseMode,
        ReleasePolicy, ReleasePolicySpec, ReleaseVerdict, RendererApproval,
        RestrictedAggregateRules, RestrictedCompositionInput, SeparationEvidence,
        SessionExportState, SnapshotConflictReason, SourceFanout, StagedCandidateInput,
        StagedCarrierKind, StagedPublicationCandidate, StagingLimits, StagingOutcome,
        StagingRequest, StagingTarget, StoreInitConfig, StoreLimits, TrustedPolicyRegistry,
        UnitKeyValue, UnitMapping, UnitResolutionOutcome, resolve_cell_contributions,
        resolve_history_snapshot, stage_publication,
    };
    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, PortableBundleV2,
        export_bundle_v2,
    };
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, ProjectedField, QueryIr,
        QueryNode, RelationRef, SemanticType,
    };
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};

    const ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
    const EVAL_EPOCH_SECS: i64 = 1_775_000_000;
    const INTERVAL_START: i64 = 1_770_000_000;
    const INTERVAL_END: i64 = 1_790_000_000;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    pub(super) struct TempStoreDir {
        path: PathBuf,
    }

    impl TempStoreDir {
        pub(super) fn new(label: &str) -> Self {
            let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("ken-u11-{label}-{pid}-{seq}"));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            Self { path }
        }

        pub(super) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempStoreDir {
        fn drop(&mut self) {
            if self.path.exists() {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }

    pub(super) fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct UnitPairFixture {
        pub(super) unit: String,
        pub(super) contribution: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct CandidateFixture {
        pub(super) cell_id: String,
        pub(super) expected_sum: String,
        pub(super) unit_indices: Vec<usize>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct WorkedTraceFixture {
        pub(super) cut_digest: String,
        pub(super) measure_name: String,
        pub(super) time_basis: String,
        pub(super) unit_domain: String,
        pub(super) unit_key_fields: Vec<String>,
        pub(super) min_distinct_units: u64,
        pub(super) min_minor_units: String,
        pub(super) max_minor_units: String,
        pub(super) units: Vec<UnitPairFixture>,
        pub(super) candidates: BTreeMap<String, CandidateFixture>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[expect(
        clippy::struct_field_names,
        reason = "field names match camelCase keys in fixtures/publisher/dc06_concurrent_release_cases.json"
    )]
    pub(super) struct DomainsFixture {
        pub(super) public_domain: String,
        pub(super) partner_a_domain: String,
        pub(super) partner_b_domain: String,
        pub(super) partner_c_domain: String,
        pub(super) disjoint_x_domain: String,
        pub(super) disjoint_y_domain: String,
        pub(super) late_overlap_domain: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct DestinationsFixture {
        pub(super) partner_a: String,
        pub(super) partner_b: String,
        pub(super) partner_c: String,
        pub(super) disjoint_x: String,
        pub(super) disjoint_y: String,
        pub(super) late_overlap: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct SerialScheduleFixture {
        pub(super) name: String,
        pub(super) first_winner: String,
        pub(super) second_loser: String,
        pub(super) expected_final_domain_sequence: u64,
        pub(super) expected_delivery_intent_count: usize,
        pub(super) expected_winner_sink_calls: usize,
        pub(super) expected_loser_sink_calls: usize,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct StressConfigFixture {
        pub(super) seed: u64,
        pub(super) threaded_rounds: usize,
        pub(super) process_rounds: usize,
        pub(super) bounded_timeout_ms: u64,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct Dc06ConcurrentReleaseFixture {
        pub(super) fixture_version: String,
        pub(super) probe: String,
        pub(super) card: String,
        pub(super) worked_trace: WorkedTraceFixture,
        pub(super) domains: DomainsFixture,
        pub(super) destinations: DestinationsFixture,
        pub(super) serial_schedules: Vec<SerialScheduleFixture>,
        pub(super) stress_config: StressConfigFixture,
    }

    pub(super) fn load_u11_fixture() -> Dc06ConcurrentReleaseFixture {
        let path = repo_root().join("fixtures/publisher/dc06_concurrent_release_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc06_concurrent_release_cases.json");
        serde_json::from_str(&raw).expect("parse dc06_concurrent_release_cases.json")
    }

    pub(super) fn load_dc03_catalog_pair() -> CheckedCatalogPair {
        let base =
            fs::read_to_string(repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json"))
                .expect("read dc03 base catalog");
        let comp = fs::read_to_string(
            repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json"),
        )
        .expect("read dc03 companion catalog");
        load_checked_catalog_pair_json(&base, &comp).expect("load checked catalog pair")
    }

    pub(super) fn concurrent_store_limits() -> StoreLimits {
        StoreLimits {
            max_record_bytes: 64 * 1024 * 1024,
            max_blob_bytes: 64 * 1024 * 1024,
            max_lock_wait_attempts: 2_000,
            lock_retry_delay_ms: 5,
        }
    }

    fn default_limits() -> AnalysisLimits {
        AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        }
    }

    fn verified(id: &str) -> SeparationEvidence {
        SeparationEvidence::VerifiedDisjoint {
            attestation_id: format!("att.{id}"),
            attested_by: ISSUER_ID.to_owned(),
        }
    }

    fn make_audience(
        id: &str,
        aliases: &[&str],
        domains: &[&str],
        collusion_groups: &[&str],
    ) -> AudienceRecord {
        AudienceRecord {
            audience_id: id.to_owned(),
            aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
            composition_domains: domains.iter().map(|s| (*s).to_owned()).collect(),
            collusion_groups: collusion_groups.iter().map(|s| (*s).to_owned()).collect(),
            policy_namespaces: BTreeSet::from([format!("ns.{id}")]),
            separation: verified(id),
        }
    }

    pub(super) fn build_policy(
        pair: &CheckedCatalogPair,
        policy_id: &str,
        revision: u64,
        composition_domain: &str,
        audience: &str,
        destination: &str,
    ) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair binding");
        let effective_interval =
            EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
        let bounds = ContributionBounds::new(0, 50).expect("contribution bounds");
        let restricted = RestrictedAggregateRules::new(5, bounds).expect("restricted rules");

        let grant = ReleaseGrant {
            grant_id: format!("grant.restricted.{audience}.{destination}"),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::RestrictedAggregate,
            principals: BTreeSet::from(["analyst.alice".to_owned()]),
            audience: audience.to_owned(),
            purpose: "purpose.partner-aggregate".to_owned(),
            destination: destination.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            allowed_fields: BTreeSet::from(["display_name".to_owned()]),
            allowed_relationships: BTreeSet::new(),
            allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        };

        ReleasePolicy::from_spec(ReleasePolicySpec {
            version: "ken.release-policy/v1".to_owned(),
            policy_id: policy_id.to_owned(),
            revision,
            issuer: ISSUER_ID.to_owned(),
            effective_interval,
            permitted_principals: BTreeSet::from(["analyst.alice".to_owned()]),
            permitted_audiences: BTreeSet::from([audience.to_owned()]),
            permitted_purposes: BTreeSet::from(["purpose.partner-aggregate".to_owned()]),
            permitted_destinations: BTreeSet::from([destination.to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            catalog_pair,
            provider_namespaces: BTreeSet::from(["parley.synthetic".to_owned()]),
            permitted_cut_scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            unit_of_protection: Some("employee_id".to_owned()),
            identity_domains: BTreeSet::from(["domain.employee".to_owned()]),
            exportable_fields: BTreeSet::from(["display_name".to_owned()]),
            exportable_relationships: BTreeSet::new(),
            permitted_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
            permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
            composition_domain: composition_domain.to_owned(),
            restricted_aggregate: Some(restricted),
            protected_facts: BTreeSet::from(["employee_bonus".to_owned()]),
            review_triggers: BTreeSet::new(),
            analysis_limits: default_limits(),
            field_classifications: BTreeMap::from([(
                "display_name".to_owned(),
                FieldClassification::Public,
            )]),
            grants: vec![grant],
        })
        .expect("valid release policy")
    }

    pub(super) fn public_projection_query(dataset_id: &str) -> CandidateQuerySpec {
        CandidateQuerySpec {
            dataset_id: dataset_id.to_owned(),
            query: QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: "bunny.exact/v1".to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "ClinicRoster".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    fields: vec![ProjectedField {
                        alias: "label".to_owned(),
                        expr: Expr::Field {
                            field_id: "display_name".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        semantic_type: SemanticType::String,
                    }],
                },
            },
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        }
    }

    pub(super) fn build_auth_request(
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        audience: &str,
        destination: &str,
    ) -> ReleaseAuthRequest {
        ReleaseAuthRequest {
            policy_id: policy.policy_id().to_owned(),
            policy_revision: policy.revision(),
            principal: "analyst.alice".to_owned(),
            audience: audience.to_owned(),
            purpose: "purpose.partner-aggregate".to_owned(),
            destination: destination.to_owned(),
            operation: "export_bundle".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair"),
            provider_namespace: "parley.synthetic".to_owned(),
            scope: "ClinicRoster".to_owned(),
            mode: ReleaseMode::RestrictedAggregate,
            requested_fields: BTreeSet::from(["display_name".to_owned()]),
            requested_relationships: BTreeSet::new(),
            requested_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            output_shape: "bundle.portable/v2".to_owned(),
            template: "template.ken-v2/v1".to_owned(),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs: EVAL_EPOCH_SECS,
            query_access: QueryAccessState::Established,
            session_export: SessionExportState::Authorized,
            overlap_resolution: OverlapResolution::Resolved,
            history_availability: HistoryAvailability::Available,
            active_review_triggers: BTreeSet::new(),
        }
    }

    fn build_bundle(tag: &str) -> PortableBundleV2 {
        let entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/public.json".to_owned(),
                bytes: format!("{{\"tag\":\"{tag}\"}}").into_bytes(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.json".to_owned(),
                bytes: b"{\"format\":\"wesley-data-catalog/v2\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.json".to_owned(),
                bytes: b"{\"format\":\"ken.evidence-catalog/v1\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: b"{\"numericProfile\":\"bunny.exact/v1\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: b"{\"executionProfile\":\"ken.exec/v1\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "coverage/manifest.json".to_owned(),
                bytes: b"{\"coverage\":\"established\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/pinned.json".to_owned(),
                bytes: format!("{{\"pinned\":\"{tag}\"}}").into_bytes(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: format!("{{\"summary\":\"{tag}\"}}").into_bytes(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: b"{\"lineage\":[]}".to_vec(),
            },
        ];
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries,
            BundleLimitsV2::default(),
        )
        .expect("export bundle v2")
    }

    pub(super) fn stage_candidate_for_store(
        store: &PublisherStore,
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        history_req: &HistoryQueryRequest,
        query: &CandidateQuerySpec,
        bundle_tag: &str,
    ) -> StagedPublicationCandidate {
        let snap = store.read_snapshot().expect("snapshot for staging");
        let prior_releases =
            match resolve_history_snapshot(snap.overlap_index(), snap.ledger(), history_req)
                .expect("resolve history for staging")
            {
                HistoryResolutionOutcome::Resolved(hist) => hist.prior_release_summaries(),
                HistoryResolutionOutcome::Blocked { reasons, .. } => {
                    panic!("history unexpectedly blocked during staging: {reasons:?}")
                }
            };
        let context = DisclosureContext {
            prior_releases,
            auxiliary_associations: Vec::new(),
            trusted_association_labels: BTreeMap::new(),
        };
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(policy.clone()).expect("register");
        let authorizer = ReleaseAuthorizer::new(reg);
        let disclosure = DisclosureClassifier::new()
            .evaluate(pair, &authorizer, auth_req, query, &context)
            .expect("disclosure eval");
        assert_eq!(disclosure.verdict(), ReleaseVerdict::Allow);

        let bundle = build_bundle(bundle_tag);
        let renderer = RendererApproval {
            template_id: auth_req.template.clone(),
            output_shape: auth_req.output_shape.clone(),
            carrier_kind: StagedCarrierKind::KenBinaryV2,
            approved_shell_version: None,
            approved_wasm_sha256: None,
            approved_script_sha256_integrity: None,
            approved_style_sha256_integrity: None,
            approved_worker_sha256: None,
            allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
            allow_nested_carriers: false,
            allow_external_entries: false,
        };

        let outcome = stage_publication(&StagingRequest {
            policy,
            disclosure_decision: &disclosure,
            staged_projection: None,
            bundle: &bundle,
            renderer: &renderer,
            target: &StagingTarget::KenBinaryV2,
            protected_markers: BTreeSet::new(),
            limits: StagingLimits::default(),
        })
        .expect("stage publication");

        match outcome {
            StagingOutcome::Staged(cand) => *cand,
            StagingOutcome::Blocked {
                verdict,
                deny_reasons,
                review_reasons,
                ..
            } => panic!(
                "staging unexpectedly blocked ({verdict:?}): deny={deny_reasons:?} review={review_reasons:?}"
            ),
        }
    }

    fn build_checked_cell(trace: &WorkedTraceFixture, key: &str) -> CheckedCellContributions {
        let cand = trace.candidates.get(key).expect("candidate in fixture");
        let spec =
            ProtectionUnitSpec::new(trace.unit_domain.clone(), trace.unit_key_fields.clone())
                .expect("unit spec");
        let min_b: i128 = trace.min_minor_units.parse().expect("min bound");
        let max_b: i128 = trace.max_minor_units.parse().expect("max bound");
        let bounds = ExactContributionBounds::new(min_b, max_b).expect("bounds");

        let records: Vec<ContributionRecord> = cand
            .unit_indices
            .iter()
            .enumerate()
            .map(|(i, &idx)| {
                let u = &trace.units[idx];
                let amt: i128 = u.contribution.parse().expect("contribution");
                ContributionRecord {
                    grain_id: format!("{}.g.{i}", cand.cell_id),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        trace.unit_key_fields[0].clone(),
                        Some(UnitKeyValue::String(u.unit.clone())),
                    )])),
                    contribution_minor_units: amt,
                    source_fanout: SourceFanout::None,
                }
            })
            .collect();

        let outcome = resolve_cell_contributions(&CellResolutionRequest {
            cell_id: cand.cell_id.clone(),
            cut_digest: trace.cut_digest.clone(),
            measure_name: trace.measure_name.clone(),
            time_basis: trace.time_basis.clone(),
            unit_spec: spec,
            min_distinct_units: trace.min_distinct_units,
            bounds,
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            limits: default_limits(),
            records,
        })
        .expect("resolve cell contributions");

        match outcome {
            UnitResolutionOutcome::Checked(checked) => {
                let expected_sum: i128 = cand.expected_sum.parse().expect("expected sum");
                assert_eq!(checked.cell_total_minor_units(), expected_sum);
                *checked
            }
            UnitResolutionOutcome::Blocked { reasons, .. } => {
                panic!("cell {key} unexpectedly blocked: {reasons:?}")
            }
        }
    }

    pub(super) fn build_restricted_input(
        trace: &WorkedTraceFixture,
        key: &str,
        value_basis: BranchValueBasis,
    ) -> RestrictedCompositionInput {
        let cell = build_checked_cell(trace, key);
        let spec =
            ProtectionUnitSpec::new(trace.unit_domain.clone(), trace.unit_key_fields.clone())
                .expect("unit spec");
        RestrictedCompositionInput {
            cut_digest: trace.cut_digest.clone(),
            measure_name: trace.measure_name.clone(),
            time_basis: trace.time_basis.clone(),
            unit_spec: spec,
            candidate_cells: vec![CandidateCellComponent::from_checked(
                format!("comp.{key}"),
                CandidateCellRole::Baseline,
                value_basis,
                cell,
            )],
            additional_known_units: Vec::new(),
        }
    }

    fn coverage_established() -> ReleaseCoverageBinding {
        ReleaseCoverageBinding {
            query_access: QueryAccessState::Established,
            coverage_decision_digest: Some("c".repeat(64)),
            footprint_digest: Some("d".repeat(64)),
            operation_kind: Some("aggregate_exact_sum".to_owned()),
        }
    }

    pub(super) fn build_commit_input<'a>(
        request_id: &str,
        artifact_name: &str,
        auth_req: &'a ReleaseAuthRequest,
        pair: &'a CheckedCatalogPair,
        queries: &'a [CandidateQuerySpec],
        empty_labels: &'a BTreeMap<String, String>,
        history_req: &'a HistoryQueryRequest,
        staged: &'a StagedPublicationCandidate,
        restricted: Option<&'a RestrictedCompositionInput>,
        cut_digest: &str,
    ) -> CommitCandidateInput<'a> {
        CommitCandidateInput {
            request_id: request_id.to_owned(),
            package_id: None,
            artifact_name: artifact_name.to_owned(),
            auth_request: auth_req,
            catalog_pair: pair,
            candidate_queries: queries,
            auxiliary_associations: &[],
            trusted_association_labels: empty_labels,
            coverage: coverage_established(),
            source_cut_digests: BTreeSet::from([cut_digest.to_owned()]),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: None,
            history_request: history_req,
            staged_candidate: StagedCandidateInput::Staged(staged),
            restricted_composition: restricted,
            cross_policy_comparison: None,
            non_restricted_witness: None,
            recorded_at_epoch_secs: EVAL_EPOCH_SECS,
        }
    }

    pub(super) fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn xorshift64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum OverlapTopology {
        CollusionGroup,
        DirectedForwarding,
        AliasAndCollusion,
    }

    pub(super) fn build_overlapping_abc_index(
        domains: &DomainsFixture,
        topology: OverlapTopology,
        generation: u64,
    ) -> OverlapIndex {
        match topology {
            OverlapTopology::CollusionGroup => OverlapIndex::from_spec(OverlapIndexSpec {
                generation,
                public_domains: BTreeSet::from([domains.public_domain.clone()]),
                audiences: vec![
                    make_audience(
                        "aud.partner-a",
                        &[],
                        &[&domains.partner_a_domain],
                        &["grp.partners"],
                    ),
                    make_audience(
                        "aud.partner-b",
                        &[],
                        &[&domains.partner_b_domain],
                        &["grp.partners"],
                    ),
                    make_audience(
                        "aud.partner-c",
                        &[],
                        &[&domains.partner_c_domain],
                        &["grp.partners"],
                    ),
                ],
                edges: vec![],
            })
            .expect("collusion overlap index"),
            OverlapTopology::DirectedForwarding => OverlapIndex::from_spec(OverlapIndexSpec {
                generation,
                public_domains: BTreeSet::from([domains.public_domain.clone()]),
                audiences: vec![
                    make_audience("aud.partner-a", &[], &[&domains.partner_a_domain], &[]),
                    make_audience("aud.partner-b", &[], &[&domains.partner_b_domain], &[]),
                    make_audience("aud.partner-c", &[], &[&domains.partner_c_domain], &[]),
                ],
                edges: vec![
                    OverlapEdge::Forwarding {
                        from_audience: "aud.partner-a".to_owned(),
                        to_audience: "aud.partner-b".to_owned(),
                    },
                    OverlapEdge::Forwarding {
                        from_audience: "aud.partner-a".to_owned(),
                        to_audience: "aud.partner-c".to_owned(),
                    },
                    OverlapEdge::Forwarding {
                        from_audience: "aud.partner-b".to_owned(),
                        to_audience: "aud.partner-c".to_owned(),
                    },
                ],
            })
            .expect("forwarding overlap index"),
            OverlapTopology::AliasAndCollusion => OverlapIndex::from_spec(OverlapIndexSpec {
                generation,
                public_domains: BTreeSet::from([domains.public_domain.clone()]),
                audiences: vec![
                    make_audience(
                        "aud.partner-a",
                        &["aud.partner-a-legacy"],
                        &[&domains.partner_a_domain],
                        &["grp.partners"],
                    ),
                    make_audience(
                        "aud.partner-b",
                        &["aud.partner-b-alias"],
                        &[&domains.partner_b_domain],
                        &["grp.partners"],
                    ),
                    make_audience(
                        "aud.partner-c",
                        &["aud.partner-c-alias"],
                        &[&domains.partner_c_domain],
                        &["grp.partners"],
                    ),
                ],
                edges: vec![],
            })
            .expect("alias+collusion overlap index"),
        }
    }

    pub(super) struct RaceSetup {
        pub(super) policy_b: ReleasePolicy,
        pub(super) policy_c: ReleasePolicy,
        pub(super) a_decision_digest: String,
        pub(super) a_intent_id: String,
        pub(super) a_byte_len: usize,
        pub(super) post_a_generation: u64,
        pub(super) post_a_state_digest: String,
        pub(super) sink_a_calls: usize,
        pub(super) sink_a_bytes: u64,
    }

    /// Initializes a restricted store, enables publication, and commits + delivers `A`
    /// to `aud.partner-a` via its dedicated counting sink (`sink_a`).
    pub(super) fn init_store_and_deliver_a(
        root: &Path,
        store_id: &str,
        fx: &Dc06ConcurrentReleaseFixture,
        pair: &CheckedCatalogPair,
        topology: OverlapTopology,
        policy_revision: u64,
    ) -> RaceSetup {
        let policy_a = build_policy(
            pair,
            "policy.u11.partner-a",
            policy_revision,
            &fx.domains.partner_a_domain,
            "aud.partner-a",
            &fx.destinations.partner_a,
        );
        let policy_b = build_policy(
            pair,
            "policy.u11.partner-b",
            policy_revision,
            &fx.domains.partner_b_domain,
            "aud.partner-b",
            &fx.destinations.partner_b,
        );
        let policy_c = build_policy(
            pair,
            "policy.u11.partner-c",
            policy_revision,
            &fx.domains.partner_c_domain,
            "aud.partner-c",
            &fx.destinations.partner_c,
        );
        let index = build_overlapping_abc_index(&fx.domains, topology, 1);

        let mut cfg = StoreInitConfig::new(
            store_id,
            BTreeSet::from([ISSUER_ID.to_owned()]),
            vec![policy_a.clone(), policy_b.clone(), policy_c.clone()],
            index,
        );
        cfg.limits = concurrent_store_limits();
        let store = PublisherStore::initialize(root, cfg).expect("init store");
        store.enable_publication().expect("enable publication");

        let queries = [public_projection_query("ds.u11.race")];
        let empty_labels = BTreeMap::new();
        let auth_a =
            build_auth_request(pair, &policy_a, "aud.partner-a", &fx.destinations.partner_a);
        let hreq_a = HistoryQueryRequest::from_policy(
            &policy_a,
            "aud.partner-a",
            "a.ken",
            HistoryWatermarkCheck::LedgerOnly,
        );
        let staged_a = stage_candidate_for_store(
            &store,
            pair,
            &policy_a,
            &auth_a,
            &hreq_a,
            &queries[0],
            "u11-release-a",
        );
        let restricted_a =
            build_restricted_input(&fx.worked_trace, "A", BranchValueBasis::FrozenContributions);
        let input_a = build_commit_input(
            "req.u11.A",
            "a.ken",
            &auth_a,
            pair,
            &queries,
            &empty_labels,
            &hreq_a,
            &staged_a,
            Some(&restricted_a),
            &fx.worked_trace.cut_digest,
        );

        let worker_a = PublisherDeliveryWorker::new(store);
        let mut sink_a = InstrumentedSink::new(&fx.destinations.partner_a);
        let outcome_a = worker_a
            .commit_and_deliver(&input_a, &mut sink_a)
            .expect("commit and deliver A");

        let (a_decision_digest, a_intent_id) = match outcome_a {
            ken_bundle::publisher::CommitAndDeliverOutcome::CommittedAndHandled {
                commit,
                handoff,
            } => {
                let dec_id = match *commit {
                    CommitOutcome::CommittedAllow { decision, .. } => {
                        decision.decision_digest().to_owned()
                    }
                    other => panic!("expected CommittedAllow for A, got: {other:?}"),
                };
                let intent_id = match *handoff {
                    DeliveryHandoffOutcome::Delivered { intent, .. } => {
                        assert_eq!(intent.final_byte_len(), staged_a.final_byte_len());
                        intent.intent_id().to_owned()
                    }
                    other => panic!("expected Delivered for A, got: {other:?}"),
                };
                (dec_id, intent_id)
            }
            other @ ken_bundle::publisher::CommitAndDeliverOutcome::CommitRefused { .. } => {
                panic!("expected CommittedAndHandled for A, got: {other:?}")
            }
        };

        assert_eq!(sink_a.call_count(), 1);
        assert_eq!(
            sink_a.total_bytes_written(),
            u64::try_from(staged_a.final_byte_len()).expect("len")
        );
        assert_eq!(
            sink_a.accepted_bytes_for_request("req.u11.A"),
            Some(staged_a.staged_bytes())
        );

        let post_a_snap = worker_a.store().read_snapshot().expect("post-A snapshot");
        RaceSetup {
            policy_b,
            policy_c,
            a_decision_digest,
            a_intent_id,
            a_byte_len: staged_a.final_byte_len(),
            post_a_generation: post_a_snap.generation(),
            post_a_state_digest: post_a_snap.state_digest().to_owned(),
            sink_a_calls: sink_a.call_count(),
            sink_a_bytes: sink_a.total_bytes_written(),
        }
    }

    /// Structured per-writer barrier, ledger, and counting-sink evidence captured
    /// by each independent writer connection (`flyingrobots/ken#116` Definition of Done).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct WriterRaceEvidence {
        pub(super) writer_label: String,
        pub(super) process_id: u32,
        pub(super) request_id: String,
        pub(super) audience: String,
        pub(super) destination: String,
        pub(super) starting_generation: u64,
        pub(super) starting_state_digest: String,
        pub(super) starting_overlap_generation: u64,
        pub(super) preflight_verdict: String,
        pub(super) commit_outcome: String,
        pub(super) commit_attempts: u32,
        pub(super) conflict_count: usize,
        pub(super) delivered: bool,
        pub(super) retained_actionable_intent: bool,
        pub(super) loser_handoff_rejected_unknown_request: bool,
        pub(super) sink_call_count: usize,
        pub(super) sink_bytes_written: u64,
        pub(super) expected_byte_len: usize,
        pub(super) accepted_payload_sha256: Option<String>,
        pub(super) expected_payload_sha256: String,
        pub(super) decision_digest: Option<String>,
        pub(super) delivery_intent_id: Option<String>,
    }

    /// Complete concurrent exam transcript fed to the independent exam oracle.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct ConcurrentExamTranscript {
        pub(super) schedule_name: String,
        pub(super) writer_b: WriterRaceEvidence,
        pub(super) writer_c: WriterRaceEvidence,
        pub(super) final_domain_sequences: BTreeMap<String, u64>,
        pub(super) final_delivery_intent_count: usize,
        pub(super) final_recoverable_intent_count: usize,
    }

    /// Independent exam oracle checking all `DC06` / `U11` concurrency invariants
    /// against both valid serial orders (`A -> B -> Deny(C)` and `A -> C -> Deny(B)`).
    pub(super) fn verify_concurrent_exam_invariants(
        transcript: &ConcurrentExamTranscript,
        overlapping_domains: &[&str],
        require_conflict_reevaluation_on_loser: bool,
    ) -> Result<String, String> {
        // 1. Both writers MUST have raced from the exact same starting snapshot.
        if transcript.writer_b.starting_generation != transcript.writer_c.starting_generation
            || transcript.writer_b.starting_state_digest
                != transcript.writer_c.starting_state_digest
        {
            return Err(format!(
                "{}: writers did not share a starting snapshot (B gen={} digest={}, C gen={} digest={})",
                transcript.schedule_name,
                transcript.writer_b.starting_generation,
                transcript.writer_b.starting_state_digest,
                transcript.writer_c.starting_generation,
                transcript.writer_c.starting_state_digest
            ));
        }

        // 2. Both candidates MUST have individually preflighted to Allow before the barrier.
        if transcript.writer_b.preflight_verdict != "Allow"
            || transcript.writer_c.preflight_verdict != "Allow"
        {
            return Err(format!(
                "{}: expected both preflights Allow, got B={} C={}",
                transcript.schedule_name,
                transcript.writer_b.preflight_verdict,
                transcript.writer_c.preflight_verdict
            ));
        }

        // 3. Exactly one conflicting candidate delivers (safety: <= 1; liveness: >= 1).
        let delivered_count =
            usize::from(transcript.writer_b.delivered) + usize::from(transcript.writer_c.delivered);
        if delivered_count != 1 {
            return Err(format!(
                "{}: expected exactly 1 conflicting delivery, observed {delivered_count} (B.delivered={}, C.delivered={})",
                transcript.schedule_name,
                transcript.writer_b.delivered,
                transcript.writer_c.delivered
            ));
        }

        let (winner, loser) = if transcript.writer_b.delivered {
            (&transcript.writer_b, &transcript.writer_c)
        } else {
            (&transcript.writer_c, &transcript.writer_b)
        };

        // 4. Winner delivered exact committed bytes once.
        if winner.commit_outcome != "committed_allow"
            || winner.sink_call_count != 1
            || winner.sink_bytes_written
                != u64::try_from(winner.expected_byte_len).unwrap_or(u64::MAX)
            || winner.accepted_payload_sha256.as_deref()
                != Some(winner.expected_payload_sha256.as_str())
            || winner.delivery_intent_id.is_none()
        {
            return Err(format!(
                "{}: winner {} delivery evidence invalid: {winner:?}",
                transcript.schedule_name, winner.writer_label
            ));
        }

        // 5. Loser wrote zero bytes, retained zero actionable intent, and rejected handoff.
        if loser.sink_call_count != 0 || loser.sink_bytes_written != 0 {
            return Err(format!(
                "{}: loser {} wrote to sink (calls={}, bytes={})",
                transcript.schedule_name,
                loser.writer_label,
                loser.sink_call_count,
                loser.sink_bytes_written
            ));
        }
        if loser.retained_actionable_intent || loser.delivery_intent_id.is_some() {
            return Err(format!(
                "{}: loser {} retained an actionable delivery intent ({:?})",
                transcript.schedule_name, loser.writer_label, loser.delivery_intent_id
            ));
        }
        if !loser.loser_handoff_rejected_unknown_request {
            return Err(format!(
                "{}: loser {} handoff attempt was not rejected as UnknownRequestId",
                transcript.schedule_name, loser.writer_label
            ));
        }
        if require_conflict_reevaluation_on_loser {
            if loser.commit_outcome != "committed_deny" || loser.conflict_count == 0 {
                return Err(format!(
                    "{}: loser {} did not detect conflict and re-evaluate to Deny (outcome={}, conflicts={})",
                    transcript.schedule_name,
                    loser.writer_label,
                    loser.commit_outcome,
                    loser.conflict_count
                ));
            }
        } else if loser.commit_outcome != "conflict" || loser.conflict_count == 0 {
            return Err(format!(
                "{}: loser {} did not abort on conflict (outcome={}, conflicts={})",
                transcript.schedule_name,
                loser.writer_label,
                loser.commit_outcome,
                loser.conflict_count
            ));
        }

        // 6. Durable ledger state matches one of the two serial orders (A + winner only).
        for &dom in overlapping_domains {
            let seq = transcript.final_domain_sequences.get(dom).copied();
            if seq != Some(2) {
                return Err(format!(
                    "{}: overlapping domain {dom:?} sequence was {seq:?}, expected Some(2)",
                    transcript.schedule_name
                ));
            }
        }
        if transcript.final_delivery_intent_count != 2 {
            return Err(format!(
                "{}: expected 2 total delivery intents (A + winner), got {}",
                transcript.schedule_name, transcript.final_delivery_intent_count
            ));
        }
        if transcript.final_recoverable_intent_count != 0 {
            return Err(format!(
                "{}: expected 0 leftover actionable/recoverable intents, got {}",
                transcript.schedule_name, transcript.final_recoverable_intent_count
            ));
        }

        Ok(winner.writer_label.clone())
    }

    /// Executes one independent writer's full `preflight -> barrier -> commit_preflight -> deliver`
    /// cycle using its own `PublisherStore::open_with_limits` handle and dedicated `InstrumentedSink`.
    pub(super) fn run_independent_writer<F>(
        root: &Path,
        writer_label: &str,
        request_id: &str,
        artifact_name: &str,
        candidate_key: &str,
        policy: &ReleasePolicy,
        audience: &str,
        destination: &str,
        pair: &CheckedCatalogPair,
        fx: &Dc06ConcurrentReleaseFixture,
        conflict_policy: CommitConflictPolicy,
        on_preflight_ready: F,
    ) -> WriterRaceEvidence
    where
        F: FnOnce(),
    {
        let conn = PublisherStore::open_with_limits(root, concurrent_store_limits())
            .expect("open independent connection");
        let snap = conn.read_snapshot().expect("read starting snapshot");
        let starting_generation = snap.generation();
        let starting_state_digest = snap.state_digest().to_owned();
        let starting_overlap_generation = snap.overlap_index().generation();

        let queries = [public_projection_query("ds.u11.race")];
        let empty_labels = BTreeMap::new();
        let auth_req = build_auth_request(pair, policy, audience, destination);
        let hreq = HistoryQueryRequest::from_policy(
            policy,
            audience,
            artifact_name,
            HistoryWatermarkCheck::LedgerOnly,
        );
        let staged = stage_candidate_for_store(
            &conn,
            pair,
            policy,
            &auth_req,
            &hreq,
            &queries[0],
            &format!("u11-{writer_label}-{request_id}"),
        );
        let restricted = build_restricted_input(
            &fx.worked_trace,
            candidate_key,
            BranchValueBasis::FrozenContributions,
        );
        let input = build_commit_input(
            request_id,
            artifact_name,
            &auth_req,
            pair,
            &queries,
            &empty_labels,
            &hreq,
            &staged,
            Some(&restricted),
            &fx.worked_trace.cut_digest,
        );

        let preflight = conn
            .preflight_evaluate(&snap, &input)
            .expect("preflight evaluate");
        let preflight_verdict = format!("{:?}", preflight.outcome().verdict());

        // Synchronize on caller-supplied barrier / deterministic schedule gate!
        on_preflight_ready();

        let commit_out = conn
            .commit_preflight(&preflight, &input, conflict_policy)
            .expect("commit preflight");

        let mut sink = InstrumentedSink::new(destination);
        let worker = PublisherDeliveryWorker::new(conn.clone());
        let expected_sha = staged.final_file_sha256().to_owned();
        let expected_len = staged.final_byte_len();

        let handoff_req = HandoffRequest {
            request_id: request_id.to_owned(),
            auth_request: &auth_req,
            expected_subject: ExpectedDeliverySubject {
                staged_bytes: Some(staged.staged_bytes()),
                staged_candidate_digest: Some(staged.candidate_digest()),
                expected_final_byte_digest: Some(staged.final_file_sha256()),
                expected_final_byte_len: Some(staged.final_byte_len()),
            },
            recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
        };

        let (
            commit_outcome_label,
            commit_attempts,
            conflict_count,
            delivered,
            decision_digest,
            delivery_intent_id,
            loser_handoff_rejected,
        ) = match commit_out {
            CommitOutcome::CommittedAllow {
                decision,
                delivery_intent,
                trace,
                ..
            } => {
                let handoff = worker
                    .deliver_request(&handoff_req, &mut sink)
                    .expect("deliver committed Allow");
                match handoff {
                    DeliveryHandoffOutcome::Delivered { intent, .. } => {
                        assert_eq!(intent.intent_id(), delivery_intent.intent_id());
                        assert!(matches!(
                            intent.state(),
                            DeliveryIntentState::Delivered {
                                attempt_count: 1,
                                bytes_delivered
                            } if *bytes_delivered == u64::try_from(expected_len).expect("len")
                        ));
                    }
                    other => panic!("expected Delivered for winner {writer_label}, got: {other:?}"),
                }
                (
                    "committed_allow".to_owned(),
                    trace.attempts,
                    trace.conflicts.len(),
                    true,
                    Some(decision.decision_digest().to_owned()),
                    Some(delivery_intent.intent_id().to_owned()),
                    false,
                )
            }
            CommitOutcome::CommittedRefusal {
                decision,
                public_status,
                trace,
                ..
            } => {
                assert_eq!(
                    public_status,
                    PublicReleaseStatus::Blocked {
                        code: RELEASE_BLOCKED_CODE,
                    }
                );
                let label = match decision.verdict() {
                    ReleaseVerdict::Deny => "committed_deny",
                    ReleaseVerdict::Review => "committed_review",
                    ReleaseVerdict::Allow => "unexpected_allow",
                };
                // Explicitly attempt handoff for the refused request and confirm fail-closed.
                let handoff_err = worker.deliver_request(&handoff_req, &mut sink);
                let rejected_unknown = matches!(
                    handoff_err,
                    Err(DeliveryError::UnknownRequestId {
                        request_id: ref rid
                    }) if rid == request_id
                );
                (
                    label.to_owned(),
                    trace.attempts,
                    trace.conflicts.len(),
                    false,
                    Some(decision.decision_digest().to_owned()),
                    None,
                    rejected_unknown,
                )
            }
            CommitOutcome::Conflict { reasons, trace } => {
                let handoff_err = worker.deliver_request(&handoff_req, &mut sink);
                let rejected_unknown = matches!(
                    handoff_err,
                    Err(DeliveryError::UnknownRequestId {
                        request_id: ref rid
                    }) if rid == request_id
                );
                (
                    "conflict".to_owned(),
                    trace.attempts,
                    reasons.len(),
                    false,
                    None,
                    None,
                    rejected_unknown,
                )
            }
            CommitOutcome::ReusedExistingAllow { .. } => {
                panic!("unexpected ReusedExistingAllow for fresh request {request_id}")
            }
        };

        let post_snap = conn.read_snapshot().expect("post-writer snapshot");
        let retained_actionable_intent = post_snap
            .delivery_intent_for_request(request_id)
            .is_some_and(|i| !matches!(i.state(), DeliveryIntentState::Delivered { .. }));

        let accepted_payload_sha256 = sink.accepted_bytes_for_request(request_id).map(sha256_hex);

        WriterRaceEvidence {
            writer_label: writer_label.to_owned(),
            process_id: std::process::id(),
            request_id: request_id.to_owned(),
            audience: audience.to_owned(),
            destination: destination.to_owned(),
            starting_generation,
            starting_state_digest,
            starting_overlap_generation,
            preflight_verdict,
            commit_outcome: commit_outcome_label,
            commit_attempts,
            conflict_count,
            delivered,
            retained_actionable_intent,
            loser_handoff_rejected_unknown_request: loser_handoff_rejected,
            sink_call_count: sink.call_count(),
            sink_bytes_written: sink.total_bytes_written(),
            expected_byte_len: expected_len,
            accepted_payload_sha256,
            expected_payload_sha256: expected_sha,
            decision_digest,
            delivery_intent_id,
        }
    }

    fn collect_final_transcript(
        root: &Path,
        schedule_name: &str,
        writer_b: WriterRaceEvidence,
        writer_c: WriterRaceEvidence,
    ) -> ConcurrentExamTranscript {
        let reopened = PublisherStore::open_with_limits(root, concurrent_store_limits())
            .expect("reopen store for audit");
        reopened.verify_integrity().expect("final store integrity");
        let snap = reopened.read_snapshot().expect("final snapshot");
        let recon = PublisherDeliveryWorker::new(reopened)
            .reconcile_pending_deliveries()
            .expect("final reconciliation");

        let final_domain_sequences = snap
            .domain_heads()
            .into_iter()
            .map(|(dom, head)| (dom, head.head_sequence))
            .collect();

        ConcurrentExamTranscript {
            schedule_name: schedule_name.to_owned(),
            writer_b,
            writer_c,
            final_domain_sequences,
            final_delivery_intent_count: snap.delivery_intents().len(),
            final_recoverable_intent_count: recon.recoverable_intents().len(),
        }
    }

    /// Deterministic two-writer schedule gate allowing both threads to complete
    /// preflight against the exact same starting snapshot, synchronize at a shared
    /// barrier, and then enter `commit_preflight` in an exact prescribed order.
    struct OrderedStartGate {
        barrier: Barrier,
        first_done: Mutex<bool>,
        cv: Condvar,
    }

    impl OrderedStartGate {
        fn new() -> Self {
            Self {
                barrier: Barrier::new(2),
                first_done: Mutex::new(false),
                cv: Condvar::new(),
            }
        }

        fn wait_at_barrier(&self) {
            self.barrier.wait();
        }

        fn mark_first_completed(&self) {
            let mut done = self.first_done.lock().expect("lock gate");
            *done = true;
            self.cv.notify_all();
        }

        fn wait_for_first_completed(&self, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            let mut done = self.first_done.lock().expect("lock gate");
            while !*done {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "timed out waiting for first writer to complete in ordered schedule"
                );
                let (guard, _) = self
                    .cv
                    .wait_timeout(done, remaining)
                    .expect("wait on gate condvar");
                done = guard;
            }
        }
    }

    /// Waits on a condition predicate up to `deadline` using bounded 1ms intervals
    /// (condition wait, never an unguarded bare sleep).
    pub(super) fn wait_until<F>(deadline: Instant, mut predicate: F, context: &str)
    where
        F: FnMut() -> bool,
    {
        while !predicate() {
            assert!(
                Instant::now() < deadline,
                "bounded timeout exceeded while waiting for: {context}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    enum ChildLifecycle {
        Running,
        Exited(ExitStatus),
        Terminated,
    }

    /// RAII guard for an OS child process whose stdout and stderr are redirected
    /// to per-child log files inside the test's scratch directory, avoiding unread
    /// `Stdio::piped()` pipe-buffer deadlocks. Automatically kills and reaps the
    /// child on drop if it has not already exited so panics never leak orphan
    /// workers or race `TempStoreDir::drop()`.
    struct ChildGuard {
        child: Child,
        label: String,
        stdout_log: PathBuf,
        stderr_log: PathBuf,
        lifecycle: ChildLifecycle,
    }

    impl ChildGuard {
        fn spawn(
            cmd: &mut Command,
            label: impl Into<String>,
            stdout_log: PathBuf,
            stderr_log: PathBuf,
        ) -> Self {
            let label = label.into();
            if let Some(parent) = stdout_log.parent() {
                fs::create_dir_all(parent).unwrap_or_else(|e| {
                    panic!(
                        "create stdout log parent dir {} for child {label}: {e}",
                        parent.display()
                    )
                });
            }
            if let Some(parent) = stderr_log.parent() {
                fs::create_dir_all(parent).unwrap_or_else(|e| {
                    panic!(
                        "create stderr log parent dir {} for child {label}: {e}",
                        parent.display()
                    )
                });
            }
            let stdout_file = fs::File::create(&stdout_log).unwrap_or_else(|e| {
                panic!(
                    "create stdout log {} for child {label}: {e}",
                    stdout_log.display()
                )
            });
            let stderr_file = fs::File::create(&stderr_log).unwrap_or_else(|e| {
                panic!(
                    "create stderr log {} for child {label}: {e}",
                    stderr_log.display()
                )
            });
            let child = cmd
                .stdout(Stdio::from(stdout_file))
                .stderr(Stdio::from(stderr_file))
                .spawn()
                .unwrap_or_else(|e| panic!("spawn child process {label}: {e}"));
            Self {
                child,
                label,
                stdout_log,
                stderr_log,
                lifecycle: ChildLifecycle::Running,
            }
        }

        fn label(&self) -> &str {
            &self.label
        }

        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            match self.lifecycle {
                ChildLifecycle::Exited(status) => Ok(Some(status)),
                ChildLifecycle::Terminated => Ok(None),
                ChildLifecycle::Running => {
                    let status = self.child.try_wait()?;
                    if let Some(status) = status {
                        self.lifecycle = ChildLifecycle::Exited(status);
                    }
                    Ok(status)
                }
            }
        }

        fn kill_and_reap(&mut self) {
            if matches!(self.lifecycle, ChildLifecycle::Running) {
                let _ = self.child.kill();
                self.lifecycle = match self.child.wait() {
                    Ok(status) => ChildLifecycle::Exited(status),
                    Err(_) => ChildLifecycle::Terminated,
                };
            }
        }

        fn format_logs(&self) -> String {
            let stdout = read_log_lossy(&self.stdout_log);
            let stderr = read_log_lossy(&self.stderr_log);
            format!(
                "--- child {} stdout ({}) ---\n{stdout}\n--- child {} stderr ({}) ---\n{stderr}",
                self.label,
                self.stdout_log.display(),
                self.label,
                self.stderr_log.display(),
            )
        }

        fn wait_with_timeout(&mut self, deadline: Instant) -> Result<ExitStatus, String> {
            loop {
                if let Some(status) = self
                    .try_wait()
                    .unwrap_or_else(|e| panic!("try_wait child process {}: {e}", self.label))
                {
                    return Ok(status);
                }
                if Instant::now() >= deadline {
                    self.kill_and_reap();
                    return Err(format!(
                        "child process {} exceeded bounded timeout and was killed\n{}",
                        self.label,
                        self.format_logs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.kill_and_reap();
        }
    }

    fn read_log_lossy(path: &Path) -> String {
        match fs::read(path) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                if text.is_empty() {
                    "<empty>".to_owned()
                } else {
                    text.into_owned()
                }
            }
            Err(err) => format!("<unreadable: {err}>"),
        }
    }

    /// Waits until every child's readiness file exists while polling each child's
    /// `try_wait()` on every iteration so an early crash fails immediately with
    /// exit status and captured stdout/stderr logs instead of burning the timeout.
    fn wait_for_children_ready(
        children: &mut [(&mut ChildGuard, &Path)],
        deadline: Instant,
        context: &str,
    ) -> Result<(), String> {
        loop {
            let mut all_ready = true;
            for (guard, ready_path) in children.iter_mut() {
                if let Some(status) = guard
                    .try_wait()
                    .unwrap_or_else(|e| panic!("try_wait child process {}: {e}", guard.label()))
                {
                    return Err(format!(
                        "child process {} exited early with status {status} before readiness ({context}, ready_exists={})\n{}",
                        guard.label(),
                        ready_path.exists(),
                        guard.format_logs()
                    ));
                }
                if !ready_path.exists() {
                    all_ready = false;
                }
            }
            if all_ready {
                return Ok(());
            }
            if Instant::now() >= deadline {
                for (guard, _) in children.iter_mut() {
                    guard.kill_and_reap();
                }
                let diagnostics = children
                    .iter()
                    .map(|(guard, ready_path)| {
                        format!(
                            "child {} (ready_exists={}):\n{}",
                            guard.label(),
                            ready_path.exists(),
                            guard.format_logs()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                return Err(format!(
                    "bounded timeout exceeded while waiting for: {context}\n{diagnostics}"
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    mod golden {
        use super::*;

        #[test]
        fn forced_commit_orders_from_shared_snapshot_deliver_only_one_conflicting_candidate_and_leave_zero_actionable_intent()
         {
            // Oracle: RFC 12 §4–§6 (DC06), flyingrobots/ken#116 golden acceptance.
            // Across BOTH commit orders (B-first and C-first) starting from the exact
            // same post-A snapshot across distinct overlapping audiences, only one
            // conflicting candidate delivers; the other re-evaluates to Deny and
            // retains zero actionable intent with zero bytes written to its sink.
            let fx = load_u11_fixture();
            let pair = load_dc03_catalog_pair();
            let overlapping_domains = [
                fx.domains.partner_a_domain.as_str(),
                fx.domains.partner_b_domain.as_str(),
                fx.domains.partner_c_domain.as_str(),
            ];

            assert_eq!(fx.serial_schedules.len(), 2);

            for sched in &fx.serial_schedules {
                let tmp = TempStoreDir::new(&format!("golden-order-{}", sched.name));
                let setup = init_store_and_deliver_a(
                    tmp.path(),
                    &format!("store.u11.{}", sched.name),
                    &fx,
                    &pair,
                    OverlapTopology::CollusionGroup,
                    1,
                );
                assert_eq!(setup.sink_a_calls, 1);
                assert_eq!(
                    setup.sink_a_bytes,
                    u64::try_from(setup.a_byte_len).expect("len")
                );

                let b_goes_first = sched.first_winner == "B";
                let gate = OrderedStartGate::new();
                let root_path = tmp.path();
                let timeout = Duration::from_millis(fx.stress_config.bounded_timeout_ms);

                let (ev_b, ev_c) = std::thread::scope(|s| {
                    let t_b = s.spawn(|| {
                        let ev = run_independent_writer(
                            root_path,
                            "B",
                            "req.u11.B",
                            "b.ken",
                            "B",
                            &setup.policy_b,
                            "aud.partner-b",
                            &fx.destinations.partner_b,
                            &pair,
                            &fx,
                            CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                            || {
                                gate.wait_at_barrier();
                                if !b_goes_first {
                                    gate.wait_for_first_completed(timeout);
                                }
                            },
                        );
                        if b_goes_first {
                            gate.mark_first_completed();
                        }
                        ev
                    });

                    let t_c = s.spawn(|| {
                        let ev = run_independent_writer(
                            root_path,
                            "C",
                            "req.u11.C",
                            "c.ken",
                            "C",
                            &setup.policy_c,
                            "aud.partner-c",
                            &fx.destinations.partner_c,
                            &pair,
                            &fx,
                            CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                            || {
                                gate.wait_at_barrier();
                                if b_goes_first {
                                    gate.wait_for_first_completed(timeout);
                                }
                            },
                        );
                        if !b_goes_first {
                            gate.mark_first_completed();
                        }
                        ev
                    });

                    (t_b.join().expect("join B"), t_c.join().expect("join C"))
                });

                assert_eq!(ev_b.starting_generation, setup.post_a_generation);
                assert_eq!(ev_c.starting_generation, setup.post_a_generation);
                assert_eq!(ev_b.starting_state_digest, setup.post_a_state_digest);
                assert_eq!(ev_c.starting_state_digest, setup.post_a_state_digest);

                let transcript = collect_final_transcript(root_path, &sched.name, ev_b, ev_c);
                let winner =
                    verify_concurrent_exam_invariants(&transcript, &overlapping_domains, true)
                        .expect("exam oracle must accept valid serializable schedule");

                assert_eq!(
                    winner, sched.first_winner,
                    "schedule {} expected {} to win",
                    sched.name, sched.first_winner
                );

                let (winner_ev, loser_ev) = if sched.first_winner == "B" {
                    (&transcript.writer_b, &transcript.writer_c)
                } else {
                    (&transcript.writer_c, &transcript.writer_b)
                };
                assert_eq!(winner_ev.sink_call_count, sched.expected_winner_sink_calls);
                assert_eq!(loser_ev.sink_call_count, sched.expected_loser_sink_calls);
                assert_eq!(loser_ev.sink_bytes_written, 0);
                assert_eq!(loser_ev.commit_attempts, 2);
                assert!(!loser_ev.retained_actionable_intent);

                // Verify durable store matches the exact serial reference order:
                // A + winner delivered; loser recorded as Deny with zero exposures/intents.
                let verify_store =
                    PublisherStore::open_with_limits(root_path, concurrent_store_limits())
                        .expect("reopen verify store");
                let snap = verify_store.read_snapshot().expect("final snap");
                assert_eq!(
                    snap.delivery_intents().len(),
                    sched.expected_delivery_intent_count
                );
                for dom in overlapping_domains {
                    assert_eq!(
                        snap.domain_heads()[dom].head_sequence,
                        sched.expected_final_domain_sequence
                    );
                }
                assert!(snap.delivery_intent_for_request("req.u11.A").is_some());
                assert!(
                    snap.delivery_intent_for_request(&winner_ev.request_id)
                        .is_some()
                );
                assert!(
                    snap.delivery_intent_for_request(&loser_ev.request_id)
                        .is_none(),
                    "loser {} must retain zero delivery intent",
                    sched.second_loser
                );
                assert!(
                    snap.request_binding(&loser_ev.request_id).is_none(),
                    "loser {} must retain zero request binding",
                    sched.second_loser
                );
                let loser_decisions = snap.decisions_for_request(&loser_ev.request_id);
                assert_eq!(loser_decisions.len(), 1);
                assert_eq!(
                    loser_decisions[0].decision().verdict(),
                    ReleaseVerdict::Deny
                );
                assert!(loser_decisions[0].exposure_ids().is_empty());
                assert!(loser_decisions[0].delivery_intent_id().is_none());

                let recon = PublisherDeliveryWorker::new(verify_store)
                    .reconcile_pending_deliveries()
                    .expect("reconcile final store");
                assert_eq!(recon.recoverable_intents().len(), 0);
                assert_eq!(recon.delivered_intents().len(), 2);
                assert!(recon.intent_for_request(&loser_ev.request_id).is_none());
                assert_eq!(
                    recon
                        .intent_for_request("req.u11.A")
                        .expect("A intent")
                        .decision_id,
                    setup.a_decision_digest
                );
                assert_eq!(
                    recon
                        .intent_for_request("req.u11.A")
                        .expect("A intent")
                        .intent_id,
                    setup.a_intent_id
                );
            }
        }

        #[test]
        fn concurrent_start_barrier_race_across_distinct_overlapping_audiences_delivers_exactly_one_and_matches_serial_order()
         {
            // Oracle: RFC 12 §5–§6 (DC06), flyingrobots/ken#116 golden test plan.
            // Race two independent writers simultaneously across a shared start barrier
            // under both collusion-group and directed-forwarding overlap topologies.
            let fx = load_u11_fixture();
            let pair = load_dc03_catalog_pair();
            let overlapping_domains = [
                fx.domains.partner_a_domain.as_str(),
                fx.domains.partner_b_domain.as_str(),
                fx.domains.partner_c_domain.as_str(),
            ];

            for (label, topology) in [
                ("collusion", OverlapTopology::CollusionGroup),
                ("forwarding", OverlapTopology::DirectedForwarding),
            ] {
                let tmp = TempStoreDir::new(&format!("golden-barrier-{label}"));
                let setup = init_store_and_deliver_a(
                    tmp.path(),
                    &format!("store.u11.barrier.{label}"),
                    &fx,
                    &pair,
                    topology,
                    1,
                );

                let barrier = Barrier::new(2);
                let root_path = tmp.path();

                let (ev_b, ev_c) = std::thread::scope(|s| {
                    let t_b = s.spawn(|| {
                        run_independent_writer(
                            root_path,
                            "B",
                            "req.u11.barrier.B",
                            "b.ken",
                            "B",
                            &setup.policy_b,
                            "aud.partner-b",
                            &fx.destinations.partner_b,
                            &pair,
                            &fx,
                            CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                            || {
                                barrier.wait();
                            },
                        )
                    });
                    let t_c = s.spawn(|| {
                        run_independent_writer(
                            root_path,
                            "C",
                            "req.u11.barrier.C",
                            "c.ken",
                            "C",
                            &setup.policy_c,
                            "aud.partner-c",
                            &fx.destinations.partner_c,
                            &pair,
                            &fx,
                            CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                            || {
                                barrier.wait();
                            },
                        )
                    });
                    (t_b.join().expect("join B"), t_c.join().expect("join C"))
                });

                let transcript =
                    collect_final_transcript(root_path, &format!("barrier_{label}"), ev_b, ev_c);
                let winner =
                    verify_concurrent_exam_invariants(&transcript, &overlapping_domains, true)
                        .expect(
                            "concurrent barrier race must satisfy serializable DC06 invariants",
                        );
                assert!(winner == "B" || winner == "C");
            }
        }

        #[test]
        fn fail_on_conflict_policy_retains_zero_actionable_intent_and_zero_sink_bytes_for_conflicting_loser()
         {
            // Oracle: RFC 12 §5.2 ("Retry against the new snapshot or block").
            // Under FailOnConflict, across both commit orders, only the winner commits
            // and delivers; the conflicting writer aborts cleanly with zero writes,
            // zero delivery intents, and zero sink bytes.
            let fx = load_u11_fixture();
            let pair = load_dc03_catalog_pair();
            let overlapping_domains = [
                fx.domains.partner_a_domain.as_str(),
                fx.domains.partner_b_domain.as_str(),
                fx.domains.partner_c_domain.as_str(),
            ];

            for sched in &fx.serial_schedules {
                let tmp = TempStoreDir::new(&format!("golden-fail-conflict-{}", sched.name));
                let setup = init_store_and_deliver_a(
                    tmp.path(),
                    &format!("store.u11.failconf.{}", sched.name),
                    &fx,
                    &pair,
                    OverlapTopology::CollusionGroup,
                    1,
                );

                let b_goes_first = sched.first_winner == "B";
                let gate = OrderedStartGate::new();
                let root_path = tmp.path();
                let timeout = Duration::from_millis(fx.stress_config.bounded_timeout_ms);

                let (ev_b, ev_c) = std::thread::scope(|s| {
                    let t_b = s.spawn(|| {
                        let ev = run_independent_writer(
                            root_path,
                            "B",
                            "req.u11.fc.B",
                            "b.ken",
                            "B",
                            &setup.policy_b,
                            "aud.partner-b",
                            &fx.destinations.partner_b,
                            &pair,
                            &fx,
                            CommitConflictPolicy::FailOnConflict,
                            || {
                                gate.wait_at_barrier();
                                if !b_goes_first {
                                    gate.wait_for_first_completed(timeout);
                                }
                            },
                        );
                        if b_goes_first {
                            gate.mark_first_completed();
                        }
                        ev
                    });

                    let t_c = s.spawn(|| {
                        let ev = run_independent_writer(
                            root_path,
                            "C",
                            "req.u11.fc.C",
                            "c.ken",
                            "C",
                            &setup.policy_c,
                            "aud.partner-c",
                            &fx.destinations.partner_c,
                            &pair,
                            &fx,
                            CommitConflictPolicy::FailOnConflict,
                            || {
                                gate.wait_at_barrier();
                                if b_goes_first {
                                    gate.wait_for_first_completed(timeout);
                                }
                            },
                        );
                        if !b_goes_first {
                            gate.mark_first_completed();
                        }
                        ev
                    });

                    (t_b.join().expect("join B"), t_c.join().expect("join C"))
                });

                let transcript = collect_final_transcript(
                    root_path,
                    &format!("fail_on_conflict_{}", sched.name),
                    ev_b,
                    ev_c,
                );
                let winner =
                    verify_concurrent_exam_invariants(&transcript, &overlapping_domains, false)
                        .expect("FailOnConflict schedule must satisfy DC06 invariants");
                assert_eq!(winner, sched.first_winner);

                let loser_req = if sched.first_winner == "B" {
                    "req.u11.fc.C"
                } else {
                    "req.u11.fc.B"
                };
                let reopened =
                    PublisherStore::open_with_limits(root_path, concurrent_store_limits())
                        .expect("reopen");
                let snap = reopened.read_snapshot().expect("snap");
                assert_eq!(snap.decisions_for_request(loser_req).len(), 0);
                assert!(snap.delivery_intent_for_request(loser_req).is_none());
            }
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn two_genuinely_disjoint_audiences_with_independent_histories_both_deliver() {
            // Oracle: flyingrobots/ken#116 boundary acceptance & RFC 12 §5.
            // Two VerifiedDisjoint audiences with independent histories (each has A)
            // racing B and C from a shared starting snapshot BOTH commit Allow (even
            // under FailOnConflict — zero spurious conflict!) and BOTH deliver to
            // their separate counting sinks.
            let fx = load_u11_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-disjoint-control");

            let policy_x = build_policy(
                &pair,
                "policy.u11.disjoint-x",
                1,
                &fx.domains.disjoint_x_domain,
                "aud.disjoint-x",
                &fx.destinations.disjoint_x,
            );
            let policy_y = build_policy(
                &pair,
                "policy.u11.disjoint-y",
                1,
                &fx.domains.disjoint_y_domain,
                "aud.disjoint-y",
                &fx.destinations.disjoint_y,
            );
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                audiences: vec![
                    make_audience("aud.disjoint-x", &[], &[&fx.domains.disjoint_x_domain], &[]),
                    make_audience("aud.disjoint-y", &[], &[&fx.domains.disjoint_y_domain], &[]),
                ],
                edges: vec![],
            })
            .expect("disjoint index");

            let mut cfg = StoreInitConfig::new(
                "store.u11.disjoint",
                BTreeSet::from([ISSUER_ID.to_owned()]),
                vec![policy_x.clone(), policy_y.clone()],
                index,
            );
            cfg.limits = concurrent_store_limits();
            let store = PublisherStore::initialize(tmp.path(), cfg).expect("init disjoint store");
            store.enable_publication().expect("enable");

            let queries = [public_projection_query("ds.u11.disjoint")];
            let empty_labels = BTreeMap::new();

            // Record and deliver A independently into X and into Y.
            for (req_id, pol, aud, dest, tag) in [
                (
                    "req.disjoint.X.A",
                    &policy_x,
                    "aud.disjoint-x",
                    fx.destinations.disjoint_x.as_str(),
                    "disjoint-x-a",
                ),
                (
                    "req.disjoint.Y.A",
                    &policy_y,
                    "aud.disjoint-y",
                    fx.destinations.disjoint_y.as_str(),
                    "disjoint-y-a",
                ),
            ] {
                let auth = build_auth_request(&pair, pol, aud, dest);
                let hreq = HistoryQueryRequest::from_policy(
                    pol,
                    aud,
                    "a.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                );
                let staged =
                    stage_candidate_for_store(&store, &pair, pol, &auth, &hreq, &queries[0], tag);
                let restricted = build_restricted_input(
                    &fx.worked_trace,
                    "A",
                    BranchValueBasis::FrozenContributions,
                );
                let input = build_commit_input(
                    req_id,
                    "a.ken",
                    &auth,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq,
                    &staged,
                    Some(&restricted),
                    &fx.worked_trace.cut_digest,
                );
                let mut sink = InstrumentedSink::new(dest);
                let worker = PublisherDeliveryWorker::new(store.clone());
                let out = worker
                    .commit_and_deliver(&input, &mut sink)
                    .expect("commit and deliver independent A");
                assert!(matches!(
                    out.handoff(),
                    Some(DeliveryHandoffOutcome::Delivered { .. })
                ));
                assert_eq!(sink.call_count(), 1);
            }

            // Now race B (in X) and C (in Y) simultaneously across a start barrier from
            // the EXACT SAME shared starting snapshot using FailOnConflict!
            let barrier = Barrier::new(2);
            let root_path = tmp.path();
            let (ev_x, ev_y) = std::thread::scope(|s| {
                let tx = s.spawn(|| {
                    run_independent_writer(
                        root_path,
                        "X-B",
                        "req.disjoint.X.B",
                        "b.ken",
                        "B",
                        &policy_x,
                        "aud.disjoint-x",
                        &fx.destinations.disjoint_x,
                        &pair,
                        &fx,
                        CommitConflictPolicy::FailOnConflict,
                        || {
                            barrier.wait();
                        },
                    )
                });
                let ty = s.spawn(|| {
                    run_independent_writer(
                        root_path,
                        "Y-C",
                        "req.disjoint.Y.C",
                        "c.ken",
                        "C",
                        &policy_y,
                        "aud.disjoint-y",
                        &fx.destinations.disjoint_y,
                        &pair,
                        &fx,
                        CommitConflictPolicy::FailOnConflict,
                        || {
                            barrier.wait();
                        },
                    )
                });
                (tx.join().expect("join X"), ty.join().expect("join Y"))
            });

            assert_eq!(ev_x.starting_generation, ev_y.starting_generation);
            assert_eq!(ev_x.starting_state_digest, ev_y.starting_state_digest);
            assert!(ev_x.delivered, "disjoint audience X must deliver B");
            assert!(ev_y.delivered, "disjoint audience Y must deliver C");
            assert_eq!(
                ev_x.conflict_count, 0,
                "disjoint X must suffer zero conflict"
            );
            assert_eq!(
                ev_y.conflict_count, 0,
                "disjoint Y must suffer zero conflict"
            );
            assert_eq!(ev_x.sink_call_count, 1);
            assert_eq!(ev_y.sink_call_count, 1);
            assert_eq!(
                ev_x.accepted_payload_sha256.as_deref(),
                Some(ev_x.expected_payload_sha256.as_str())
            );
            assert_eq!(
                ev_y.accepted_payload_sha256.as_deref(),
                Some(ev_y.expected_payload_sha256.as_str())
            );

            // Second control: X now has A+B so C is Denied in X, while Y only has A+C
            // so B is Denied in Y — each history remains strictly isolated and enforced!
            let ev_x_c = run_independent_writer(
                root_path,
                "X-C",
                "req.disjoint.X.C",
                "c.ken",
                "C",
                &policy_x,
                "aud.disjoint-x",
                &fx.destinations.disjoint_x,
                &pair,
                &fx,
                CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                || {},
            );
            assert!(!ev_x_c.delivered);
            assert_eq!(ev_x_c.commit_outcome, "committed_deny");
            assert_eq!(ev_x_c.sink_call_count, 0);
            assert_eq!(ev_x_c.sink_bytes_written, 0);

            let reopened = PublisherStore::open_with_limits(root_path, concurrent_store_limits())
                .expect("reopen disjoint store");
            reopened.verify_integrity().expect("disjoint integrity");
            let snap = reopened.read_snapshot().expect("disjoint final snap");
            assert_eq!(
                snap.domain_heads()[&fx.domains.disjoint_x_domain].head_sequence,
                2
            );
            assert_eq!(
                snap.domain_heads()[&fx.domains.disjoint_y_domain].head_sequence,
                2
            );
            assert_eq!(snap.delivery_intents().len(), 4);
            let recon = PublisherDeliveryWorker::new(reopened)
                .reconcile_pending_deliveries()
                .expect("reconcile disjoint");
            assert_eq!(recon.recoverable_intents().len(), 0);
            assert_eq!(recon.delivered_intents().len(), 4);
        }

        #[test]
        fn overlap_added_during_evaluation_invalidates_older_snapshot_and_blocks_conflicting_delivery()
         {
            // Oracle: flyingrobots/ken#116 boundary acceptance & RFC 12 §5.2.
            // Part A: An overlap edge added while Writer C is evaluating against an
            // older snapshot invalidates that snapshot even though Writer C's own
            // domain head is unchanged, blocking delivery under both FailOnConflict
            // and Reevaluate (which flips to Deny with zero actionable intent).
            let fx = load_u11_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp_a = TempStoreDir::new("boundary-overlap-added-single");

            let policy_a = build_policy(
                &pair,
                "policy.u11.ov.a",
                1,
                &fx.domains.partner_a_domain,
                "aud.partner-a",
                &fx.destinations.partner_a,
            );
            let policy_late = build_policy(
                &pair,
                "policy.u11.ov.late",
                1,
                &fx.domains.late_overlap_domain,
                "aud.late-overlap",
                &fx.destinations.late_overlap,
            );
            let index_gen1 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                audiences: vec![
                    make_audience("aud.partner-a", &[], &[&fx.domains.partner_a_domain], &[]),
                    make_audience(
                        "aud.late-overlap",
                        &[],
                        &[&fx.domains.late_overlap_domain],
                        &[],
                    ),
                ],
                edges: vec![],
            })
            .expect("gen1 index");

            let mut cfg = StoreInitConfig::new(
                "store.u11.overlap-mid-eval",
                BTreeSet::from([ISSUER_ID.to_owned()]),
                vec![policy_a.clone(), policy_late.clone()],
                index_gen1,
            );
            cfg.limits = concurrent_store_limits();
            let admin_store = PublisherStore::initialize(tmp_a.path(), cfg).expect("init");
            admin_store.enable_publication().expect("enable");

            let queries = [public_projection_query("ds.u11.overlap")];
            let empty_labels = BTreeMap::new();
            let auth_a = build_auth_request(
                &pair,
                &policy_a,
                "aud.partner-a",
                &fx.destinations.partner_a,
            );
            let hreq_a = HistoryQueryRequest::from_policy(
                &policy_a,
                "aud.partner-a",
                "ab.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // Commit and deliver A and B into aud.partner-a while aud.late-overlap is disjoint.
            for (req_id, key, tag) in [("req.ov.A", "A", "ov-a"), ("req.ov.B", "B", "ov-b")] {
                let staged = stage_candidate_for_store(
                    &admin_store,
                    &pair,
                    &policy_a,
                    &auth_a,
                    &hreq_a,
                    &queries[0],
                    tag,
                );
                let restricted = build_restricted_input(
                    &fx.worked_trace,
                    key,
                    BranchValueBasis::FrozenContributions,
                );
                let input = build_commit_input(
                    req_id,
                    &format!("{key}.ken"),
                    &auth_a,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_a,
                    &staged,
                    Some(&restricted),
                    &fx.worked_trace.cut_digest,
                );
                let mut sink_a = InstrumentedSink::new(&fx.destinations.partner_a);
                let out = PublisherDeliveryWorker::new(admin_store.clone())
                    .commit_and_deliver(&input, &mut sink_a)
                    .expect("deliver A/B");
                assert!(matches!(
                    out.handoff(),
                    Some(DeliveryHandoffOutcome::Delivered { .. })
                ));
            }

            // Independent Writer C connection snapshots at overlap generation 1 and preflights Allow!
            let conn_c = PublisherStore::open_with_limits(tmp_a.path(), concurrent_store_limits())
                .expect("open conn_c");
            let snap_gen1 = conn_c.read_snapshot().expect("snap gen1");
            assert_eq!(snap_gen1.overlap_index().generation(), 1);
            assert_eq!(
                snap_gen1.domain_heads()[&fx.domains.late_overlap_domain].head_sequence,
                0
            );

            let auth_c = build_auth_request(
                &pair,
                &policy_late,
                "aud.late-overlap",
                &fx.destinations.late_overlap,
            );
            let hreq_c = HistoryQueryRequest::from_policy(
                &policy_late,
                "aud.late-overlap",
                "c.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_c = stage_candidate_for_store(
                &conn_c,
                &pair,
                &policy_late,
                &auth_c,
                &hreq_c,
                &queries[0],
                "ov-c",
            );
            let restricted_c = build_restricted_input(
                &fx.worked_trace,
                "C",
                BranchValueBasis::FrozenContributions,
            );
            let input_c = build_commit_input(
                "req.ov.C",
                "c.ken",
                &auth_c,
                &pair,
                &queries,
                &empty_labels,
                &hreq_c,
                &staged_c,
                Some(&restricted_c),
                &fx.worked_trace.cut_digest,
            );
            let preflight_c = conn_c
                .preflight_evaluate(&snap_gen1, &input_c)
                .expect("preflight C at gen1");
            assert_eq!(
                preflight_c.outcome().verdict(),
                ReleaseVerdict::Allow,
                "under gen1 disjoint index C must preflight Allow"
            );

            // Mid-evaluation: an independent admin connection inserts an overlap edge
            // linking aud.partner-a -> aud.late-overlap at overlap generation 2.
            let index_gen2 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 2,
                public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                audiences: vec![
                    make_audience("aud.partner-a", &[], &[&fx.domains.partner_a_domain], &[]),
                    make_audience(
                        "aud.late-overlap",
                        &[],
                        &[&fx.domains.late_overlap_domain],
                        &[],
                    ),
                ],
                edges: vec![OverlapEdge::Forwarding {
                    from_audience: "aud.partner-a".to_owned(),
                    to_audience: "aud.late-overlap".to_owned(),
                }],
            })
            .expect("gen2 index");
            admin_store
                .update_overlap_index(index_gen2)
                .expect("bump overlap index to gen2");

            // Notice late_overlap's own domain head is STILL 0!
            assert_eq!(
                admin_store
                    .read_snapshot()
                    .expect("post-gen2 snap")
                    .domain_heads()[&fx.domains.late_overlap_domain]
                    .head_sequence,
                0
            );

            // 1. FailOnConflict MUST reject the stale gen-1 snapshot with OverlapIndexGenerationChanged.
            let conflict_out = conn_c
                .commit_preflight(&preflight_c, &input_c, CommitConflictPolicy::FailOnConflict)
                .expect("commit_preflight FailOnConflict");
            match conflict_out {
                CommitOutcome::Conflict { reasons, .. } => {
                    assert!(
                        reasons.contains(&SnapshotConflictReason::OverlapIndexGenerationChanged {
                            snapshot_generation: 1,
                            current_generation: 2,
                        }),
                        "expected OverlapIndexGenerationChanged(1 -> 2), got: {reasons:?}"
                    );
                    assert!(
                        reasons.iter().any(|r| matches!(
                            r,
                            SnapshotConflictReason::OverlapIndexDigestChanged { .. }
                        )),
                        "expected OverlapIndexDigestChanged, got: {reasons:?}"
                    );
                }
                other => panic!("expected Conflict under FailOnConflict, got: {other:?}"),
            }

            // 2. Reevaluate MUST re-evaluate under gen 2, see A+B via forwarding, and Deny C!
            let reeval_out = conn_c
                .commit_preflight(
                    &preflight_c,
                    &input_c,
                    CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                )
                .expect("commit_preflight Reevaluate");
            match reeval_out {
                CommitOutcome::CommittedRefusal {
                    decision,
                    public_status,
                    trace,
                    ..
                } => {
                    assert_eq!(decision.verdict(), ReleaseVerdict::Deny);
                    assert_eq!(
                        public_status,
                        PublicReleaseStatus::Blocked {
                            code: RELEASE_BLOCKED_CODE,
                        }
                    );
                    assert_eq!(trace.attempts, 2);
                    assert_ne!(trace.conflicts.len(), 0);
                }
                other => {
                    panic!("expected CommittedRefusal(Deny) after overlap added, got: {other:?}")
                }
            }

            // Zero actionable intent and zero sink bytes for C.
            let mut sink_c = InstrumentedSink::new(&fx.destinations.late_overlap);
            let handoff_c = PublisherDeliveryWorker::new(conn_c.clone()).deliver_request(
                &HandoffRequest {
                    request_id: "req.ov.C".to_owned(),
                    auth_request: &auth_c,
                    expected_subject: ExpectedDeliverySubject::default(),
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 20,
                },
                &mut sink_c,
            );
            assert!(matches!(
                handoff_c,
                Err(DeliveryError::UnknownRequestId { .. })
            ));
            assert_eq!(sink_c.call_count(), 0);
            assert_eq!(sink_c.total_bytes_written(), 0);
            assert!(
                conn_c
                    .read_snapshot()
                    .expect("snap")
                    .delivery_intent_for_request("req.ov.C")
                    .is_none()
            );

            // Part B: Two-writer concurrent race where overlap is inserted AFTER both
            // writers complete preflight on gen 1 and BEFORE the start barrier releases!
            let tmp_b = TempStoreDir::new("boundary-overlap-added-race");
            let policy_b = build_policy(
                &pair,
                "policy.u11.ovrace.b",
                1,
                &fx.domains.partner_b_domain,
                "aud.partner-b",
                &fx.destinations.partner_b,
            );
            let index_race_gen1 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                audiences: vec![
                    make_audience(
                        "aud.partner-a",
                        &[],
                        &[&fx.domains.partner_a_domain],
                        &["grp.ab"],
                    ),
                    make_audience(
                        "aud.partner-b",
                        &[],
                        &[&fx.domains.partner_b_domain],
                        &["grp.ab"],
                    ),
                    make_audience(
                        "aud.late-overlap",
                        &[],
                        &[&fx.domains.late_overlap_domain],
                        &[],
                    ),
                ],
                edges: vec![],
            })
            .expect("race gen1");

            let mut cfg_b = StoreInitConfig::new(
                "store.u11.overlap-race",
                BTreeSet::from([ISSUER_ID.to_owned()]),
                vec![policy_a.clone(), policy_b.clone(), policy_late.clone()],
                index_race_gen1,
            );
            cfg_b.limits = concurrent_store_limits();
            let race_admin = PublisherStore::initialize(tmp_b.path(), cfg_b).expect("init race");
            race_admin.enable_publication().expect("enable race");

            // Commit & deliver A into aud.partner-a (visible to aud.partner-b, NOT yet to aud.late-overlap).
            let staged_a = stage_candidate_for_store(
                &race_admin,
                &pair,
                &policy_a,
                &auth_a,
                &hreq_a,
                &queries[0],
                "ovrace-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.ovrace.A",
                "a.ken",
                &auth_a,
                &pair,
                &queries,
                &empty_labels,
                &hreq_a,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let mut sink_a = InstrumentedSink::new(&fx.destinations.partner_a);
            assert!(matches!(
                PublisherDeliveryWorker::new(race_admin.clone())
                    .commit_and_deliver(&input_a, &mut sink_a)
                    .expect("deliver A")
                    .handoff(),
                Some(DeliveryHandoffOutcome::Delivered { .. })
            ));

            // 3-party barrier: Writer B, Writer C, and Admin.
            // Phase 1 barrier: B and C finish preflight on gen 1 -> notify Admin.
            // Admin updates overlap index to gen 2 linking aud.late-overlap into grp.ab.
            // Phase 2 barrier: Admin releases B and C to race commit_preflight!
            let preflight_done = Barrier::new(3);
            let overlap_injected = Barrier::new(3);
            let race_root = tmp_b.path();

            let (ev_b, ev_c) = std::thread::scope(|s| {
                let t_admin = s.spawn(|| {
                    preflight_done.wait();
                    let index_race_gen2 = OverlapIndex::from_spec(OverlapIndexSpec {
                        generation: 2,
                        public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                        audiences: vec![
                            make_audience(
                                "aud.partner-a",
                                &[],
                                &[&fx.domains.partner_a_domain],
                                &["grp.ab"],
                            ),
                            make_audience(
                                "aud.partner-b",
                                &[],
                                &[&fx.domains.partner_b_domain],
                                &["grp.ab"],
                            ),
                            make_audience(
                                "aud.late-overlap",
                                &[],
                                &[&fx.domains.late_overlap_domain],
                                &["grp.ab"],
                            ),
                        ],
                        edges: vec![],
                    })
                    .expect("race gen2");
                    let admin_conn =
                        PublisherStore::open_with_limits(race_root, concurrent_store_limits())
                            .expect("admin conn");
                    admin_conn
                        .update_overlap_index(index_race_gen2)
                        .expect("inject overlap gen2 during race");
                    overlap_injected.wait();
                });

                let t_b = s.spawn(|| {
                    run_independent_writer(
                        race_root,
                        "B",
                        "req.ovrace.B",
                        "b.ken",
                        "B",
                        &policy_b,
                        "aud.partner-b",
                        &fx.destinations.partner_b,
                        &pair,
                        &fx,
                        CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                        || {
                            preflight_done.wait();
                            overlap_injected.wait();
                        },
                    )
                });

                let t_c = s.spawn(|| {
                    run_independent_writer(
                        race_root,
                        "C",
                        "req.ovrace.C",
                        "c.ken",
                        "C",
                        &policy_late,
                        "aud.late-overlap",
                        &fx.destinations.late_overlap,
                        &pair,
                        &fx,
                        CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                        || {
                            preflight_done.wait();
                            overlap_injected.wait();
                        },
                    )
                });

                t_admin.join().expect("join admin");
                (t_b.join().expect("join B"), t_c.join().expect("join C"))
            });

            // Both writers MUST have observed overlap gen-1->gen-2 invalidation and re-evaluated!
            assert!(ev_b.conflict_count >= 1);
            assert!(ev_c.conflict_count >= 1);
            assert_eq!(ev_b.commit_attempts, 2);
            assert_eq!(ev_c.commit_attempts, 2);

            let delivered_total = usize::from(ev_b.delivered) + usize::from(ev_c.delivered);
            assert_eq!(
                delivered_total, 1,
                "mid-evaluation overlap injection must allow at most one conflicting delivery"
            );
            let loser = if ev_b.delivered { &ev_c } else { &ev_b };
            assert_eq!(loser.commit_outcome, "committed_deny");
            assert_eq!(loser.sink_call_count, 0);
            assert_eq!(loser.sink_bytes_written, 0);
            assert!(!loser.retained_actionable_intent);
            assert!(loser.loser_handoff_rejected_unknown_request);

            let reopened = PublisherStore::open_with_limits(race_root, concurrent_store_limits())
                .expect("reopen race");
            reopened
                .verify_integrity()
                .expect("integrity after overlap race");
            let snap_final = reopened.read_snapshot().expect("final snap");
            assert_eq!(snap_final.delivery_intents().len(), 2);
            let recon = PublisherDeliveryWorker::new(reopened)
                .reconcile_pending_deliveries()
                .expect("reconcile");
            assert_eq!(recon.recoverable_intents().len(), 0);
            assert_eq!(recon.delivered_intents().len(), 2);
        }

        #[test]
        fn exam_oracle_catches_double_delivery_stale_intent_and_shared_connection_defect() {
            // Oracle: evidence-exam.md §1.4 (negative control proving the oracle detects
            // failures) and flyingrobots/ken#116 Known failure modes ("A single shared
            // test connection can conceal a stale read").
            let fx = load_u11_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-oracle-negative-controls");
            let setup = init_store_and_deliver_a(
                tmp.path(),
                "store.u11.negcontrol",
                &fx,
                &pair,
                OverlapTopology::CollusionGroup,
                1,
            );

            // 1. Demonstrate WHY preflight alone without transactional commit_preflight
            // would allow BOTH B and C on a stale snapshot.
            let conn_b = PublisherStore::open_with_limits(tmp.path(), concurrent_store_limits())
                .expect("conn_b");
            let conn_c = PublisherStore::open_with_limits(tmp.path(), concurrent_store_limits())
                .expect("conn_c");
            let stale_snap_b = conn_b.read_snapshot().expect("snap_b");
            let stale_snap_c = conn_c.read_snapshot().expect("snap_c");
            assert_eq!(stale_snap_b.state_digest(), stale_snap_c.state_digest());

            let queries = [public_projection_query("ds.u11.neg")];
            let empty_labels = BTreeMap::new();
            let auth_b = build_auth_request(
                &pair,
                &setup.policy_b,
                "aud.partner-b",
                &fx.destinations.partner_b,
            );
            let hreq_b = HistoryQueryRequest::from_policy(
                &setup.policy_b,
                "aud.partner-b",
                "b.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_b = stage_candidate_for_store(
                &conn_b,
                &pair,
                &setup.policy_b,
                &auth_b,
                &hreq_b,
                &queries[0],
                "neg-b",
            );
            let restricted_b = build_restricted_input(
                &fx.worked_trace,
                "B",
                BranchValueBasis::FrozenContributions,
            );
            let input_b = build_commit_input(
                "req.neg.B",
                "b.ken",
                &auth_b,
                &pair,
                &queries,
                &empty_labels,
                &hreq_b,
                &staged_b,
                Some(&restricted_b),
                &fx.worked_trace.cut_digest,
            );

            let auth_c = build_auth_request(
                &pair,
                &setup.policy_c,
                "aud.partner-c",
                &fx.destinations.partner_c,
            );
            let hreq_c = HistoryQueryRequest::from_policy(
                &setup.policy_c,
                "aud.partner-c",
                "c.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_c = stage_candidate_for_store(
                &conn_c,
                &pair,
                &setup.policy_c,
                &auth_c,
                &hreq_c,
                &queries[0],
                "neg-c",
            );
            let restricted_c = build_restricted_input(
                &fx.worked_trace,
                "C",
                BranchValueBasis::FrozenContributions,
            );
            let input_c = build_commit_input(
                "req.neg.C",
                "c.ken",
                &auth_c,
                &pair,
                &queries,
                &empty_labels,
                &hreq_c,
                &staged_c,
                Some(&restricted_c),
                &fx.worked_trace.cut_digest,
            );

            let pre_b = conn_b
                .preflight_evaluate(&stale_snap_b, &input_b)
                .expect("pre_b");
            let pre_c = conn_c
                .preflight_evaluate(&stale_snap_c, &input_c)
                .expect("pre_c");
            assert_eq!(pre_b.outcome().verdict(), ReleaseVerdict::Allow);
            assert_eq!(pre_c.outcome().verdict(), ReleaseVerdict::Allow);

            // 2. Verify our independent exam oracle REJECTS every defect class!
            let domains = [
                fx.domains.partner_a_domain.as_str(),
                fx.domains.partner_b_domain.as_str(),
                fx.domains.partner_c_domain.as_str(),
            ];
            let valid_winner = WriterRaceEvidence {
                writer_label: "B".to_owned(),
                process_id: 1001,
                request_id: "req.neg.B".to_owned(),
                audience: "aud.partner-b".to_owned(),
                destination: fx.destinations.partner_b.clone(),
                starting_generation: 3,
                starting_state_digest: "a".repeat(64),
                starting_overlap_generation: 1,
                preflight_verdict: "Allow".to_owned(),
                commit_outcome: "committed_allow".to_owned(),
                commit_attempts: 1,
                conflict_count: 0,
                delivered: true,
                retained_actionable_intent: false,
                loser_handoff_rejected_unknown_request: false,
                sink_call_count: 1,
                sink_bytes_written: 100,
                expected_byte_len: 100,
                accepted_payload_sha256: Some("b".repeat(64)),
                expected_payload_sha256: "b".repeat(64),
                decision_digest: Some("d".repeat(64)),
                delivery_intent_id: Some("intent.b".to_owned()),
            };
            let valid_loser = WriterRaceEvidence {
                writer_label: "C".to_owned(),
                process_id: 1002,
                request_id: "req.neg.C".to_owned(),
                audience: "aud.partner-c".to_owned(),
                destination: fx.destinations.partner_c.clone(),
                starting_generation: 3,
                starting_state_digest: "a".repeat(64),
                starting_overlap_generation: 1,
                preflight_verdict: "Allow".to_owned(),
                commit_outcome: "committed_deny".to_owned(),
                commit_attempts: 2,
                conflict_count: 1,
                delivered: false,
                retained_actionable_intent: false,
                loser_handoff_rejected_unknown_request: true,
                sink_call_count: 0,
                sink_bytes_written: 0,
                expected_byte_len: 100,
                accepted_payload_sha256: None,
                expected_payload_sha256: "c".repeat(64),
                decision_digest: Some("e".repeat(64)),
                delivery_intent_id: None,
            };
            let valid_domains = BTreeMap::from([
                (fx.domains.partner_a_domain.clone(), 2),
                (fx.domains.partner_b_domain.clone(), 2),
                (fx.domains.partner_c_domain.clone(), 2),
            ]);

            // Control: valid transcript passes.
            let valid_tx = ConcurrentExamTranscript {
                schedule_name: "valid_control".to_owned(),
                writer_b: valid_winner.clone(),
                writer_c: valid_loser.clone(),
                final_domain_sequences: valid_domains.clone(),
                final_delivery_intent_count: 2,
                final_recoverable_intent_count: 0,
            };
            assert!(verify_concurrent_exam_invariants(&valid_tx, &domains, true).is_ok());

            // Defect 1: Double delivery (both B and C delivered).
            let mut double_delivery = valid_tx.clone();
            double_delivery.writer_c = valid_winner.clone();
            double_delivery.writer_c.writer_label = "C".to_owned();
            let err_double = verify_concurrent_exam_invariants(&double_delivery, &domains, true)
                .expect_err("oracle MUST reject double delivery");
            assert!(err_double.contains("expected exactly 1 conflicting delivery"));

            // Defect 2: Loser retains an actionable delivery intent.
            let mut stale_intent = valid_tx.clone();
            stale_intent.writer_c.retained_actionable_intent = true;
            let err_intent = verify_concurrent_exam_invariants(&stale_intent, &domains, true)
                .expect_err("oracle MUST reject retained actionable intent on loser");
            assert!(err_intent.contains("retained an actionable delivery intent"));

            // Defect 3: Non-shared starting snapshot (concealed stale read / sequential test).
            let mut diverged_snap = valid_tx.clone();
            diverged_snap.writer_c.starting_generation = 4;
            let err_snap = verify_concurrent_exam_invariants(&diverged_snap, &domains, true)
                .expect_err("oracle MUST reject non-shared starting snapshot");
            assert!(err_snap.contains("did not share a starting snapshot"));

            // Defect 4: Zero deliveries (liveness bug).
            let mut zero_delivery = valid_tx;
            zero_delivery.writer_b = valid_loser;
            zero_delivery.writer_b.writer_label = "B".to_owned();
            let err_zero = verify_concurrent_exam_invariants(&zero_delivery, &domains, true)
                .expect_err("oracle MUST reject zero deliveries");
            assert!(err_zero.contains("expected exactly 1 conflicting delivery"));
        }

        #[test]
        fn stress_randomized_scheduling_concurrent_writers_never_double_deliver() {
            // Oracle: flyingrobots/ken#116 Fuzz and stress + TESTING-advanced.md.
            // Seeded deterministic randomized scheduling across independent connections,
            // multiple overlap topologies, and separate counting sinks.
            let fx = load_u11_fixture();
            let pair = load_dc03_catalog_pair();
            let seed = fx.stress_config.seed;
            let mut rng = seed;
            let overlapping_domains = [
                fx.domains.partner_a_domain.as_str(),
                fx.domains.partner_b_domain.as_str(),
                fx.domains.partner_c_domain.as_str(),
            ];
            let topologies = [
                OverlapTopology::CollusionGroup,
                OverlapTopology::DirectedForwarding,
                OverlapTopology::AliasAndCollusion,
            ];

            let mut b_wins = 0usize;
            let mut c_wins = 0usize;

            for round in 0..fx.stress_config.threaded_rounds {
                let topo_idx = usize::try_from(xorshift64(&mut rng) % 3).expect("idx");
                let topology = topologies[topo_idx];
                let policy_rev = (xorshift64(&mut rng) % 4) + 1;
                let yield_b = usize::try_from(xorshift64(&mut rng) % 12).expect("yield_b");
                let yield_c = usize::try_from(xorshift64(&mut rng) % 12).expect("yield_c");

                let tmp = TempStoreDir::new(&format!("stress-thread-r{round}"));
                let setup = init_store_and_deliver_a(
                    tmp.path(),
                    &format!("store.u11.stress.r{round}"),
                    &fx,
                    &pair,
                    topology,
                    policy_rev,
                );

                let barrier = Barrier::new(2);
                let root_path = tmp.path();
                let req_b = format!("req.u11.stress.r{round}.B");
                let req_c = format!("req.u11.stress.r{round}.C");

                let (ev_b, ev_c) = std::thread::scope(|s| {
                    let t_b = s.spawn(|| {
                        run_independent_writer(
                            root_path,
                            "B",
                            &req_b,
                            "b.ken",
                            "B",
                            &setup.policy_b,
                            "aud.partner-b",
                            &fx.destinations.partner_b,
                            &pair,
                            &fx,
                            CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                            || {
                                barrier.wait();
                                for _ in 0..yield_b {
                                    std::thread::yield_now();
                                }
                            },
                        )
                    });
                    let t_c = s.spawn(|| {
                        run_independent_writer(
                            root_path,
                            "C",
                            &req_c,
                            "c.ken",
                            "C",
                            &setup.policy_c,
                            "aud.partner-c",
                            &fx.destinations.partner_c,
                            &pair,
                            &fx,
                            CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                            || {
                                barrier.wait();
                                for _ in 0..yield_c {
                                    std::thread::yield_now();
                                }
                            },
                        )
                    });
                    (t_b.join().expect("join B"), t_c.join().expect("join C"))
                });

                let transcript = collect_final_transcript(
                    root_path,
                    &format!("stress_seed_{seed}_round_{round}"),
                    ev_b,
                    ev_c,
                );
                let winner =
                    verify_concurrent_exam_invariants(&transcript, &overlapping_domains, true)
                        .unwrap_or_else(|e| {
                            panic!("stress seed={seed} round={round} topo={topology:?} failed: {e}")
                        });

                if winner == "B" {
                    b_wins += 1;
                } else {
                    c_wins += 1;
                }
            }

            assert_eq!(b_wins + c_wins, fx.stress_config.threaded_rounds);
        }

        #[test]
        fn stress_distinct_process_connections_with_randomized_scheduling_under_bounded_timeout() {
            // Oracle: flyingrobots/ken#116 Fuzz and stress ("Repeat with randomized
            // scheduling and distinct process connections under a bounded timeout").
            // Spawns two genuine independent OS child processes per round with a cross-
            // process readiness barrier and bounded per-round timeout.
            let fx = load_u11_fixture();
            let pair = load_dc03_catalog_pair();
            let current_exe = std::env::current_exe().expect("current test executable path");
            let seed = fx.stress_config.seed ^ 0x55AA_1160_0000_0001;
            let mut rng = seed;
            let timeout = Duration::from_millis(fx.stress_config.bounded_timeout_ms);
            let overlapping_domains = [
                fx.domains.partner_a_domain.as_str(),
                fx.domains.partner_b_domain.as_str(),
                fx.domains.partner_c_domain.as_str(),
            ];
            let topologies = [
                OverlapTopology::CollusionGroup,
                OverlapTopology::DirectedForwarding,
            ];

            for round in 0..fx.stress_config.process_rounds {
                let topology = topologies[round % topologies.len()];
                let yield_b = usize::try_from(xorshift64(&mut rng) % 16).expect("yield_b");
                let yield_c = usize::try_from(xorshift64(&mut rng) % 16).expect("yield_c");

                let tmp = TempStoreDir::new(&format!("stress-proc-r{round}"));
                let store_dir = tmp.path().join("store");
                let barrier_dir = tmp.path().join("barrier");
                fs::create_dir_all(&barrier_dir).expect("create barrier dir");

                let setup = init_store_and_deliver_a(
                    &store_dir,
                    &format!("store.u11.proc.r{round}"),
                    &fx,
                    &pair,
                    topology,
                    1,
                );

                let result_b = tmp.path().join("result_b.json");
                let result_c = tmp.path().join("result_c.json");
                let ready_b = barrier_dir.join("ready.B");
                let ready_c = barrier_dir.join("ready.C");
                let go_file = barrier_dir.join("go");
                let deadline = Instant::now() + timeout;

                let spawn_worker = |role: &str, yields: usize, result_path: &Path| -> ChildGuard {
                    let stdout_log = tmp.path().join(format!("round-{round}-{role}.stdout.log"));
                    let stderr_log = tmp.path().join(format!("round-{round}-{role}.stderr.log"));
                    let mut cmd = Command::new(&current_exe);
                    cmd.arg("--exact")
                        .arg("process_worker::ken_u11_process_worker_entrypoint")
                        .arg("--nocapture")
                        .env("KEN_U11_CHILD_ROLE", role)
                        .env("KEN_U11_STORE_DIR", &store_dir)
                        .env("KEN_U11_BARRIER_DIR", &barrier_dir)
                        .env("KEN_U11_RESULT_FILE", result_path)
                        .env("KEN_U11_YIELD_COUNT", yields.to_string())
                        .env("KEN_U11_ROUND", round.to_string())
                        .env(
                            "KEN_U11_TIMEOUT_MS",
                            fx.stress_config.bounded_timeout_ms.to_string(),
                        );
                    ChildGuard::spawn(
                        &mut cmd,
                        format!("round-{round}-{role}"),
                        stdout_log,
                        stderr_log,
                    )
                };

                // Declare ChildGuards after `tmp` so Rust drops (kills and reaps) both
                // child processes before `TempStoreDir::drop` deletes `tmp.path()`.
                let mut child_b = spawn_worker("B", yield_b, &result_b);
                let mut child_c = spawn_worker("C", yield_c, &result_c);

                // Wait until BOTH distinct OS processes have read the shared post-A
                // snapshot and completed preflight_evaluate before releasing the barrier.
                wait_for_children_ready(
                    &mut [(&mut child_b, &ready_b), (&mut child_c, &ready_c)],
                    deadline,
                    &format!("round {round} child processes B and C ready at barrier"),
                )
                .unwrap_or_else(|e| panic!("round {round} (seed={seed}): {e}"));

                // Release both OS processes simultaneously!
                let go_tmp = barrier_dir.join("go.tmp");
                fs::write(&go_tmp, b"go\n").expect("write go.tmp");
                fs::rename(&go_tmp, &go_file).expect("atomic publish go barrier");

                let status_b = child_b
                    .wait_with_timeout(deadline)
                    .unwrap_or_else(|e| panic!("round {round} (seed={seed}): {e}"));
                let status_c = child_c
                    .wait_with_timeout(deadline)
                    .unwrap_or_else(|e| panic!("round {round} (seed={seed}): {e}"));
                assert!(
                    status_b.success(),
                    "child process B failed in round {round} (seed={seed}): {status_b}\n{}",
                    child_b.format_logs()
                );
                assert!(
                    status_c.success(),
                    "child process C failed in round {round} (seed={seed}): {status_c}\n{}",
                    child_c.format_logs()
                );

                let ev_b: WriterRaceEvidence = serde_json::from_str(
                    &fs::read_to_string(&result_b).expect("read child B evidence"),
                )
                .expect("parse child B evidence");
                let ev_c: WriterRaceEvidence = serde_json::from_str(
                    &fs::read_to_string(&result_c).expect("read child C evidence"),
                )
                .expect("parse child C evidence");

                // Prove genuine distinct OS process connections!
                let parent_pid = std::process::id();
                assert_ne!(
                    ev_b.process_id, ev_c.process_id,
                    "writers must execute in distinct OS processes"
                );
                assert_ne!(ev_b.process_id, parent_pid);
                assert_ne!(ev_c.process_id, parent_pid);
                assert_eq!(ev_b.starting_generation, setup.post_a_generation);
                assert_eq!(ev_c.starting_generation, setup.post_a_generation);
                assert_eq!(ev_b.starting_state_digest, setup.post_a_state_digest);
                assert_eq!(ev_c.starting_state_digest, setup.post_a_state_digest);

                let transcript = collect_final_transcript(
                    &store_dir,
                    &format!("distinct_proc_seed_{seed}_round_{round}"),
                    ev_b,
                    ev_c,
                );
                let winner = verify_concurrent_exam_invariants(
                    &transcript,
                    &overlapping_domains,
                    true,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "distinct-process seed={seed} round={round} topo={topology:?} failed: {e}"
                    )
                });
                assert!(winner == "B" || winner == "C");
            }
        }

        #[test]
        fn child_readiness_wait_fails_fast_on_early_exit_with_logs_and_guard_kills_live_sibling_on_drop()
         {
            // Oracle: U11 harness negative control (F-4/R-4).
            // Verifies that (1) an immediately-crashing child fails the readiness
            // barrier well before the 20s timeout with exit status + stdout/stderr
            // log contents, and (2) dropping the still-running sibling's ChildGuard
            // kills and reaps it immediately without leaking an orphan process.
            let current_exe = std::env::current_exe().expect("current test executable path");
            let tmp = TempStoreDir::new("harness-early-exit");
            let barrier_dir = tmp.path().join("barrier");
            fs::create_dir_all(&barrier_dir).expect("create barrier dir");

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback hold listener");
            listener
                .set_nonblocking(true)
                .expect("set nonblocking on hold listener");
            let hold_addr = listener.local_addr().expect("listener local addr");

            let ready_hold = barrier_dir.join("ready.hold");
            let ready_crash = barrier_dir.join("ready.crash");

            let mut hold_cmd = Command::new(&current_exe);
            hold_cmd
                .arg("--exact")
                .arg("process_worker::ken_u11_process_worker_entrypoint")
                .arg("--nocapture")
                .env("KEN_U11_CHILD_ROLE", "HARNESS_HOLD_UNTIL_GO")
                .env("KEN_U11_BARRIER_DIR", &barrier_dir)
                .env("KEN_U11_HOLD_TCP_ADDR", hold_addr.to_string())
                .env("KEN_U11_TIMEOUT_MS", "20000");
            let mut child_hold = ChildGuard::spawn(
                &mut hold_cmd,
                "harness-hold",
                tmp.path().join("harness-hold.stdout.log"),
                tmp.path().join("harness-hold.stderr.log"),
            );

            // Wait until the live sibling connects and reaches the barrier so we
            // know it is alive and blocked waiting on `go` for up to 20s.
            let setup_deadline = Instant::now() + Duration::from_secs(10);
            let mut peer_stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if let Some(status) = child_hold.try_wait().expect("try_wait hold child") {
                            panic!(
                                "hold sibling exited before connecting: {status}\n{}",
                                child_hold.format_logs()
                            );
                        }
                        assert!(
                            Instant::now() < setup_deadline,
                            "timed out waiting for hold sibling TCP connection\n{}",
                            child_hold.format_logs()
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(err) => panic!("accept hold sibling TCP connection: {err}"),
                }
            };
            wait_for_children_ready(
                &mut [(&mut child_hold, &ready_hold)],
                setup_deadline,
                "hold sibling ready at barrier",
            )
            .unwrap_or_else(|e| panic!("{e}"));

            let mut crash_cmd = Command::new(&current_exe);
            crash_cmd
                .arg("--exact")
                .arg("process_worker::ken_u11_process_worker_entrypoint")
                .arg("--nocapture")
                .env("KEN_U11_CHILD_ROLE", "HARNESS_EARLY_EXIT");
            let mut child_crash = ChildGuard::spawn(
                &mut crash_cmd,
                "harness-early-exit",
                tmp.path().join("harness-early-exit.stdout.log"),
                tmp.path().join("harness-early-exit.stderr.log"),
            );

            let start = Instant::now();
            let full_timeout_deadline = start + Duration::from_secs(20);
            let err = wait_for_children_ready(
                &mut [
                    (&mut child_crash, &ready_crash),
                    (&mut child_hold, &ready_hold),
                ],
                full_timeout_deadline,
                "early-exit readiness negative control",
            )
            .expect_err("early-exiting child must fail readiness wait immediately");
            let elapsed = start.elapsed();

            assert!(
                elapsed < Duration::from_secs(5),
                "early exit must be detected well before the 20s timeout (elapsed={elapsed:?}): {err}"
            );
            assert!(
                err.contains("exited early"),
                "error must report early exit: {err}"
            );
            assert!(
                err.contains("harness-early-exit"),
                "error must identify failed child label: {err}"
            );
            assert!(
                err.contains("ken-u11-early-exit-stdout-marker"),
                "error must include captured stdout log: {err}"
            );
            assert!(
                err.contains("ken-u11-early-exit-stderr-marker"),
                "error must include captured stderr log: {err}"
            );

            // Dropping the still-running sibling's ChildGuard must kill and reap it
            // immediately, closing its held loopback socket without waiting 20s.
            let drop_start = Instant::now();
            drop(child_hold);
            drop(child_crash);
            assert!(
                drop_start.elapsed() < Duration::from_secs(5),
                "dropping ChildGuard must kill and reap live child immediately"
            );

            // Accepted sockets can inherit nonblocking mode from the listener.
            // Let the read timeout bound the wait for the peer close.
            peer_stream
                .set_nonblocking(false)
                .expect("set blocking mode on sibling peer socket");
            peer_stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout on sibling peer socket");
            let mut buf = [0u8; 16];
            match peer_stream.read(&mut buf) {
                Ok(0) => {}
                Err(read_err)
                    if matches!(
                        read_err.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::BrokenPipe
                            | ErrorKind::UnexpectedEof
                    ) => {}
                other => panic!(
                    "expected sibling TCP socket to close immediately after ChildGuard::drop, got: {other:?}"
                ),
            }
        }

        #[test]
        fn child_guard_file_backed_stdio_handles_large_output_without_pipe_deadlock() {
            // Oracle: U11 harness negative control (F-4/R-4).
            // Writing 256 KiB each to stdout and stderr exceeds OS pipe buffer sizes
            // (64 KiB on Linux, 16-64 KiB on macOS) and would deadlock unread
            // `Stdio::piped()`. File-backed `ChildGuard` logs must complete promptly.
            let current_exe = std::env::current_exe().expect("current test executable path");
            let tmp = TempStoreDir::new("harness-loud-stdio");
            let barrier_dir = tmp.path().join("barrier");
            fs::create_dir_all(&barrier_dir).expect("create barrier dir");

            let stdout_log = tmp.path().join("loud.stdout.log");
            let stderr_log = tmp.path().join("loud.stderr.log");
            let ready_loud = barrier_dir.join("ready.loud");
            let go_file = barrier_dir.join("go");
            let deadline = Instant::now() + Duration::from_secs(10);

            let mut cmd = Command::new(&current_exe);
            cmd.arg("--exact")
                .arg("process_worker::ken_u11_process_worker_entrypoint")
                .arg("--nocapture")
                .env("KEN_U11_CHILD_ROLE", "HARNESS_LOUD_OUTPUT")
                .env("KEN_U11_BARRIER_DIR", &barrier_dir)
                .env("KEN_U11_TIMEOUT_MS", "10000");

            let mut child = ChildGuard::spawn(
                &mut cmd,
                "harness-loud",
                stdout_log.clone(),
                stderr_log.clone(),
            );

            wait_for_children_ready(
                &mut [(&mut child, &ready_loud)],
                deadline,
                "loud stdio child ready at barrier",
            )
            .unwrap_or_else(|e| panic!("{e}"));

            let go_tmp = barrier_dir.join("go.tmp");
            fs::write(&go_tmp, b"go\n").expect("write go.tmp");
            fs::rename(&go_tmp, &go_file).expect("publish go barrier");

            let status = child
                .wait_with_timeout(deadline)
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(
                status.success(),
                "loud stdio child failed: {status}\n{}",
                child.format_logs()
            );

            let stdout_len = fs::metadata(&stdout_log)
                .expect("stat loud stdout log")
                .len();
            let stderr_len = fs::metadata(&stderr_log)
                .expect("stat loud stderr log")
                .len();
            assert!(
                stdout_len >= 256 * 1024,
                "expected >= 256 KiB captured stdout, got {stdout_len}"
            );
            assert!(
                stderr_len >= 256 * 1024,
                "expected >= 256 KiB captured stderr, got {stderr_len}"
            );
        }
    }
}

mod process_worker {
    use std::fs;
    use std::io::Write;
    use std::net::TcpStream;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use ken_bundle::publisher::CommitConflictPolicy;

    use super::ken_u11_contract::{
        build_policy, load_dc03_catalog_pair, load_u11_fixture, run_independent_writer, wait_until,
    };

    #[test]
    fn ken_u11_process_worker_entrypoint() {
        let fx = load_u11_fixture();
        let Ok(role) = std::env::var("KEN_U11_CHILD_ROLE") else {
            // Direct invocation under normal `cargo test`: validate fixture invariants.
            assert_eq!(fx.fixture_version, "ken.dc06-concurrent-release-fixture/v1");
            assert_eq!(fx.probe, "DC06");
            assert_eq!(fx.card, "U11");
            assert_eq!(fx.serial_schedules.len(), 2);
            return;
        };

        if role == "HARNESS_EARLY_EXIT" {
            let mut stdout = std::io::stdout().lock();
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stdout, "ken-u11-early-exit-stdout-marker");
            let _ = stdout.flush();
            let _ = writeln!(stderr, "ken-u11-early-exit-stderr-marker");
            let _ = stderr.flush();
            panic!("synthetic early exit before readiness barrier");
        }

        if role == "HARNESS_HOLD_UNTIL_GO" {
            let barrier_dir =
                PathBuf::from(std::env::var("KEN_U11_BARRIER_DIR").expect("BARRIER_DIR"));
            let hold_addr = std::env::var("KEN_U11_HOLD_TCP_ADDR").expect("HOLD_TCP_ADDR");
            let timeout_ms: u64 = std::env::var("KEN_U11_TIMEOUT_MS")
                .expect("TIMEOUT_MS")
                .parse()
                .expect("parse timeout_ms");
            let _held_stream = TcpStream::connect(&hold_addr).expect("connect hold tcp listener");
            let ready_tmp = barrier_dir.join("ready.hold.tmp");
            let ready_file = barrier_dir.join("ready.hold");
            fs::write(&ready_tmp, format!("pid={}\n", std::process::id()))
                .expect("write ready.hold tmp");
            fs::rename(&ready_tmp, &ready_file).expect("publish ready.hold");
            let go_file = barrier_dir.join("go");
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            wait_until(
                deadline,
                || go_file.exists(),
                "harness hold worker waiting for go barrier",
            );
            return;
        }

        if role == "HARNESS_LOUD_OUTPUT" {
            let barrier_dir =
                PathBuf::from(std::env::var("KEN_U11_BARRIER_DIR").expect("BARRIER_DIR"));
            let timeout_ms: u64 = std::env::var("KEN_U11_TIMEOUT_MS")
                .expect("TIMEOUT_MS")
                .parse()
                .expect("parse timeout_ms");
            // 256 KiB exceeds both Linux (64 KiB) and macOS (16-64 KiB) pipe buffers.
            let chunk = "X".repeat(1024);
            {
                let mut stdout = std::io::stdout().lock();
                let mut stderr = std::io::stderr().lock();
                for _ in 0..256 {
                    writeln!(stdout, "{chunk}").expect("write loud stdout");
                    writeln!(stderr, "{chunk}").expect("write loud stderr");
                }
                stdout.flush().expect("flush loud stdout");
                stderr.flush().expect("flush loud stderr");
            }
            let ready_tmp = barrier_dir.join("ready.loud.tmp");
            let ready_file = barrier_dir.join("ready.loud");
            fs::write(&ready_tmp, format!("pid={}\n", std::process::id()))
                .expect("write ready.loud tmp");
            fs::rename(&ready_tmp, &ready_file).expect("publish ready.loud");
            let go_file = barrier_dir.join("go");
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            wait_until(
                deadline,
                || go_file.exists(),
                "harness loud worker waiting for go barrier",
            );
            return;
        }

        let store_dir = PathBuf::from(std::env::var("KEN_U11_STORE_DIR").expect("STORE_DIR"));
        let barrier_dir = PathBuf::from(std::env::var("KEN_U11_BARRIER_DIR").expect("BARRIER_DIR"));
        let result_file = PathBuf::from(std::env::var("KEN_U11_RESULT_FILE").expect("RESULT_FILE"));
        let yield_count: usize = std::env::var("KEN_U11_YIELD_COUNT")
            .expect("YIELD_COUNT")
            .parse()
            .expect("parse yield count");
        let round = std::env::var("KEN_U11_ROUND").expect("ROUND");
        let timeout_ms: u64 = std::env::var("KEN_U11_TIMEOUT_MS")
            .expect("TIMEOUT_MS")
            .parse()
            .expect("parse timeout_ms");

        let pair = load_dc03_catalog_pair();
        let (policy_id, domain, audience, destination, artifact_name) = match role.as_str() {
            "B" => (
                "policy.u11.partner-b",
                fx.domains.partner_b_domain.as_str(),
                "aud.partner-b",
                fx.destinations.partner_b.as_str(),
                "b.ken",
            ),
            "C" => (
                "policy.u11.partner-c",
                fx.domains.partner_c_domain.as_str(),
                "aud.partner-c",
                fx.destinations.partner_c.as_str(),
                "c.ken",
            ),
            other => panic!("unexpected KEN_U11_CHILD_ROLE={other:?}"),
        };
        let policy = build_policy(&pair, policy_id, 1, domain, audience, destination);
        let req_id = format!("req.u11.proc.r{round}.{role}");
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);

        let evidence = run_independent_writer(
            &store_dir,
            &role,
            &req_id,
            artifact_name,
            &role,
            &policy,
            audience,
            destination,
            &pair,
            &fx,
            CommitConflictPolicy::Reevaluate { max_attempts: 2 },
            || {
                let ready_tmp = barrier_dir.join(format!("ready.{role}.tmp"));
                let ready_file = barrier_dir.join(format!("ready.{role}"));
                fs::write(&ready_tmp, format!("pid={}\n", std::process::id()))
                    .expect("write ready tmp");
                fs::rename(&ready_tmp, &ready_file).expect("publish ready file");

                let go_file = barrier_dir.join("go");
                wait_until(
                    deadline,
                    || go_file.exists(),
                    &format!("child {role} waiting for cross-process go barrier"),
                );
                for _ in 0..yield_count {
                    std::thread::yield_now();
                }
            },
        );

        let encoded = serde_json::to_string_pretty(&evidence).expect("serialize writer evidence");
        let tmp_result = result_file.with_extension("json.tmp");
        fs::write(&tmp_result, encoded).expect("write result tmp");
        fs::rename(&tmp_result, &result_file).expect("atomic publish result file");
    }
}
