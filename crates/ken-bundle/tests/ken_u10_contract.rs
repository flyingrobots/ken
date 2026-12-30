//! Contract tests for `U10` — Recover interrupted handoffs without forgetting disclosures
//! (`RFC 12` §5–§6, `DC07`, `flyingrobots/ken#115`).
//!
//! Structured into `ken_u10_contract::golden` and `ken_u10_contract::boundary` so:
//! - `cargo test -p ken-bundle --test ken_u10_contract`
//! - `cargo test -p ken-bundle --test ken_u10_contract ken_u10_contract::golden`
//! - `cargo test -p ken-bundle --test ken_u10_contract ken_u10_contract::boundary`
//!
//! execute the exact acceptance probes for `flyingrobots/ken#115`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_u10_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ken_bundle::publisher::{
        AmbiguousCommitResolution, AnalysisLimits, AudienceRecord, AuthReason, BranchValueBasis,
        CandidateCellComponent, CandidateCellRole, CandidateQuerySpec, CatalogPairBinding,
        CellResolutionRequest, CheckedCellContributions, CommitAndDeliverOutcome,
        CommitCandidateInput, CommitOutcome, CommitStatement, ContributionBounds,
        ContributionRecord, DELIVERY_INTENT_DOMAIN, DISCLOSURE_RULE_VERSION, DOMAIN_HEAD_DOMAIN,
        DeliveryAttemptKind, DeliveryAttemptRecord, DeliveryError, DeliveryHandoffOutcome,
        DeliveryIntentState, DeliveryRequestIdentity, DisclosureClassifier, DisclosureContext,
        EXPOSURE_RECORD_DOMAIN, EffectiveInterval, ExactContributionBounds,
        ExpectedDeliverySubject, FaultPlan, FieldClassification, GrantEffect, HandoffRequest,
        HistoryAvailability, HistoryQueryRequest, HistoryResolutionOutcome, HistoryWatermarkCheck,
        InstrumentedSink, IntegrityViolation, OverlapEdge, OverlapIndex, OverlapIndexSpec,
        OverlapResolution, PUBLISHER_STORE_FORMAT_VERSION, PUBLISHER_STORE_MAGIC,
        PreaggregationMode, ProtectionUnitSpec, PublicReleaseStatus, PublisherDeliveryWorker,
        PublisherStore, QueryAccessState, RELEASE_BLOCKED_CODE, RELEASE_DECISION_DOMAIN,
        RELEASE_DECISION_SUBJECT_DOMAIN, RELEASE_DECISION_VERSION, ReauthorizationBlockReason,
        ReconciledIntentClassification, ReleaseAuthRequest, ReleaseAuthorizer,
        ReleaseCoverageBinding, ReleaseGrant, ReleaseMode, ReleasePolicy, ReleasePolicySpec,
        ReleaseVerdict, RendererApproval, RestrictedAggregateRules, RestrictedCompositionInput,
        STORE_HEAD_DOMAIN, STORE_STATE_DOMAIN, STORE_TX_DOMAIN, SeparationEvidence,
        SessionExportState, SinkFaultAction, SourceFanout, StagedCandidateInput, StagedCarrierKind,
        StagedPublicationCandidate, StagingLimits, StagingOutcome, StagingRequest, StagingTarget,
        StoreError, StoreInitConfig, SubjectMismatchKind, TrustedPolicyRegistry, UnitKeyValue,
        UnitMapping, UnitResolutionOutcome, resolve_cell_contributions, resolve_history_snapshot,
        stage_publication,
    };
    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, PortableBundleV2,
        export_bundle_v2,
    };
    use ken_canon::{canonicalize_value_jcs, domain_digest_hex};
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, ProjectedField, QueryIr,
        QueryNode, RelationRef, SemanticType,
    };
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};
    use sha2::{Digest, Sha256};

    const ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
    const EVAL_EPOCH_SECS: i64 = 1_775_000_000;
    const INTERVAL_START: i64 = 1_770_000_000;
    const INTERVAL_END: i64 = 1_790_000_000;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempStoreDir {
        path: PathBuf,
    }

    impl TempStoreDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("ken-u10-{label}-{pid}-{seq}"));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            Self { path }
        }

        fn path(&self) -> &Path {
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

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct UnitPairFixture {
        unit: String,
        contribution: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CandidateFixture {
        cell_id: String,
        expected_sum: String,
        unit_indices: Vec<usize>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WorkedTraceFixture {
        cut_digest: String,
        measure_name: String,
        time_basis: String,
        unit_domain: String,
        unit_key_fields: Vec<String>,
        min_distinct_units: u64,
        min_minor_units: String,
        max_minor_units: String,
        units: Vec<UnitPairFixture>,
        candidates: BTreeMap<String, CandidateFixture>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[expect(
        clippy::struct_field_names,
        reason = "field names match camelCase keys in fixtures/publisher/dc07_delivery_recovery_cases.json"
    )]
    struct DomainsFixture {
        public_domain: String,
        partner_a_domain: String,
        partner_b_domain: String,
        partner_c_domain: String,
        disjoint_domain: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DestinationsFixture {
        primary: String,
        alternate: String,
        public_cdn: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct InterruptionScenarioFixture {
        name: String,
        interrupt_at_bytes: usize,
        receipt_unknown: bool,
        expected_exposure_count_after_interrupt: usize,
        expected_exposure_count_after_retry: usize,
        expected_attempt_count_after_retry: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct StressConfigFixture {
        seed: u64,
        random_boundary_samples: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Dc07DeliveryRecoveryFixture {
        worked_trace: WorkedTraceFixture,
        domains: DomainsFixture,
        destinations: DestinationsFixture,
        interruption_scenarios: Vec<InterruptionScenarioFixture>,
        stress_config: StressConfigFixture,
    }

    fn load_u10_fixture() -> Dc07DeliveryRecoveryFixture {
        let path = repo_root().join("fixtures/publisher/dc07_delivery_recovery_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc07_delivery_recovery_cases.json");
        serde_json::from_str(&raw).expect("parse dc07_delivery_recovery_cases.json")
    }

    fn load_dc03_catalog_pair() -> CheckedCatalogPair {
        let base =
            fs::read_to_string(repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json"))
                .expect("read dc03 base catalog");
        let comp = fs::read_to_string(
            repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json"),
        )
        .expect("read dc03 companion catalog");
        load_checked_catalog_pair_json(&base, &comp).expect("load checked catalog pair")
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

    fn make_audience(id: &str, domains: &[&str], collusion_groups: &[&str]) -> AudienceRecord {
        AudienceRecord {
            audience_id: id.to_owned(),
            aliases: BTreeSet::new(),
            composition_domains: domains.iter().map(|s| (*s).to_owned()).collect(),
            collusion_groups: collusion_groups.iter().map(|s| (*s).to_owned()).collect(),
            policy_namespaces: BTreeSet::from([format!("ns.{id}")]),
            separation: verified(id),
        }
    }

    fn build_policy(
        pair: &CheckedCatalogPair,
        policy_id: &str,
        revision: u64,
        composition_domain: &str,
        audiences: &[&str],
        extra_deny_grant: Option<ReleaseGrant>,
        review_triggers: BTreeSet<String>,
    ) -> ReleasePolicy {
        build_policy_with_min_distinct(
            pair,
            policy_id,
            revision,
            composition_domain,
            audiences,
            5,
            extra_deny_grant,
            review_triggers,
        )
    }

    fn build_policy_with_min_distinct(
        pair: &CheckedCatalogPair,
        policy_id: &str,
        revision: u64,
        composition_domain: &str,
        audiences: &[&str],
        min_distinct_units: u64,
        extra_deny_grant: Option<ReleaseGrant>,
        review_triggers: BTreeSet<String>,
    ) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair binding");
        let effective_interval =
            EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
        let bounds = ContributionBounds::new(0, 50).expect("contribution bounds");
        let restricted =
            RestrictedAggregateRules::new(min_distinct_units, bounds).expect("restricted rules");

        let mut grants = Vec::new();
        for audience in audiences {
            grants.push(ReleaseGrant {
                grant_id: format!("grant.restricted.{audience}"),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::RestrictedAggregate,
                principals: BTreeSet::from(["analyst.alice".to_owned()]),
                audience: (*audience).to_owned(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: "dest.partner-sftp".to_owned(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair: catalog_pair.clone(),
                scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                allowed_fields: BTreeSet::from(["display_name".to_owned()]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            });
            grants.push(ReleaseGrant {
                grant_id: format!("grant.restricted.alt.{audience}"),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::RestrictedAggregate,
                principals: BTreeSet::from(["analyst.alice".to_owned()]),
                audience: (*audience).to_owned(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: "dest.partner-portal".to_owned(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair: catalog_pair.clone(),
                scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                allowed_fields: BTreeSet::from(["display_name".to_owned()]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            });
            grants.push(ReleaseGrant {
                grant_id: format!("grant.public.{audience}"),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::PublicMaterial,
                principals: BTreeSet::from(["analyst.alice".to_owned()]),
                audience: (*audience).to_owned(),
                purpose: "purpose.public-report".to_owned(),
                destination: "dest.public-cdn".to_owned(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair: catalog_pair.clone(),
                scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                allowed_fields: BTreeSet::from(["display_name".to_owned()]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            });
        }
        if let Some(deny) = extra_deny_grant {
            grants.push(deny);
        }

        ReleasePolicy::from_spec(ReleasePolicySpec {
            version: "ken.release-policy/v1".to_owned(),
            policy_id: policy_id.to_owned(),
            revision,
            issuer: ISSUER_ID.to_owned(),
            effective_interval,
            permitted_principals: BTreeSet::from(["analyst.alice".to_owned()]),
            permitted_audiences: audiences.iter().map(|s| (*s).to_owned()).collect(),
            permitted_purposes: BTreeSet::from([
                "purpose.partner-aggregate".to_owned(),
                "purpose.public-report".to_owned(),
            ]),
            permitted_destinations: BTreeSet::from([
                "dest.partner-sftp".to_owned(),
                "dest.partner-portal".to_owned(),
                "dest.public-cdn".to_owned(),
            ]),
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
            review_triggers,
            analysis_limits: default_limits(),
            field_classifications: BTreeMap::from([(
                "display_name".to_owned(),
                FieldClassification::Public,
            )]),
            grants,
        })
        .expect("valid release policy")
    }

    fn public_projection_query(dataset_id: &str) -> CandidateQuerySpec {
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

    fn build_auth_request(
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        audience: &str,
        mode: ReleaseMode,
        destination: &str,
    ) -> ReleaseAuthRequest {
        let purpose = match mode {
            ReleaseMode::PublicMaterial => "purpose.public-report",
            ReleaseMode::RestrictedAggregate | ReleaseMode::FullDisclosure => {
                "purpose.partner-aggregate"
            }
        };
        ReleaseAuthRequest {
            policy_id: policy.policy_id().to_owned(),
            policy_revision: policy.revision(),
            principal: "analyst.alice".to_owned(),
            audience: audience.to_owned(),
            purpose: purpose.to_owned(),
            destination: destination.to_owned(),
            operation: "export_bundle".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair"),
            provider_namespace: "parley.synthetic".to_owned(),
            scope: "ClinicRoster".to_owned(),
            mode,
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

    fn stage_candidate_for_store(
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

    fn build_restricted_input(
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

    fn build_multi_domain_overlap_index(domains: &DomainsFixture, generation: u64) -> OverlapIndex {
        OverlapIndex::from_spec(OverlapIndexSpec {
            generation,
            public_domains: BTreeSet::from([domains.public_domain.clone()]),
            audiences: vec![
                make_audience(
                    "aud.partner-a",
                    &[&domains.partner_a_domain],
                    &["grp.partners"],
                ),
                make_audience(
                    "aud.partner-b",
                    &[&domains.partner_b_domain],
                    &["grp.partners"],
                ),
                make_audience("aud.partner-c", &[&domains.partner_c_domain], &[]),
                make_audience("aud.disjoint", &[&domains.disjoint_domain], &[]),
            ],
            edges: vec![OverlapEdge::Forwarding {
                from_audience: "aud.partner-a".to_owned(),
                to_audience: "aud.partner-c".to_owned(),
            }],
        })
        .expect("multi-domain overlap index")
    }

    fn coverage_established() -> ReleaseCoverageBinding {
        ReleaseCoverageBinding {
            query_access: QueryAccessState::Established,
            coverage_decision_digest: Some("c".repeat(64)),
            footprint_digest: Some("d".repeat(64)),
            operation_kind: Some("aggregate_exact_sum".to_owned()),
        }
    }

    fn build_commit_input<'a>(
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

    fn init_enabled_store(
        root: &Path,
        store_id: &str,
        policy: &ReleasePolicy,
        domains: &DomainsFixture,
    ) -> PublisherStore {
        let index = build_multi_domain_overlap_index(domains, 1);
        let store = PublisherStore::initialize(
            root,
            StoreInitConfig::new(
                store_id,
                BTreeSet::from([ISSUER_ID.to_owned()]),
                vec![policy.clone()],
                index,
            ),
        )
        .expect("init store");
        store.enable_publication().expect("enable publication");
        store
    }

    fn sha256_hex(bytes: &[u8]) -> String {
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

    mod golden {
        use super::*;

        #[test]
        fn identical_retry_after_partial_transfer_reuses_exposure_rechecks_permission_and_delivers()
        {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );

            for scenario in &fx.interruption_scenarios {
                let tmp = TempStoreDir::new(&format!("golden-{}", scenario.name));
                let store = init_enabled_store(
                    tmp.path(),
                    &format!("store.u10.{}", scenario.name),
                    &policy,
                    &fx.domains,
                );
                let worker = PublisherDeliveryWorker::new(store);

                let auth_req = build_auth_request(
                    &pair,
                    &policy,
                    "aud.partner-a",
                    ReleaseMode::RestrictedAggregate,
                    &fx.destinations.primary,
                );
                let queries = [public_projection_query("ds.u10.golden")];
                let empty_labels = BTreeMap::new();
                let history_req = HistoryQueryRequest::from_policy(
                    &policy,
                    "aud.partner-a",
                    "a.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                );
                let staged_a = stage_candidate_for_store(
                    worker.store(),
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
                    &queries[0],
                    &format!("cand-a-{}", scenario.name),
                );
                let restricted_a = build_restricted_input(
                    &fx.worked_trace,
                    "A",
                    BranchValueBasis::FrozenContributions,
                );
                let input_a = build_commit_input(
                    "req.u10.retry.A",
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged_a,
                    Some(&restricted_a),
                    &fx.worked_trace.cut_digest,
                );

                // First attempt interrupts according to fixture scenario.
                let first_action = if scenario.receipt_unknown {
                    SinkFaultAction::FailUnknownReceiptAfterBytes {
                        bytes_to_write: scenario.interrupt_at_bytes,
                        detail: format!("simulated unknown receipt for {}", scenario.name),
                    }
                } else {
                    SinkFaultAction::InterruptAfterBytes {
                        bytes_to_write: scenario.interrupt_at_bytes,
                        detail: format!("simulated partial write for {}", scenario.name),
                    }
                };
                let mut sink = InstrumentedSink::with_actions(
                    &fx.destinations.primary,
                    [first_action, SinkFaultAction::AcceptFull],
                );

                let first_out = worker
                    .commit_and_deliver(&input_a, &mut sink)
                    .expect("first commit_and_deliver");
                let (
                    CommitOutcome::CommittedAllow {
                        decision: dec1,
                        delivery_intent: intent_after_commit,
                        ..
                    },
                    Some(DeliveryHandoffOutcome::InterruptedTransfer {
                        intent: intent_after_interrupt,
                        attempt_number: att1,
                        bytes_written_this_attempt: bytes1,
                        committed_byte_len: total_len,
                        receipt_unknown,
                        exposure_ids: exp_ids_1,
                        trace: trace1,
                        ..
                    }),
                ) = (first_out.commit(), first_out.handoff())
                else {
                    panic!(
                        "{}: expected CommittedAllow + InterruptedTransfer, got {first_out:?}",
                        scenario.name
                    );
                };

                let expected_written_1 =
                    u64::try_from(scenario.interrupt_at_bytes.min(staged_a.final_byte_len()))
                        .unwrap();
                assert_eq!(*att1, 1);
                assert_eq!(*bytes1, expected_written_1);
                assert_eq!(
                    *total_len,
                    u64::try_from(staged_a.final_byte_len()).unwrap()
                );
                assert_eq!(*receipt_unknown, scenario.receipt_unknown);
                assert_eq!(
                    intent_after_interrupt.state(),
                    &DeliveryIntentState::InProgress {
                        attempt_count: 1,
                        bytes_written: expected_written_1,
                    }
                );
                assert_eq!(
                    exp_ids_1.len(),
                    scenario.expected_exposure_count_after_interrupt
                );
                assert_eq!(trace1.outcome_label, "interrupted_transfer");
                assert_eq!(sink.total_bytes_written(), expected_written_1);

                // Canonical request identity matches intent.
                let identity = DeliveryRequestIdentity::from_intent(intent_after_commit)
                    .expect("request identity");
                assert_eq!(identity.request_id, "req.u10.retry.A");
                assert_eq!(identity.destination, fx.destinations.primary);
                assert_eq!(identity.final_byte_digest, staged_a.final_file_sha256());

                // Simulate full worker restart: drop worker and reopen from disk.
                drop(worker);
                let (restarted_worker, recon) =
                    PublisherDeliveryWorker::open_and_reconcile(tmp.path())
                        .expect("open_and_reconcile after interrupt");
                assert_eq!(
                    recon.total_exposure_count,
                    scenario.expected_exposure_count_after_interrupt
                );
                assert_eq!(recon.recoverable_intents().len(), 1);
                assert_eq!(recon.ambiguous_commit_intents().len(), 0);
                let entry = recon
                    .intent_for_request("req.u10.retry.A")
                    .expect("reconciled entry for req.u10.retry.A");
                assert_eq!(
                    entry.classification,
                    ReconciledIntentClassification::InterruptedTransferRecoverable {
                        attempt_count: 1,
                        bytes_written: expected_written_1,
                    }
                );
                assert_eq!(&entry.exposure_ids, exp_ids_1);

                // Identical retry after restart reuses committed exposure, rechecks live authority,
                // and delivers exact committed bytes to the original destination.
                let retry_out = restarted_worker
                    .commit_and_deliver(&input_a, &mut sink)
                    .expect("retry commit_and_deliver");
                let (
                    CommitOutcome::ReusedExistingAllow {
                        decision: dec2,
                        current_authorization_verdict,
                        ..
                    },
                    Some(DeliveryHandoffOutcome::Delivered {
                        intent: intent_delivered,
                        attempt_number: att2,
                        bytes_written_this_attempt: bytes2,
                        total_committed_bytes,
                        exposure_ids: exp_ids_2,
                        trace: trace2,
                    }),
                ) = (retry_out.commit(), retry_out.handoff())
                else {
                    panic!(
                        "{}: expected ReusedExistingAllow + Delivered, got {retry_out:?}",
                        scenario.name
                    );
                };

                assert_eq!(dec1.decision_digest(), dec2.decision_digest());
                assert_eq!(*current_authorization_verdict, ReleaseVerdict::Allow);
                assert_eq!(*att2, scenario.expected_attempt_count_after_retry);
                assert_eq!(*bytes2, *total_committed_bytes);
                assert_eq!(
                    *total_committed_bytes,
                    u64::try_from(staged_a.final_byte_len()).unwrap()
                );
                assert_eq!(exp_ids_2, exp_ids_1);
                assert_eq!(
                    intent_delivered.state(),
                    &DeliveryIntentState::Delivered {
                        attempt_count: scenario.expected_attempt_count_after_retry,
                        bytes_delivered: *total_committed_bytes,
                    }
                );
                assert_eq!(trace2.outcome_label, "delivered");

                // Exact committed bytes reached the sink with zero post-approval decision injection.
                let delivered_bytes = sink
                    .accepted_bytes_for_request("req.u10.retry.A")
                    .expect("accepted payload on sink");
                assert_eq!(delivered_bytes, staged_a.staged_bytes());
                assert_eq!(sha256_hex(delivered_bytes), staged_a.final_file_sha256());

                // Exposure accounting was reused, NOT double-advanced!
                let snap_final = restarted_worker
                    .store()
                    .read_snapshot()
                    .expect("final snapshot");
                assert_eq!(
                    snap_final.total_exposure_count(),
                    scenario.expected_exposure_count_after_retry
                );
                for dom in [
                    &fx.domains.partner_a_domain,
                    &fx.domains.partner_b_domain,
                    &fx.domains.partner_c_domain,
                ] {
                    assert_eq!(
                        snap_final.domain_heads()[dom].head_sequence,
                        1,
                        "retry must NOT double-advance domain {dom}"
                    );
                }

                // Durable delivery attempt audit log persisted both attempts.
                let attempts = snap_final.delivery_attempts_for(intent_delivered.intent_id());
                assert_eq!(attempts.len(), 4);
                assert_eq!(attempts[0].kind, DeliveryAttemptKind::Started);
                assert_eq!(
                    attempts[1].kind,
                    if scenario.receipt_unknown {
                        DeliveryAttemptKind::AmbiguousSinkOutcome
                    } else {
                        DeliveryAttemptKind::PartialTransfer
                    }
                );
                assert_eq!(attempts[2].kind, DeliveryAttemptKind::Started);
                assert_eq!(attempts[3].kind, DeliveryAttemptKind::Delivered);
            }
        }

        #[test]
        fn retrying_already_delivered_request_is_idempotent_with_zero_extra_bytes() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-idempotent-delivered");
            let policy = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.idem", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store);

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.idem")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "idem-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.idem.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );

            let mut sink = InstrumentedSink::new(&fx.destinations.primary);
            let first = worker
                .commit_and_deliver(&input_a, &mut sink)
                .expect("first deliver");
            assert!(matches!(
                first.handoff(),
                Some(DeliveryHandoffOutcome::Delivered { .. })
            ));
            let bytes_after_first = sink.total_bytes_written();
            let calls_after_first = sink.call_count();

            // Retry after terminal Delivered writes zero extra bytes and keeps 1 exposure per domain.
            let second = worker
                .commit_and_deliver(&input_a, &mut sink)
                .expect("second deliver");
            assert!(matches!(
                second.commit(),
                CommitOutcome::ReusedExistingAllow { .. }
            ));
            assert!(matches!(
                second.handoff(),
                Some(DeliveryHandoffOutcome::AlreadyDelivered {
                    current_authorization_verdict: ReleaseVerdict::Allow,
                    ..
                })
            ));
            assert_eq!(sink.total_bytes_written(), bytes_after_first);
            assert_eq!(sink.call_count(), calls_after_first);
        }

        #[test]
        fn transport_failure_at_zero_bytes_is_never_mistaken_for_nondelivery_and_blocks_conflicting_c()
         {
            // Known failure mode (RFC 12 §5.5, flyingrobots/ken#115):
            // Even when B fails transport with 0 reported bytes written, B's committed exposure
            // MUST remain accounted as potentially seen so conflicting C is still denied!
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-transport-failure-not-nondelivery");
            let policy = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.nondeliv", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store);

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.abc")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "abc.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // 1. Commit and deliver A cleanly.
            let staged_a = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "nondeliv-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.nd.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let mut sink = InstrumentedSink::with_actions(
                &fx.destinations.primary,
                [
                    SinkFaultAction::AcceptFull,
                    SinkFaultAction::InterruptAfterBytes {
                        bytes_to_write: 0,
                        detail: "connection reset before first byte".to_owned(),
                    },
                ],
            );
            let out_a = worker.commit_and_deliver(&input_a, &mut sink).expect("A");
            assert!(matches!(
                out_a.handoff(),
                Some(DeliveryHandoffOutcome::Delivered { .. })
            ));

            // 2. Commit B, then fail transport at 0 bytes written!
            let staged_b = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "nondeliv-b",
            );
            let restricted_b = build_restricted_input(
                &fx.worked_trace,
                "B",
                BranchValueBasis::FrozenContributions,
            );
            let input_b = build_commit_input(
                "req.u10.nd.B",
                "b.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_b,
                Some(&restricted_b),
                &fx.worked_trace.cut_digest,
            );
            let out_b = worker.commit_and_deliver(&input_b, &mut sink).expect("B");
            assert!(matches!(
                out_b.handoff(),
                Some(DeliveryHandoffOutcome::InterruptedTransfer {
                    bytes_written_this_attempt: 0,
                    ..
                })
            ));
            let sink_bytes_before_c = sink.total_bytes_written();

            // 3. Restart worker and submit C under a fresh request_id.
            // Because B's exposure is retained as potentially seen, C MUST be Denied with 0 sink bytes!
            drop(worker);
            let (restarted, recon) =
                PublisherDeliveryWorker::open_and_reconcile(tmp.path()).expect("reconcile");
            assert_eq!(recon.total_exposure_count, 6); // 3 domains * (A + B)
            let staged_c = stage_candidate_for_store(
                restarted.store(),
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "nondeliv-c",
            );
            let restricted_c = build_restricted_input(
                &fx.worked_trace,
                "C",
                BranchValueBasis::FrozenContributions,
            );
            let input_c = build_commit_input(
                "req.u10.nd.C",
                "c.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_c,
                Some(&restricted_c),
                &fx.worked_trace.cut_digest,
            );
            let out_c = restarted
                .commit_and_deliver(&input_c, &mut sink)
                .expect("C refused");
            assert!(matches!(
                out_c,
                CommitAndDeliverOutcome::CommitRefused { .. }
            ));
            assert!(matches!(
                out_c.commit(),
                CommitOutcome::CommittedRefusal { decision, .. }
                    if decision.verdict() == ReleaseVerdict::Deny
            ));
            assert_eq!(
                sink.total_bytes_written(),
                sink_bytes_before_c,
                "denied C must write zero bytes to sink"
            );
        }

        #[test]
        fn restart_reconciliation_classifies_all_delivery_states_without_discarding_exposures() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-recon-all-states");
            let policy = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.recon", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store);

            let queries = [public_projection_query("ds.u10.pub")];
            let empty_labels = BTreeMap::new();
            let auth_pub = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::PublicMaterial,
                &fx.destinations.public_cdn,
            );
            let hreq_pub = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "pub.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // Commit 4 distinct public releases and put each in a different lifecycle state:
            // 1) req.pending -> stays Pending (committed, handoff not started yet)
            // 2) req.inprog -> interrupted at 32 bytes (InProgress)
            // 3) req.ambig -> flagged AmbiguousCommit
            // 4) req.done -> Delivered cleanly
            let commit_public = |req_id: &str, tag: &str| {
                let staged = stage_candidate_for_store(
                    worker.store(),
                    &pair,
                    &policy,
                    &auth_pub,
                    &hreq_pub,
                    &queries[0],
                    tag,
                );
                let input = build_commit_input(
                    req_id,
                    &format!("{tag}.ken"),
                    &auth_pub,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_pub,
                    &staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                assert!(matches!(
                    worker.store().evaluate_and_commit(&input).expect("commit"),
                    CommitOutcome::CommittedAllow { .. }
                ));
                staged
            };

            let _s_pending = commit_public("req.u10.state.pending", "st-pending");
            let s_inprog = commit_public("req.u10.state.inprog", "st-inprog");
            let _s_ambig = commit_public("req.u10.state.ambig", "st-ambig");
            let s_done = commit_public("req.u10.state.done", "st-done");

            let mut sink = InstrumentedSink::with_actions(
                &fx.destinations.public_cdn,
                [
                    SinkFaultAction::InterruptAfterBytes {
                        bytes_to_write: 32,
                        detail: "interrupted mid-stream".to_owned(),
                    },
                    SinkFaultAction::AcceptFull,
                ],
            );

            let _ = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.state.inprog".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject {
                            staged_bytes: Some(s_inprog.staged_bytes()),
                            ..ExpectedDeliverySubject::default()
                        },
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                    &mut sink,
                )
                .expect("inprog interrupt");

            let marked = worker
                .mark_ambiguous_commit(
                    "req.u10.state.ambig",
                    "commit ack lost across process crash",
                    EVAL_EPOCH_SECS + 20,
                )
                .expect("mark ambiguous");
            assert!(matches!(
                marked.state(),
                DeliveryIntentState::AmbiguousCommit { .. }
            ));

            let _ = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.state.done".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject {
                            staged_bytes: Some(s_done.staged_bytes()),
                            ..ExpectedDeliverySubject::default()
                        },
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 30,
                    },
                    &mut sink,
                )
                .expect("deliver done");

            let exposures_before_restart = worker
                .store()
                .read_snapshot()
                .expect("snap")
                .total_exposure_count();
            drop(worker);

            let (restarted, recon) =
                PublisherDeliveryWorker::open_and_reconcile(tmp.path()).expect("reconcile");
            assert_eq!(recon.total_exposure_count, exposures_before_restart);
            assert_eq!(recon.intents.len(), 4);
            assert_eq!(recon.recoverable_intents().len(), 2);
            assert_eq!(recon.ambiguous_commit_intents().len(), 1);
            assert_eq!(recon.delivered_intents().len(), 1);

            assert_eq!(
                recon
                    .intent_for_request("req.u10.state.pending")
                    .unwrap()
                    .classification,
                ReconciledIntentClassification::PendingReady
            );
            assert_eq!(
                recon
                    .intent_for_request("req.u10.state.inprog")
                    .unwrap()
                    .classification,
                ReconciledIntentClassification::InterruptedTransferRecoverable {
                    attempt_count: 1,
                    bytes_written: 32,
                }
            );
            assert!(matches!(
                recon
                    .intent_for_request("req.u10.state.ambig")
                    .unwrap()
                    .classification,
                ReconciledIntentClassification::BlockedAmbiguousCommit { .. }
            ));
            assert!(matches!(
                recon
                    .intent_for_request("req.u10.state.done")
                    .unwrap()
                    .classification,
                ReconciledIntentClassification::AlreadyDelivered {
                    attempt_count: 1,
                    ..
                }
            ));

            // Deliver both recoverable intents cleanly after restart; exposures stay unchanged.
            for req_id in ["req.u10.state.pending", "req.u10.state.inprog"] {
                let res = restarted
                    .deliver_request(
                        &HandoffRequest {
                            request_id: req_id.to_owned(),
                            auth_request: &auth_pub,
                            expected_subject: ExpectedDeliverySubject::default(),
                            recorded_at_epoch_secs: EVAL_EPOCH_SECS + 40,
                        },
                        &mut sink,
                    )
                    .expect("deliver recoverable");
                assert!(matches!(res, DeliveryHandoffOutcome::Delivered { .. }));
            }
            assert_eq!(
                restarted
                    .store()
                    .read_snapshot()
                    .expect("snap after recovery")
                    .total_exposure_count(),
                exposures_before_restart
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn changed_destination_bytes_audience_or_subject_under_same_id_fail_closed_with_zero_bytes()
        {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-subject-conflict");
            let policy = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.conflict", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store);

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.conflict")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "conflict-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.conflict.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );

            assert!(matches!(
                worker
                    .store()
                    .evaluate_and_commit(&input_a)
                    .expect("commit A"),
                CommitOutcome::CommittedAllow { .. }
            ));

            let mut primary_sink = InstrumentedSink::new(&fx.destinations.primary);
            let mut alt_sink = InstrumentedSink::new(&fx.destinations.alternate);

            // (a) Changed destination under the same request_id fails with DestinationMismatch.
            let auth_alt_dest = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.alternate,
            );
            let err_dest = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.conflict.A".to_owned(),
                        auth_request: &auth_alt_dest,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                    },
                    &mut alt_sink,
                )
                .expect_err("changed destination must fail");
            assert!(
                matches!(
                    err_dest,
                    DeliveryError::SubjectConflict {
                        kind: SubjectMismatchKind::DestinationMismatch,
                        ..
                    }
                ),
                "expected DestinationMismatch, got {err_dest:?}"
            );

            // (b) Changed bytes under the same request_id fails with StagedBytesMismatch.
            let mut tampered_bytes = staged_a.staged_bytes().to_vec();
            tampered_bytes[0] ^= 0xFF;
            let err_bytes = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.conflict.A".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject {
                            staged_bytes: Some(&tampered_bytes),
                            ..ExpectedDeliverySubject::default()
                        },
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 2,
                    },
                    &mut primary_sink,
                )
                .expect_err("changed bytes must fail");
            assert!(
                matches!(
                    err_bytes,
                    DeliveryError::SubjectConflict {
                        kind: SubjectMismatchKind::StagedBytesMismatch,
                        ..
                    }
                ),
                "expected StagedBytesMismatch, got {err_bytes:?}"
            );

            // (c) Changed audience under the same request_id fails with AudienceMismatch + requires_new_evaluation.
            let auth_alt_aud = build_auth_request(
                &pair,
                &policy,
                "aud.partner-b",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let err_aud = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.conflict.A".to_owned(),
                        auth_request: &auth_alt_aud,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 3,
                    },
                    &mut primary_sink,
                )
                .expect_err("changed audience must fail");
            assert!(
                matches!(
                    err_aud,
                    DeliveryError::SubjectConflict {
                        kind: SubjectMismatchKind::AudienceMismatch,
                        requires_new_evaluation: true,
                        ..
                    }
                ),
                "expected AudienceMismatch requiring new evaluation, got {err_aud:?}"
            );

            // (d) Sink bound to a different destination than the committed intent fails closed.
            let err_sink = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.conflict.A".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 4,
                    },
                    &mut alt_sink,
                )
                .expect_err("mismatched sink destination must fail");
            assert!(
                matches!(err_sink, DeliveryError::SinkDestinationMismatch { .. }),
                "expected SinkDestinationMismatch, got {err_sink:?}"
            );

            // (e) Tampered authorization subject coordinate (e.g. altered template) fails with AuthSubjectDigestMismatch.
            let mut auth_tampered_subj = auth_req.clone();
            auth_tampered_subj.template = "template.forged/v9".to_owned();
            let err_subj = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.conflict.A".to_owned(),
                        auth_request: &auth_tampered_subj,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 5,
                    },
                    &mut primary_sink,
                )
                .expect_err("tampered auth subject must fail");
            assert!(
                matches!(
                    err_subj,
                    DeliveryError::SubjectConflict {
                        kind: SubjectMismatchKind::AuthSubjectDigestMismatch,
                        ..
                    }
                ),
                "expected AuthSubjectDigestMismatch, got {err_subj:?}"
            );

            // (f) Also verify commit_and_deliver rejects changed bytes under same request_id.
            let staged_other = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "conflict-a-mutated",
            );
            let input_other = build_commit_input(
                "req.u10.conflict.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_other,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let err_commit_retry = worker
                .commit_and_deliver(&input_other, &mut primary_sink)
                .expect_err("changed bytes retry via commit_and_deliver must fail");
            assert!(matches!(
                err_commit_retry,
                DeliveryError::Store(StoreError::RequestIdSubjectConflict { .. })
            ));

            // Zero bytes written across ALL failed checks; committed exposure remains intact.
            assert_eq!(primary_sink.total_bytes_written(), 0);
            assert_eq!(primary_sink.call_count(), 0);
            assert_eq!(alt_sink.total_bytes_written(), 0);
            assert_eq!(alt_sink.call_count(), 0);
            let snap = worker.store().read_snapshot().expect("snap");
            assert_eq!(snap.total_exposure_count(), 3);
            assert_eq!(
                snap.delivery_intent_for_request("req.u10.conflict.A")
                    .unwrap()
                    .state(),
                &DeliveryIntentState::Pending
            );

            // (g) Submitting a fresh request_id for the new overlapping audience (aud.partner-b)
            // triggers a brand-new evaluation against the already-committed exposure (RFC 12 §5.5).
            let hreq_b = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-b",
                "b-new-aud.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_b_new = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy,
                &auth_alt_aud,
                &hreq_b,
                &queries[0],
                "conflict-b-new-aud",
            );
            let restricted_b = build_restricted_input(
                &fx.worked_trace,
                "B",
                BranchValueBasis::FrozenContributions,
            );
            let input_b_new = build_commit_input(
                "req.u10.conflict.B.new-aud",
                "b-new-aud.ken",
                &auth_alt_aud,
                &pair,
                &queries,
                &empty_labels,
                &hreq_b,
                &staged_b_new,
                Some(&restricted_b),
                &fx.worked_trace.cut_digest,
            );
            let new_aud_out = worker
                .commit_and_deliver(&input_b_new, &mut primary_sink)
                .expect("fresh request_id for new audience succeeds via new evaluation");
            assert!(matches!(
                new_aud_out.commit(),
                CommitOutcome::CommittedAllow { .. }
            ));
            assert!(matches!(
                new_aud_out.handoff(),
                Some(DeliveryHandoffOutcome::Delivered { .. })
            ));
            assert_eq!(
                worker
                    .store()
                    .read_snapshot()
                    .expect("snap after new aud")
                    .total_exposure_count(),
                6
            );
        }

        #[test]
        fn revocation_expiry_review_trigger_and_rollback_before_handoff_write_zero_bytes_while_retaining_exposure()
         {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-reauth-revocation");
            let policy_allow = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::from(["trigger.manual-hold".to_owned()]),
            );
            let store =
                init_enabled_store(tmp.path(), "store.u10.revoke", &policy_allow, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store);

            let auth_req = build_auth_request(
                &pair,
                &policy_allow,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.revoke")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy_allow,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // Commit A and B (A delivered; B pending for handoff).
            let staged_a = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy_allow,
                &auth_req,
                &history_req,
                &queries[0],
                "rev-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.rev.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let mut sink = InstrumentedSink::new(&fx.destinations.primary);
            let out_a = worker
                .commit_and_deliver(&input_a, &mut sink)
                .expect("deliver A");
            assert!(matches!(
                out_a.handoff(),
                Some(DeliveryHandoffOutcome::Delivered { .. })
            ));

            let staged_b = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy_allow,
                &auth_req,
                &history_req,
                &queries[0],
                "rev-b",
            );
            let restricted_b = build_restricted_input(
                &fx.worked_trace,
                "B",
                BranchValueBasis::FrozenContributions,
            );
            let input_b = build_commit_input(
                "req.u10.rev.B",
                "b.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_b,
                Some(&restricted_b),
                &fx.worked_trace.cut_digest,
            );
            assert!(matches!(
                worker
                    .store()
                    .evaluate_and_commit(&input_b)
                    .expect("commit B"),
                CommitOutcome::CommittedAllow { .. }
            ));
            let bytes_before_b_checks = sink.total_bytes_written();
            let calls_before_b_checks = sink.call_count();

            // 1) Explicit Deny grant added between commit and handoff!
            let catalog_pair =
                CatalogPairBinding::new(pair.base_digest(), pair.companion_digest()).expect("pair");
            let deny_grant = ReleaseGrant {
                grant_id: "grant.u10.deny.alice".to_owned(),
                effect: GrantEffect::Deny,
                effective_interval: EffectiveInterval::new(INTERVAL_START, INTERVAL_END)
                    .expect("interval"),
                mode: ReleaseMode::RestrictedAggregate,
                principals: BTreeSet::from(["analyst.alice".to_owned()]),
                audience: "aud.partner-a".to_owned(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: fx.destinations.primary.clone(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair,
                scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                allowed_fields: BTreeSet::from(["display_name".to_owned()]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                distribution_conditions: BTreeSet::new(),
            };
            let policy_revoked = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                Some(deny_grant),
                BTreeSet::from(["trigger.manual-hold".to_owned()]),
            );
            worker
                .store()
                .update_policy(policy_revoked)
                .expect("revoke grant");

            let out_revoked = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.rev.B".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                    &mut sink,
                )
                .expect("blocked on explicit deny");
            assert!(
                matches!(
                    out_revoked,
                    DeliveryHandoffOutcome::BlockedReauthorization {
                        ref block_reason,
                        public_status: PublicReleaseStatus::Blocked {
                            code: RELEASE_BLOCKED_CODE
                        },
                        ..
                    } if matches!(
                        block_reason,
                        ReauthorizationBlockReason::AuthorizationDenied { reasons }
                            if reasons.iter().any(|r| matches!(r, AuthReason::ExplicitGrantDeny { .. }))
                    )
                ),
                "expected BlockedReauthorization(ExplicitGrantDeny), got {out_revoked:?}"
            );
            assert_eq!(out_revoked.bytes_written_this_attempt(), 0);
            assert_eq!(sink.total_bytes_written(), bytes_before_b_checks);
            assert_eq!(sink.call_count(), calls_before_b_checks);

            // Restore policy so we can test expiry, review trigger, issuer revocation, and rollback independently!
            worker
                .store()
                .update_policy(policy_allow.clone())
                .expect("restore allow policy");

            // 2) Policy expired at handoff time!
            let mut auth_expired = auth_req.clone();
            auth_expired.evaluated_at_epoch_secs = INTERVAL_END + 1;
            let out_expired = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.rev.B".to_owned(),
                        auth_request: &auth_expired,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: INTERVAL_END + 1,
                    },
                    &mut sink,
                )
                .expect("blocked on expiry");
            assert!(matches!(
                out_expired,
                DeliveryHandoffOutcome::BlockedReauthorization {
                    block_reason: ReauthorizationBlockReason::AuthorizationDenied { .. },
                    ..
                }
            ));

            // 3) Active review trigger at handoff time (`Review` blocks handoff too)!
            let mut auth_review = auth_req.clone();
            auth_review
                .active_review_triggers
                .insert("trigger.manual-hold".to_owned());
            let out_review = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.rev.B".to_owned(),
                        auth_request: &auth_review,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 20,
                    },
                    &mut sink,
                )
                .expect("blocked on review trigger");
            assert!(matches!(
                out_review,
                DeliveryHandoffOutcome::BlockedReauthorization {
                    block_reason: ReauthorizationBlockReason::AuthorizationReviewRequired { .. },
                    ..
                }
            ));

            // 4) Issuer revoked before handoff!
            worker
                .store()
                .revoke_trusted_issuer(ISSUER_ID)
                .expect("revoke issuer");
            let out_issuer = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.rev.B".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 30,
                    },
                    &mut sink,
                )
                .expect("blocked on revoked issuer");
            assert!(matches!(
                out_issuer,
                DeliveryHandoffOutcome::BlockedReauthorization {
                    block_reason: ReauthorizationBlockReason::AuthorizationDenied { ref reasons },
                    ..
                } if reasons.iter().any(|r| matches!(r, AuthReason::UntrustedIssuer { .. }))
            ));
            worker
                .store()
                .add_trusted_issuer(ISSUER_ID)
                .expect("restore issuer");

            // 5) Publication disabled (rollback) before handoff!
            worker
                .store()
                .disable_publication()
                .expect("disable publication");
            let out_disabled = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.rev.B".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 40,
                    },
                    &mut sink,
                )
                .expect("blocked on disabled publication");
            assert!(matches!(
                out_disabled,
                DeliveryHandoffOutcome::BlockedReauthorization {
                    block_reason: ReauthorizationBlockReason::PublicationDisabled,
                    ..
                }
            ));
            worker
                .store()
                .enable_publication()
                .expect("re-enable publication");

            // Zero bytes were ever written for B across all 5 revocation/blocking causes!
            assert_eq!(sink.total_bytes_written(), bytes_before_b_checks);
            assert_eq!(sink.call_count(), calls_before_b_checks);

            // Committed exposure for B is STILL 100% retained -> conflicting C MUST be Denied!
            let snap_mid = worker.store().read_snapshot().expect("snap mid");
            assert_eq!(snap_mid.total_exposure_count(), 6);
            assert!(matches!(
                snap_mid
                    .delivery_intent_for_request("req.u10.rev.B")
                    .unwrap()
                    .state(),
                DeliveryIntentState::BlockedOnReauthorization { .. }
            ));

            let staged_c = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy_allow,
                &auth_req,
                &history_req,
                &queries[0],
                "rev-c",
            );
            let restricted_c = build_restricted_input(
                &fx.worked_trace,
                "C",
                BranchValueBasis::FrozenContributions,
            );
            let input_c = build_commit_input(
                "req.u10.rev.C",
                "c.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_c,
                Some(&restricted_c),
                &fx.worked_trace.cut_digest,
            );
            let out_c = worker
                .commit_and_deliver(&input_c, &mut sink)
                .expect("C denied");
            assert!(matches!(
                out_c,
                CommitAndDeliverOutcome::CommitRefused { .. }
            ));
            assert!(matches!(
                out_c.commit(),
                CommitOutcome::CommittedRefusal { decision, .. }
                    if decision.verdict() == ReleaseVerdict::Deny
            ));
            assert_eq!(sink.total_bytes_written(), bytes_before_b_checks);

            // 6) Once authorization is valid again, retrying B delivers cleanly on attempt 1 without double exposure!
            let out_b_restored = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.rev.B".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject {
                            staged_bytes: Some(staged_b.staged_bytes()),
                            ..ExpectedDeliverySubject::default()
                        },
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 50,
                    },
                    &mut sink,
                )
                .expect("deliver B after authority restored");
            assert!(matches!(
                out_b_restored,
                DeliveryHandoffOutcome::Delivered {
                    attempt_number: 1,
                    ..
                }
            ));
            assert_eq!(
                worker
                    .store()
                    .read_snapshot()
                    .expect("snap final")
                    .total_exposure_count(),
                6
            );
        }

        #[test]
        fn ambiguous_commit_is_tracked_separately_from_transport_failure_and_blocks_until_reconciled()
         {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let queries = [public_projection_query("ds.u10.ambig")];
            let empty_labels = BTreeMap::new();
            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // Part A: Crash immediately BEFORE PublishHead leaves uncommitted trailing tx/state files,
            // zero committed exposures, zero delivery intents, and zero sink bytes.
            {
                let tmp = TempStoreDir::new("boundary-pre-publish-crash");
                let store =
                    init_enabled_store(tmp.path(), "store.u10.prepub", &policy, &fx.domains);
                let worker = PublisherDeliveryWorker::new(store);
                let staged_a = stage_candidate_for_store(
                    worker.store(),
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
                    &queries[0],
                    "prepub-a",
                );
                let restricted_a = build_restricted_input(
                    &fx.worked_trace,
                    "A",
                    BranchValueBasis::FrozenContributions,
                );
                let input_a = build_commit_input(
                    "req.u10.prepub.A",
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged_a,
                    Some(&restricted_a),
                    &fx.worked_trace.cut_digest,
                );
                let mut sink = InstrumentedSink::new(&fx.destinations.primary);

                let fault_err = worker
                    .commit_with_faults_and_deliver(
                        &input_a,
                        &FaultPlan::abort_before(CommitStatement::PublishHead),
                        &mut sink,
                    )
                    .expect_err("must inject pre-PublishHead fault");
                assert!(matches!(
                    fault_err,
                    DeliveryError::Store(StoreError::InjectedFault {
                        statement: CommitStatement::PublishHead,
                        ..
                    })
                ));
                assert_eq!(sink.total_bytes_written(), 0);
                assert_eq!(sink.call_count(), 0);
                drop(worker);

                let (_restarted, recon) =
                    PublisherDeliveryWorker::open_and_reconcile(tmp.path()).expect("reconcile");
                assert_eq!(recon.total_exposure_count, 0);
                assert_eq!(recon.intents.len(), 0);
                assert_eq!(recon.uncommitted_trailing_commits.len(), 1);
                assert_eq!(
                    recon.uncommitted_trailing_commits[0].request_id.as_deref(),
                    Some("req.u10.prepub.A")
                );
            }

            // Part B: Crash AFTER PublishHead commits exposure + intent with 0 sink bytes;
            // flagging AmbiguousCommit blocks delivery/retry until explicit reconciliation!
            {
                let tmp = TempStoreDir::new("boundary-post-publish-ambig");
                let store = init_enabled_store(tmp.path(), "store.u10.ambig", &policy, &fx.domains);
                let worker = PublisherDeliveryWorker::new(store);
                let staged_a = stage_candidate_for_store(
                    worker.store(),
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
                    &queries[0],
                    "postpub-a",
                );
                let restricted_a = build_restricted_input(
                    &fx.worked_trace,
                    "A",
                    BranchValueBasis::FrozenContributions,
                );
                let input_a = build_commit_input(
                    "req.u10.ambig.A",
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged_a,
                    Some(&restricted_a),
                    &fx.worked_trace.cut_digest,
                );
                let mut sink = InstrumentedSink::new(&fx.destinations.primary);

                let fault_err = worker
                    .commit_with_faults_and_deliver(
                        &input_a,
                        &FaultPlan::abort_after(CommitStatement::PublishHead),
                        &mut sink,
                    )
                    .expect_err("must inject post-PublishHead fault");
                assert!(matches!(
                    fault_err,
                    DeliveryError::Store(StoreError::InjectedFault {
                        statement: CommitStatement::PublishHead,
                        ..
                    })
                ));
                assert_eq!(sink.total_bytes_written(), 0);
                drop(worker);

                let (restarted, recon1) =
                    PublisherDeliveryWorker::open_and_reconcile(tmp.path()).expect("reconcile 1");
                assert_eq!(recon1.total_exposure_count, 3);
                assert_eq!(recon1.recoverable_intents().len(), 1);

                // Flag commit ambiguity explicitly.
                let flagged = restarted
                    .mark_ambiguous_commit(
                        "req.u10.ambig.A",
                        "crash right after PublishHead before caller received ack",
                        EVAL_EPOCH_SECS + 10,
                    )
                    .expect("mark ambiguous");
                assert!(matches!(
                    flagged.state(),
                    DeliveryIntentState::AmbiguousCommit { .. }
                ));

                // Attempting direct store transition out of AmbiguousCommit is forbidden for ALL
                // target states (requires explicit audited reconciliation via record_delivery_transition
                // with ReconciledAmbiguousCommit or PublisherDeliveryWorker::reconcile_ambiguous_commit).
                let flagged_byte_len = u64::try_from(flagged.final_byte_len()).unwrap();
                for disallowed_target in [
                    DeliveryIntentState::InProgress {
                        attempt_count: 1,
                        bytes_written: 0,
                    },
                    DeliveryIntentState::Pending,
                    DeliveryIntentState::BlockedOnReauthorization {
                        reason: "direct bypass of ambiguous reconciliation".to_owned(),
                    },
                    DeliveryIntentState::Delivered {
                        attempt_count: 1,
                        bytes_delivered: flagged_byte_len,
                    },
                ] {
                    assert!(
                        matches!(
                            restarted.store().transition_delivery_intent(
                                flagged.intent_id(),
                                disallowed_target.clone(),
                            ),
                            Err(StoreError::InvalidIntentTransition { .. })
                        ),
                        "transition_delivery_intent must reject AmbiguousCommit -> {disallowed_target:?}"
                    );
                    let live_snap = restarted.store().read_snapshot().expect("snap");
                    assert_eq!(
                        live_snap
                            .delivery_intent(flagged.intent_id())
                            .expect("flagged intent must remain present")
                            .state(),
                        flagged.state(),
                        "intent state must remain AmbiguousCommit after rejected transition to {disallowed_target:?}"
                    );
                }

                // Attempting delivery or retry while AmbiguousCommit blocks with 0 bytes!
                let blocked_retry = restarted
                    .commit_and_deliver(&input_a, &mut sink)
                    .expect("blocked ambiguous retry");
                assert!(matches!(
                    blocked_retry.commit(),
                    CommitOutcome::ReusedExistingAllow { .. }
                ));
                assert!(matches!(
                    blocked_retry.handoff(),
                    Some(DeliveryHandoffOutcome::BlockedAmbiguousCommit {
                        public_status: PublicReleaseStatus::Blocked {
                            code: RELEASE_BLOCKED_CODE
                        },
                        ..
                    })
                ));
                assert_eq!(sink.total_bytes_written(), 0);
                assert_eq!(sink.call_count(), 0);

                // Invalid reconciliation (wrong byte count on ConfirmDelivered) fails closed!
                let bad_recon = restarted
                    .reconcile_ambiguous_commit(
                        "req.u10.ambig.A",
                        AmbiguousCommitResolution::ConfirmDelivered {
                            attempt_count: 1,
                            bytes_delivered: 1,
                            audit_note: "wrong byte count".to_owned(),
                        },
                        EVAL_EPOCH_SECS + 20,
                    )
                    .expect_err("wrong byte count must fail");
                assert!(matches!(
                    bad_recon,
                    DeliveryError::InvalidReconciliationResolution { .. }
                ));

                // Valid reconciliation unlocks Pending WITHOUT discarding exposures!
                let unlocked = restarted
                    .reconcile_ambiguous_commit(
                        "req.u10.ambig.A",
                        AmbiguousCommitResolution::AllowRetryAfterVerification {
                            audit_note: "verified store HEAD and zero sink bytes".to_owned(),
                        },
                        EVAL_EPOCH_SECS + 30,
                    )
                    .expect("reconcile ambiguous commit");
                assert_eq!(unlocked.state(), &DeliveryIntentState::Pending);
                assert_eq!(
                    restarted
                        .store()
                        .read_snapshot()
                        .expect("snap")
                        .total_exposure_count(),
                    3
                );

                // Reauthorized delivery now succeeds cleanly.
                let delivered = restarted
                    .commit_and_deliver(&input_a, &mut sink)
                    .expect("deliver after reconciliation");
                assert!(matches!(
                    delivered.handoff(),
                    Some(DeliveryHandoffOutcome::Delivered { .. })
                ));
                assert_eq!(
                    sink.accepted_bytes_for_request("req.u10.ambig.A"),
                    Some(staged_a.staged_bytes())
                );
            }
        }

        #[test]
        fn corrupted_committed_blob_before_handoff_fails_closed_with_zero_bytes_written() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-corrupt-blob");
            let policy = build_policy(
                &pair,
                "policy.u10.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.corrupt", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store);

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.corrupt")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate_for_store(
                worker.store(),
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "corrupt-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.corrupt.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let CommitOutcome::CommittedAllow {
                delivery_intent, ..
            } = worker
                .store()
                .evaluate_and_commit(&input_a)
                .expect("commit A")
            else {
                panic!("expected CommittedAllow");
            };

            // Flip 1 byte in the on-disk committed blob before handoff!
            let blob_path = tmp
                .path()
                .join("blobs")
                .join(format!("{}.blob", delivery_intent.final_byte_digest()));
            let mut blob_bytes = fs::read(&blob_path).expect("read blob");
            blob_bytes[0] ^= 0x01;
            fs::write(&blob_path, &blob_bytes).expect("tamper blob");

            let mut sink = InstrumentedSink::new(&fx.destinations.primary);
            let err = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.corrupt.A".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                    },
                    &mut sink,
                )
                .expect_err("corrupted blob must fail closed before sink write");
            assert!(matches!(
                err,
                DeliveryError::Store(
                    StoreError::IntegrityCheckFailed { .. } | StoreError::CorruptedRecord { .. }
                ) | DeliveryError::CommittedBytesIntegrityFailed { .. }
            ));
            assert_eq!(sink.total_bytes_written(), 0);
            assert_eq!(sink.call_count(), 0);
        }

        #[test]
        fn stress_vary_write_boundaries_and_repeat_restarts_across_every_delivery_state() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let seed = fx.stress_config.seed;
            let mut rng = seed;

            let policy = build_policy(
                &pair,
                "policy.u10.stress",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let queries = [public_projection_query("ds.u10.stress")];
            let empty_labels = BTreeMap::new();
            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // Build deterministic boundary cutoffs + seeded pseudo-random cutoffs.
            let tmp_probe = TempStoreDir::new("stress-probe");
            let probe_store =
                init_enabled_store(tmp_probe.path(), "store.u10.probe", &policy, &fx.domains);
            let staged_probe = stage_candidate_for_store(
                &probe_store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "stress-probe",
            );
            let payload_len = staged_probe.final_byte_len();
            assert!(payload_len > 64, "staged bundle must exceed 64 bytes");

            let mut cutoffs = vec![
                0usize,
                1,
                7,
                64,
                payload_len / 3,
                payload_len / 2,
                payload_len - 1,
                payload_len,
            ];
            for _ in 0..fx.stress_config.random_boundary_samples {
                let sample =
                    usize::try_from(xorshift64(&mut rng) % u64::try_from(payload_len + 1).unwrap())
                        .unwrap();
                cutoffs.push(sample);
            }

            let tmp = TempStoreDir::new("stress-restarts");
            let store = init_enabled_store(tmp.path(), "store.u10.stress", &policy, &fx.domains);
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.stress.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_probe,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );

            assert!(
                matches!(
                    store.evaluate_and_commit(&input_a).expect("commit A"),
                    CommitOutcome::CommittedAllow { .. }
                ),
                "seed={seed}: commit A failed"
            );
            drop(store);

            let mut sink = InstrumentedSink::new(&fx.destinations.primary);
            let mut expected_attempt = 0u64;
            let mut ts = EVAL_EPOCH_SECS + 100;

            // Restart at Pending first.
            let (worker, recon) =
                PublisherDeliveryWorker::open_and_reconcile(tmp.path()).expect("reconcile pending");
            assert_eq!(recon.total_exposure_count, 3, "seed={seed}");
            assert_eq!(
                recon
                    .intent_for_request("req.u10.stress.A")
                    .unwrap()
                    .classification,
                ReconciledIntentClassification::PendingReady,
                "seed={seed}"
            );
            drop(worker);

            // Cycle through every write boundary with a full restart after EVERY interruption,
            // plus alternating PartialTransfer, UnknownReceipt, BlockedOnReauthorization, and AmbiguousCommit!
            for (idx, &cutoff) in cutoffs.iter().enumerate() {
                let (worker, recon_before) =
                    PublisherDeliveryWorker::open_and_reconcile(tmp.path())
                        .expect("reconcile before step");
                assert_eq!(
                    recon_before.total_exposure_count, 3,
                    "seed={seed} idx={idx}"
                );

                let action = if idx % 3 == 0 {
                    SinkFaultAction::FailUnknownReceiptAfterBytes {
                        bytes_to_write: cutoff,
                        detail: format!("seed={seed} idx={idx} unknown receipt at {cutoff}"),
                    }
                } else {
                    SinkFaultAction::InterruptAfterBytes {
                        bytes_to_write: cutoff,
                        detail: format!("seed={seed} idx={idx} partial write at {cutoff}"),
                    }
                };
                sink.push_action(action);
                expected_attempt += 1;
                ts += 1;

                let out = worker
                    .deliver_request(
                        &HandoffRequest {
                            request_id: "req.u10.stress.A".to_owned(),
                            auth_request: &auth_req,
                            expected_subject: ExpectedDeliverySubject {
                                staged_bytes: Some(staged_probe.staged_bytes()),
                                ..ExpectedDeliverySubject::default()
                            },
                            recorded_at_epoch_secs: ts,
                        },
                        &mut sink,
                    )
                    .expect("interrupted delivery");

                let expected_cutoff_u64 = u64::try_from(cutoff).unwrap();
                assert!(
                    matches!(
                        out,
                        DeliveryHandoffOutcome::InterruptedTransfer {
                            attempt_number,
                            bytes_written_this_attempt,
                            ..
                        } if attempt_number == expected_attempt
                            && bytes_written_this_attempt == expected_cutoff_u64
                    ),
                    "seed={seed} idx={idx} cutoff={cutoff}: unexpected outcome {out:?}"
                );

                // Every 5th step, also exercise a transient BlockedOnReauthorization + restart!
                if idx % 5 == 2 {
                    let mut auth_expired = auth_req.clone();
                    auth_expired.evaluated_at_epoch_secs = INTERVAL_END + 10;
                    ts += 1;
                    let blocked = worker
                        .deliver_request(
                            &HandoffRequest {
                                request_id: "req.u10.stress.A".to_owned(),
                                auth_request: &auth_expired,
                                expected_subject: ExpectedDeliverySubject::default(),
                                recorded_at_epoch_secs: ts,
                            },
                            &mut sink,
                        )
                        .expect("transient reauth block");
                    assert!(matches!(
                        blocked,
                        DeliveryHandoffOutcome::BlockedReauthorization { .. }
                    ));
                    drop(worker);

                    let (reopened_blocked, recon_blocked) =
                        PublisherDeliveryWorker::open_and_reconcile(tmp.path())
                            .expect("reconcile blocked");
                    assert_eq!(recon_blocked.total_exposure_count, 3, "seed={seed}");
                    assert_eq!(recon_blocked.blocked_reauthorization_intents().len(), 1);
                    drop(reopened_blocked);
                } else if idx % 7 == 4 {
                    // Every 7th step, exercise AmbiguousCommit -> restart -> Blocked -> Reconcile -> restart!
                    ts += 1;
                    let marked = worker
                        .mark_ambiguous_commit(
                            "req.u10.stress.A",
                            format!("stress ambiguous idx={idx}"),
                            ts,
                        )
                        .expect("mark ambiguous");
                    assert!(matches!(
                        marked.state(),
                        DeliveryIntentState::AmbiguousCommit { .. }
                    ));
                    drop(worker);

                    let (reopened_ambig, recon_ambig) =
                        PublisherDeliveryWorker::open_and_reconcile(tmp.path())
                            .expect("reconcile ambig");
                    assert_eq!(recon_ambig.total_exposure_count, 3, "seed={seed}");
                    assert_eq!(recon_ambig.ambiguous_commit_intents().len(), 1);
                    ts += 1;
                    let blocked_ambig = reopened_ambig
                        .deliver_request(
                            &HandoffRequest {
                                request_id: "req.u10.stress.A".to_owned(),
                                auth_request: &auth_req,
                                expected_subject: ExpectedDeliverySubject::default(),
                                recorded_at_epoch_secs: ts,
                            },
                            &mut sink,
                        )
                        .expect("blocked ambig");
                    assert!(matches!(
                        blocked_ambig,
                        DeliveryHandoffOutcome::BlockedAmbiguousCommit { .. }
                    ));
                    ts += 1;
                    let unlocked = reopened_ambig
                        .reconcile_ambiguous_commit(
                            "req.u10.stress.A",
                            AmbiguousCommitResolution::AllowRetryAfterVerification {
                                audit_note: format!("stress verified idx={idx}"),
                            },
                            ts,
                        )
                        .expect("unlock ambig");
                    assert_eq!(unlocked.state(), &DeliveryIntentState::Pending);
                    drop(reopened_ambig);
                } else {
                    drop(worker);
                }
            }

            // Final restart and clean full delivery!
            let (final_worker, final_recon) =
                PublisherDeliveryWorker::open_and_reconcile(tmp.path()).expect("final reconcile");
            assert_eq!(final_recon.total_exposure_count, 3, "seed={seed}");
            sink.push_action(SinkFaultAction::AcceptFull);
            expected_attempt += 1;
            ts += 1;
            let delivered = final_worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.stress.A".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject {
                            staged_bytes: Some(staged_probe.staged_bytes()),
                            ..ExpectedDeliverySubject::default()
                        },
                        recorded_at_epoch_secs: ts,
                    },
                    &mut sink,
                )
                .expect("final clean delivery");
            assert!(
                matches!(
                    delivered,
                    DeliveryHandoffOutcome::Delivered {
                        attempt_number,
                        bytes_written_this_attempt,
                        ..
                    } if attempt_number == expected_attempt
                        && bytes_written_this_attempt == u64::try_from(payload_len).unwrap()
                ),
                "seed={seed}: expected final Delivered on attempt {expected_attempt}, got {delivered:?}"
            );
            assert_eq!(
                sink.accepted_bytes_for_request("req.u10.stress.A"),
                Some(staged_probe.staged_bytes()),
                "seed={seed}: final delivered bytes must match committed bytes byte-for-byte"
            );

            // Restart once more at terminal Delivered and verify complete integrity + exact exposure count.
            drop(final_worker);
            let (_verify_worker, post_deliv_recon) =
                PublisherDeliveryWorker::open_and_reconcile(tmp.path())
                    .expect("reconcile post-delivered");
            assert_eq!(post_deliv_recon.total_exposure_count, 3, "seed={seed}");
            assert_eq!(post_deliv_recon.delivered_intents().len(), 1, "seed={seed}");
        }

        #[test]
        fn ambiguous_commit_resolutions_and_short_accepted_sink_preserve_safety_invariants() {
            use ken_bundle::publisher::{DeliverySink, SinkDeliveryRequest, SinkWriteOutcome};

            struct ShortAcceptedSink {
                destination: String,
                reported_bytes: u64,
            }

            impl DeliverySink for ShortAcceptedSink {
                fn destination_id(&self) -> &str {
                    &self.destination
                }

                fn write_committed_bytes(
                    &mut self,
                    _request: &SinkDeliveryRequest<'_>,
                ) -> SinkWriteOutcome {
                    SinkWriteOutcome::Accepted {
                        bytes_written: self.reported_bytes,
                    }
                }
            }

            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-resolutions-short-sink");
            let policy = build_policy(
                &pair,
                "policy.u10.res",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.res", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store);
            let queries = [public_projection_query("ds.u10.res")];
            let empty_labels = BTreeMap::new();
            let auth_pub = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::PublicMaterial,
                &fx.destinations.public_cdn,
            );
            let hreq_pub = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "res.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let commit_pub = |req_id: &str, tag: &str| {
                let staged = stage_candidate_for_store(
                    worker.store(),
                    &pair,
                    &policy,
                    &auth_pub,
                    &hreq_pub,
                    &queries[0],
                    tag,
                );
                let input = build_commit_input(
                    req_id,
                    &format!("{tag}.ken"),
                    &auth_pub,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_pub,
                    &staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                assert!(matches!(
                    worker.store().evaluate_and_commit(&input).expect("commit"),
                    CommitOutcome::CommittedAllow { .. }
                ));
                staged
            };

            // 1) A sink falsely returning Accepted with fewer bytes than committed_len must NOT mark Delivered!
            let staged_short = commit_pub("req.u10.short", "short");
            let mut short_sink = ShortAcceptedSink {
                destination: fx.destinations.public_cdn.clone(),
                reported_bytes: 12,
            };
            let short_out = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.short".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                    },
                    &mut short_sink,
                )
                .expect("short accepted treated as interrupted");
            assert!(matches!(
                short_out,
                DeliveryHandoffOutcome::InterruptedTransfer {
                    bytes_written_this_attempt: 12,
                    receipt_unknown: true,
                    ..
                }
            ));
            assert!(matches!(
                short_out.intent().state(),
                DeliveryIntentState::InProgress {
                    attempt_count: 1,
                    bytes_written: 12,
                }
            ));

            // 2) KeepBlocked resolution preserves operator hold in AmbiguousCommit until explicit release.
            let _staged_kb = commit_pub("req.u10.kb", "kb");
            let _ = worker
                .mark_ambiguous_commit("req.u10.kb", "ambiguous crash", EVAL_EPOCH_SECS + 2)
                .expect("mark kb");
            let kb_res = worker
                .reconcile_ambiguous_commit(
                    "req.u10.kb",
                    AmbiguousCommitResolution::KeepBlocked {
                        reason: "hold pending operator audit".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 3,
                )
                .expect("keep blocked");
            assert_eq!(
                kb_res.state(),
                &DeliveryIntentState::AmbiguousCommit {
                    detail: "hold pending operator audit".to_owned(),
                }
            );
            let mut kb_sink = InstrumentedSink::new(&fx.destinations.public_cdn);
            let kb_handoff = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.kb".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 4,
                    },
                    &mut kb_sink,
                )
                .expect("held intent blocks normal deliver_request");
            assert!(matches!(
                kb_handoff,
                DeliveryHandoffOutcome::BlockedAmbiguousCommit { ref detail, .. }
                    if detail == "hold pending operator audit"
            ));
            assert_eq!(kb_sink.call_count(), 0);

            // 3) ConfirmDelivered with exact committed byte count transitions AmbiguousCommit -> Delivered.
            let staged_cd = commit_pub("req.u10.cd", "cd");
            let _ = worker
                .mark_ambiguous_commit("req.u10.cd", "ambiguous ack", EVAL_EPOCH_SECS + 4)
                .expect("mark cd");
            let cd_len = u64::try_from(staged_cd.final_byte_len()).unwrap();
            let cd_res = worker
                .reconcile_ambiguous_commit(
                    "req.u10.cd",
                    AmbiguousCommitResolution::ConfirmDelivered {
                        attempt_count: 1,
                        bytes_delivered: cd_len,
                        audit_note: "confirmed exact sha256 receipt with sink audit log".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 5,
                )
                .expect("confirm delivered");
            assert_eq!(
                cd_res.state(),
                &DeliveryIntentState::Delivered {
                    attempt_count: 1,
                    bytes_delivered: cd_len,
                }
            );

            // Reconciling a non-ambiguous intent fails closed with IntentNotAmbiguous.
            let err_not_ambig = worker
                .reconcile_ambiguous_commit(
                    "req.u10.cd",
                    AmbiguousCommitResolution::AllowRetryAfterVerification {
                        audit_note: "already delivered".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 6,
                )
                .expect_err("non-ambiguous intent must fail");
            assert!(matches!(
                err_not_ambig,
                DeliveryError::IntentNotAmbiguous { .. }
            ));
            let _ = staged_short;
        }

        fn resign_state_and_head(root: &Path, generation: u64, mutator: &dyn Fn(&mut JsonValue)) {
            let state_path = root
                .join("state")
                .join(format!("gen-{generation:020}.state"));
            let mut state_env: JsonValue =
                serde_json::from_slice(&fs::read(&state_path).expect("read state"))
                    .expect("parse state");
            mutator(state_env.get_mut("payload").expect("state payload"));
            let new_state_digest =
                domain_digest_hex(STORE_STATE_DOMAIN, &state_env["payload"]).expect("digest state");
            state_env["envelopeDigest"] = JsonValue::String(new_state_digest.clone());
            fs::write(
                &state_path,
                canonicalize_value_jcs(&state_env).expect("jcs state"),
            )
            .expect("write state");

            let head_path = root.join("HEAD");
            let mut head_env: JsonValue =
                serde_json::from_slice(&fs::read(&head_path).expect("read HEAD"))
                    .expect("parse HEAD");
            head_env["payload"]["stateDigest"] = JsonValue::String(new_state_digest);
            let new_head_digest =
                domain_digest_hex(STORE_HEAD_DOMAIN, &head_env["payload"]).expect("digest head");
            head_env["envelopeDigest"] = JsonValue::String(new_head_digest);
            fs::write(
                &head_path,
                canonicalize_value_jcs(&head_env).expect("jcs head"),
            )
            .expect("write HEAD");
        }

        #[test]
        fn f1_cas_rejects_stale_state_before_on_transition_and_audit_and_blocks_ambiguous_overwrite()
         {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f1-cas-guards");
            let policy = build_policy(
                &pair,
                "policy.u10.f1",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.f1.cas", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store.clone());

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.f1.cas")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "f1-cas-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.f1.cas.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let CommitOutcome::CommittedAllow {
                delivery_intent, ..
            } = store.evaluate_and_commit(&input_a).expect("commit A")
            else {
                panic!("expected CommittedAllow");
            };
            let intent_id = delivery_intent.intent_id().to_owned();
            let byte_len = u64::try_from(delivery_intent.final_byte_len()).unwrap();

            // 1) Worker 1 transitions Pending -> InProgress(1, 0) cleanly.
            let in_prog_1 = DeliveryIntentState::InProgress {
                attempt_count: 1,
                bytes_written: 0,
            };
            let start_1 = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f1.cas.A".to_owned(),
                attempt_number: 1,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::Started,
                state_before: DeliveryIntentState::Pending,
                state_after: in_prog_1.clone(),
                bytes_written_this_attempt: 0,
                detail: "worker 1 start".to_owned(),
            };
            let _ = store
                .record_delivery_transition(&intent_id, in_prog_1.clone(), start_1.clone())
                .expect("first Pending -> InProgress(1) succeeds");

            // 2) Stale worker 2 attempting Pending -> InProgress(1) MUST fail CAS!
            let stale_err = store
                .record_delivery_transition(&intent_id, in_prog_1.clone(), start_1)
                .expect_err("stale state_before Pending must fail CAS");
            assert!(
                matches!(stale_err, StoreError::InvalidIntentTransition { .. }),
                "expected InvalidIntentTransition for stale Pending CAS, got {stale_err:?}"
            );

            // 3) Same-attempt InProgress(1) -> InProgress(1) with Started(1) MUST fail!
            let dup_start = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f1.cas.A".to_owned(),
                attempt_number: 1,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 2,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::Started,
                state_before: in_prog_1.clone(),
                state_after: in_prog_1.clone(),
                bytes_written_this_attempt: 0,
                detail: "duplicate attempt 1".to_owned(),
            };
            let dup_err = store
                .record_delivery_transition(&intent_id, in_prog_1.clone(), dup_start)
                .expect_err("InProgress(1) -> InProgress(1) Started(1) must fail");
            assert!(
                matches!(dup_err, StoreError::InvalidIntentTransition { .. }),
                "expected InvalidIntentTransition for duplicate attempt_number, got {dup_err:?}"
            );

            // 4) Skipping attempt number InProgress(1) -> InProgress(3) with Started(3) MUST fail!
            let in_prog_3 = DeliveryIntentState::InProgress {
                attempt_count: 3,
                bytes_written: 0,
            };
            let skip_start = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f1.cas.A".to_owned(),
                attempt_number: 3,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 3,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::Started,
                state_before: in_prog_1.clone(),
                state_after: in_prog_3.clone(),
                bytes_written_this_attempt: 0,
                detail: "skipped attempt 2".to_owned(),
            };
            let skip_err = store
                .record_delivery_transition(&intent_id, in_prog_3, skip_start)
                .expect_err("InProgress(1) -> InProgress(3) Started(3) must fail");
            assert!(
                matches!(skip_err, StoreError::InvalidIntentTransition { .. }),
                "expected InvalidIntentTransition for skipped attempt_number, got {skip_err:?}"
            );

            // 5) Flag AmbiguousCommit; stale BlockedOnReauthorization and non-reconciliation transitions MUST fail!
            let flagged = worker
                .mark_ambiguous_commit(
                    "req.u10.f1.cas.A",
                    "concurrent ambiguity flagged",
                    EVAL_EPOCH_SECS + 4,
                )
                .expect("mark ambiguous");
            let ambig_state = flagged.state().clone();

            let blocked_state = DeliveryIntentState::BlockedOnReauthorization {
                reason: "stale reauth failure".to_owned(),
            };
            let stale_block = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f1.cas.A".to_owned(),
                attempt_number: 0,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 5,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::BlockedOnReauthorization,
                state_before: in_prog_1.clone(),
                state_after: blocked_state.clone(),
                bytes_written_this_attempt: 0,
                detail: "stale reauth block".to_owned(),
            };
            assert!(
                matches!(
                    store.record_delivery_transition(
                        &intent_id,
                        blocked_state.clone(),
                        stale_block
                    ),
                    Err(StoreError::InvalidIntentTransition { .. })
                ),
                "stale BlockedOnReauthorization must not clear AmbiguousCommit"
            );

            // Even with matching state_before == AmbiguousCommit, BlockedOnReauthorization kind is forbidden!
            let direct_block = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f1.cas.A".to_owned(),
                attempt_number: 0,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 6,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::BlockedOnReauthorization,
                state_before: ambig_state.clone(),
                state_after: blocked_state.clone(),
                bytes_written_this_attempt: 0,
                detail: "non-reconciliation exit from AmbiguousCommit".to_owned(),
            };
            assert!(
                matches!(
                    store.record_delivery_transition(&intent_id, blocked_state, direct_block),
                    Err(StoreError::InvalidIntentTransition { .. })
                ),
                "AmbiguousCommit must only exit via ReconciledAmbiguousCommit"
            );

            // Even with matching state_before == AmbiguousCommit, Delivered kind is forbidden!
            let deliv_state = DeliveryIntentState::Delivered {
                attempt_count: 1,
                bytes_delivered: byte_len,
            };
            let direct_deliv = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f1.cas.A".to_owned(),
                attempt_number: 1,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 7,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::Delivered,
                state_before: ambig_state.clone(),
                state_after: deliv_state.clone(),
                bytes_written_this_attempt: byte_len,
                detail: "direct Delivered out of AmbiguousCommit".to_owned(),
            };
            assert!(
                matches!(
                    store.record_delivery_transition(&intent_id, deliv_state, direct_deliv),
                    Err(StoreError::InvalidIntentTransition { .. })
                ),
                "Delivered attempt must not overwrite AmbiguousCommit"
            );

            // 6) record_delivery_audit_event rejects stale state_before and mismatched state_after!
            let stale_audit = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f1.cas.A".to_owned(),
                attempt_number: 0,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 8,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::BlockedAmbiguousCommit,
                state_before: DeliveryIntentState::Pending,
                state_after: ambig_state.clone(),
                bytes_written_this_attempt: 0,
                detail: "stale state_before audit".to_owned(),
            };
            assert!(
                store
                    .record_delivery_audit_event(&intent_id, stale_audit)
                    .is_err(),
                "record_delivery_audit_event must reject stale state_before"
            );

            let mismatched_after_audit = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f1.cas.A".to_owned(),
                attempt_number: 0,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 9,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::BlockedAmbiguousCommit,
                state_before: ambig_state.clone(),
                state_after: DeliveryIntentState::Pending,
                bytes_written_this_attempt: 0,
                detail: "mismatched state_after audit".to_owned(),
            };
            assert!(
                store
                    .record_delivery_audit_event(&intent_id, mismatched_after_audit)
                    .is_err(),
                "record_delivery_audit_event must reject mismatched state_after"
            );

            // State must still be AmbiguousCommit throughout all rejected mutations.
            let snap = store.read_snapshot().expect("snap");
            assert_eq!(
                snap.delivery_intent(&intent_id).unwrap().state(),
                &ambig_state
            );
        }

        #[test]
        fn f1_concurrent_admin_revocation_rollback_or_policy_update_never_violates_pre_handoff_linearizability()
         {
            use std::sync::{Arc, Barrier};
            use std::thread;

            #[derive(Clone, Copy)]
            enum AdminOp {
                DisablePublication,
                RevokeIssuer,
                TightenPolicy,
            }

            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let policy_allow = build_policy(
                &pair,
                "policy.u10.f1.race",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let policy_tighter = build_policy_with_min_distinct(
                &pair,
                "policy.u10.f1.race",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                10,
                None,
                BTreeSet::new(),
            );

            let queries = [public_projection_query("ds.u10.f1.race")];
            let empty_labels = BTreeMap::new();
            let auth_req = build_auth_request(
                &pair,
                &policy_allow,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy_allow,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );

            let ops = [
                (AdminOp::DisablePublication, "disable_publication"),
                (AdminOp::RevokeIssuer, "revoke_trusted_issuer"),
                (AdminOp::TightenPolicy, "update_policy"),
            ];

            for (admin_op, expected_op_name) in ops {
                for round in 0..6 {
                    let tmp = TempStoreDir::new(&format!("f1-race-{expected_op_name}-{round}"));
                    let store = init_enabled_store(
                        tmp.path(),
                        &format!("store.u10.f1.race.{round}"),
                        &policy_allow,
                        &fx.domains,
                    );
                    let staged_a = stage_candidate_for_store(
                        &store,
                        &pair,
                        &policy_allow,
                        &auth_req,
                        &history_req,
                        &queries[0],
                        &format!("f1-race-{expected_op_name}-{round}"),
                    );
                    let input_a = build_commit_input(
                        "req.u10.f1.race.A",
                        "a.ken",
                        &auth_req,
                        &pair,
                        &queries,
                        &empty_labels,
                        &history_req,
                        &staged_a,
                        Some(&restricted_a),
                        &fx.worked_trace.cut_digest,
                    );
                    assert!(matches!(
                        store.evaluate_and_commit(&input_a).expect("commit A"),
                        CommitOutcome::CommittedAllow { .. }
                    ));

                    let barrier = Arc::new(Barrier::new(2));
                    let admin_barrier = Arc::clone(&barrier);
                    let admin_store = store.clone();
                    let tighter_clone = policy_tighter.clone();

                    let admin_handle = thread::spawn(move || {
                        admin_barrier.wait();
                        match admin_op {
                            AdminOp::DisablePublication => {
                                admin_store.disable_publication().expect("disable")
                            }
                            AdminOp::RevokeIssuer => admin_store
                                .revoke_trusted_issuer(ISSUER_ID)
                                .expect("revoke"),
                            AdminOp::TightenPolicy => {
                                admin_store.update_policy(tighter_clone).expect("update")
                            }
                        }
                    });

                    let worker = PublisherDeliveryWorker::new(store.clone());
                    let mut sink = InstrumentedSink::new(&fx.destinations.primary);
                    barrier.wait();
                    let outcome = worker
                        .deliver_request(
                            &HandoffRequest {
                                request_id: "req.u10.f1.race.A".to_owned(),
                                auth_request: &auth_req,
                                expected_subject: ExpectedDeliverySubject {
                                    staged_bytes: Some(staged_a.staged_bytes()),
                                    ..ExpectedDeliverySubject::default()
                                },
                                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                            },
                            &mut sink,
                        )
                        .expect("deliver_request must not error under valid concurrent admin op");
                    let admin_gen = admin_handle.join().expect("admin thread join");

                    // Inspect sealed tx journal to verify linearizable commit ordering:
                    // If any sink bytes were written, the delivery start transition MUST have
                    // committed BEFORE admin_gen!
                    let snap = store.read_snapshot().expect("snap");
                    let mut start_gen: Option<u64> = None;
                    for g in 1..=snap.generation() {
                        let tx_path = tmp.path().join("tx").join(format!("gen-{g:020}.tx"));
                        let tx_env: JsonValue =
                            serde_json::from_slice(&fs::read(&tx_path).expect("read tx"))
                                .expect("parse tx");
                        let op = tx_env["payload"]["operation"].as_str().unwrap_or("");
                        if op == "begin_reauthorized_delivery" || op == "record_delivery_transition"
                        {
                            // Check state at generation g to see if intent entered InProgress.
                            let st_path =
                                tmp.path().join("state").join(format!("gen-{g:020}.state"));
                            let st_env: JsonValue =
                                serde_json::from_slice(&fs::read(&st_path).expect("read state"))
                                    .expect("parse state");
                            let intents = st_env["payload"]["deliveryIntents"]
                                .as_object()
                                .expect("intents map");
                            if intents
                                .values()
                                .any(|v| v["state"]["state"] == "in_progress")
                            {
                                start_gen.get_or_insert(g);
                            }
                        }
                    }

                    if sink.total_bytes_written() > 0 {
                        let g_start = start_gen.expect("sink bytes written without InProgress tx");
                        assert!(
                            g_start < admin_gen,
                            "{expected_op_name} round {round}: TOCTOU violation! admin op committed at gen {admin_gen} BEFORE InProgress committed at gen {g_start}, yet sink wrote {} bytes",
                            sink.total_bytes_written()
                        );
                    } else {
                        assert!(
                            matches!(
                                outcome,
                                DeliveryHandoffOutcome::BlockedReauthorization { .. }
                            ),
                            "{expected_op_name} round {round}: expected BlockedReauthorization when 0 bytes written, got {outcome:?}"
                        );
                        assert_eq!(snap.total_exposure_count(), 3);
                    }
                }
            }
        }

        #[test]
        fn f2_numeric_and_identity_invariants_enforced_on_write_reconcile_and_recovery() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                "policy.u10.f2",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let queries = [public_projection_query("ds.u10.f2")];
            let empty_labels = BTreeMap::new();
            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );

            // Part A: Write-time enforcement on transition_delivery_intent, record_delivery_transition,
            // and record_delivery_audit_event, plus ConfirmDelivered attempt_count floor.
            {
                let tmp = TempStoreDir::new("f2-write-invariants");
                let store = init_enabled_store(tmp.path(), "store.u10.f2.w", &policy, &fx.domains);
                let worker = PublisherDeliveryWorker::new(store.clone());
                let staged_a = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
                    &queries[0],
                    "f2-write-a",
                );
                let input_a = build_commit_input(
                    "req.u10.f2.A",
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged_a,
                    Some(&restricted_a),
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    delivery_intent, ..
                } = store.evaluate_and_commit(&input_a).expect("commit A")
                else {
                    panic!("expected CommittedAllow");
                };
                let intent_id = delivery_intent.intent_id().to_owned();
                let byte_len = u64::try_from(delivery_intent.final_byte_len()).unwrap();

                // Invalid DeliveryIntentState on transition_delivery_intent:
                for bad_state in [
                    DeliveryIntentState::Delivered {
                        attempt_count: 0,
                        bytes_delivered: byte_len,
                    },
                    DeliveryIntentState::Delivered {
                        attempt_count: 1,
                        bytes_delivered: byte_len + 1,
                    },
                    DeliveryIntentState::InProgress {
                        attempt_count: 0,
                        bytes_written: 0,
                    },
                    DeliveryIntentState::InProgress {
                        attempt_count: 1,
                        bytes_written: byte_len + 1,
                    },
                ] {
                    assert!(
                        store
                            .transition_delivery_intent(&intent_id, bad_state.clone())
                            .is_err(),
                        "transition_delivery_intent must reject invalid state {bad_state:?}"
                    );
                }

                // Invalid DeliveryAttemptRecord fields on record_delivery_transition:
                let valid_inprog = DeliveryIntentState::InProgress {
                    attempt_count: 1,
                    bytes_written: 0,
                };
                let base_start = DeliveryAttemptRecord {
                    intent_id: intent_id.clone(),
                    request_id: "req.u10.f2.A".to_owned(),
                    attempt_number: 1,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                    destination: fx.destinations.primary.clone(),
                    kind: DeliveryAttemptKind::Started,
                    state_before: DeliveryIntentState::Pending,
                    state_after: valid_inprog.clone(),
                    bytes_written_this_attempt: 0,
                    detail: "base".to_owned(),
                };
                let bad_attempts = [
                    {
                        let mut a = base_start.clone();
                        a.intent_id = "intent.wrong".to_owned();
                        a
                    },
                    {
                        let mut a = base_start.clone();
                        a.request_id = "req.wrong".to_owned();
                        a
                    },
                    {
                        let mut a = base_start.clone();
                        a.destination = "dest.wrong".to_owned();
                        a
                    },
                    {
                        let mut a = base_start.clone();
                        a.attempt_number = 0;
                        a
                    },
                    {
                        let mut a = base_start.clone();
                        a.bytes_written_this_attempt = 1;
                        a
                    },
                    {
                        let mut a = base_start.clone();
                        a.state_after = DeliveryIntentState::Pending;
                        a
                    },
                ];
                for bad in bad_attempts {
                    assert!(
                        store
                            .record_delivery_transition(
                                &intent_id,
                                valid_inprog.clone(),
                                bad.clone()
                            )
                            .is_err(),
                        "record_delivery_transition must reject invalid attempt {bad:?}"
                    );
                }

                // Invalid DeliveryAttemptRecord fields on record_delivery_audit_event (CR-5):
                // Use a separate AmbiguousCommit intent with matching state_before/state_after,
                // prove the unchanged baseline audit record succeeds, then mutate each identity
                // and numeric field independently so each validation runs past the state guard.
                let auth_audit = build_auth_request(
                    &pair,
                    &policy,
                    "aud.partner-a",
                    ReleaseMode::PublicMaterial,
                    &fx.destinations.public_cdn,
                );
                let hreq_audit = HistoryQueryRequest::from_policy(
                    &policy,
                    "aud.partner-a",
                    "f2-audit.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                );
                let staged_audit = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_audit,
                    &hreq_audit,
                    &queries[0],
                    "f2-write-audit",
                );
                let input_audit = build_commit_input(
                    "req.u10.f2.audit",
                    "f2-audit.ken",
                    &auth_audit,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_audit,
                    &staged_audit,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    delivery_intent: audit_intent,
                    ..
                } = store
                    .evaluate_and_commit(&input_audit)
                    .expect("commit audit intent")
                else {
                    panic!("expected CommittedAllow for audit intent");
                };
                let audit_intent_id = audit_intent.intent_id().to_owned();
                let ambig_intent = worker
                    .mark_ambiguous_commit(
                        "req.u10.f2.audit",
                        "ambiguous commit for audit field validation",
                        EVAL_EPOCH_SECS + 1,
                    )
                    .expect("mark audit intent ambiguous");
                let ambig_state = ambig_intent.state().clone();

                let base_audit = DeliveryAttemptRecord {
                    intent_id: audit_intent_id.clone(),
                    request_id: "req.u10.f2.audit".to_owned(),
                    attempt_number: 0,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 2,
                    destination: fx.destinations.public_cdn.clone(),
                    kind: DeliveryAttemptKind::BlockedAmbiguousCommit,
                    state_before: ambig_state.clone(),
                    state_after: ambig_state,
                    bytes_written_this_attempt: 0,
                    detail: "baseline valid audit".to_owned(),
                };
                let accepted_audit = store
                    .record_delivery_audit_event(&audit_intent_id, base_audit.clone())
                    .expect(
                        "unchanged baseline audit record must succeed on AmbiguousCommit intent",
                    );
                assert_eq!(accepted_audit.state(), ambig_intent.state());

                for (label, bad_audit) in [
                    ("mismatched intent_id", {
                        let mut a = base_audit.clone();
                        a.intent_id = "intent.wrong".to_owned();
                        a
                    }),
                    ("mismatched request_id", {
                        let mut a = base_audit.clone();
                        a.request_id = "req.wrong".to_owned();
                        a
                    }),
                    ("mismatched destination", {
                        let mut a = base_audit.clone();
                        a.destination = "dest.wrong".to_owned();
                        a
                    }),
                    ("non-zero attempt_number", {
                        let mut a = base_audit.clone();
                        a.attempt_number = 1;
                        a
                    }),
                    ("non-zero bytes_written_this_attempt", {
                        let mut a = base_audit.clone();
                        a.bytes_written_this_attempt = 1;
                        a
                    }),
                ] {
                    assert!(
                        matches!(
                            store.record_delivery_audit_event(&audit_intent_id, bad_audit.clone()),
                            Err(StoreError::InvalidDeliveryAttempt { .. })
                        ),
                        "record_delivery_audit_event must reject {label}: {bad_audit:?}"
                    );
                }

                // ConfirmDelivered must reject attempt_count < highest_transfer_attempt!
                let mut sink = InstrumentedSink::with_actions(
                    &fx.destinations.primary,
                    [
                        SinkFaultAction::InterruptAfterBytes {
                            bytes_to_write: 10,
                            detail: "interrupt 1".to_owned(),
                        },
                        SinkFaultAction::InterruptAfterBytes {
                            bytes_to_write: 20,
                            detail: "interrupt 2".to_owned(),
                        },
                    ],
                );
                for ts_off in [10, 20] {
                    let out = worker
                        .deliver_request(
                            &HandoffRequest {
                                request_id: "req.u10.f2.A".to_owned(),
                                auth_request: &auth_req,
                                expected_subject: ExpectedDeliverySubject::default(),
                                recorded_at_epoch_secs: EVAL_EPOCH_SECS + ts_off,
                            },
                            &mut sink,
                        )
                        .expect("interrupted attempt");
                    assert!(matches!(
                        out,
                        DeliveryHandoffOutcome::InterruptedTransfer { .. }
                    ));
                }
                let _ = worker
                    .mark_ambiguous_commit(
                        "req.u10.f2.A",
                        "ambiguity after 2 attempts",
                        EVAL_EPOCH_SECS + 30,
                    )
                    .expect("mark ambiguous");

                // Attempt count 1 < highest_transfer_attempt (2) MUST fail!
                let low_attempt_err = worker
                    .reconcile_ambiguous_commit(
                        "req.u10.f2.A",
                        AmbiguousCommitResolution::ConfirmDelivered {
                            attempt_count: 1,
                            bytes_delivered: byte_len,
                            audit_note: "understated attempt count".to_owned(),
                        },
                        EVAL_EPOCH_SECS + 31,
                    )
                    .expect_err(
                        "ConfirmDelivered with attempt_count < highest_transfer_attempt must fail",
                    );
                assert!(
                    matches!(
                        low_attempt_err,
                        DeliveryError::InvalidReconciliationResolution { .. }
                    ),
                    "expected InvalidReconciliationResolution, got {low_attempt_err:?}"
                );

                // Attempt count 2 == highest_transfer_attempt succeeds!
                let confirmed = worker
                    .reconcile_ambiguous_commit(
                        "req.u10.f2.A",
                        AmbiguousCommitResolution::ConfirmDelivered {
                            attempt_count: 2,
                            bytes_delivered: byte_len,
                            audit_note: "confirmed after 2 attempts".to_owned(),
                        },
                        EVAL_EPOCH_SECS + 32,
                    )
                    .expect("ConfirmDelivered with attempt_count == 2 succeeds");
                assert_eq!(
                    confirmed.state(),
                    &DeliveryIntentState::Delivered {
                        attempt_count: 2,
                        bytes_delivered: byte_len,
                    }
                );
            }

            // Part B: Read/recovery integrity enforcement on tampered DeliveryIntentState and DeliveryAttemptRecord.
            {
                let tmp = TempStoreDir::new("f2-read-tamper-state");
                let store = init_enabled_store(tmp.path(), "store.u10.f2.r1", &policy, &fx.domains);
                let staged_a = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
                    &queries[0],
                    "f2-read-a",
                );
                let input_a = build_commit_input(
                    "req.u10.f2.R1",
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged_a,
                    Some(&restricted_a),
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    generation,
                    delivery_intent,
                    ..
                } = store.evaluate_and_commit(&input_a).expect("commit A")
                else {
                    panic!("expected CommittedAllow");
                };
                let intent_id = delivery_intent.intent_id().to_owned();
                let byte_len = u64::try_from(delivery_intent.final_byte_len()).unwrap();

                resign_state_and_head(tmp.path(), generation, &|payload| {
                    payload["deliveryIntents"][&intent_id]["state"] = json!({
                        "state": "delivered",
                        "attempt_count": 0,
                        "bytes_delivered": byte_len + 5
                    });
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("tampered Delivered state must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::DeliveryIntentInvalidState { intent_id: id, .. }
                                    if id == &intent_id
                            ))
                    ),
                    "expected DeliveryIntentInvalidState on tampered Delivered state, got {err:?}"
                );
            }

            {
                let tmp = TempStoreDir::new("f2-read-tamper-attempt");
                let store = init_enabled_store(tmp.path(), "store.u10.f2.r2", &policy, &fx.domains);
                let worker = PublisherDeliveryWorker::new(store.clone());
                let staged_a = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
                    &queries[0],
                    "f2-read-attempt-a",
                );
                let input_a = build_commit_input(
                    "req.u10.f2.R2",
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged_a,
                    Some(&restricted_a),
                    &fx.worked_trace.cut_digest,
                );
                let mut sink = InstrumentedSink::new(&fx.destinations.primary);
                let out = worker
                    .commit_and_deliver(&input_a, &mut sink)
                    .expect("deliver R2");
                let intent_id = out.handoff().unwrap().intent().intent_id().to_owned();
                let generation = store.read_snapshot().expect("snap").generation();

                resign_state_and_head(tmp.path(), generation, &|payload| {
                    payload["deliveryAttempts"][&intent_id][0]["destination"] =
                        JsonValue::String("dest.forged".to_owned());
                    payload["deliveryAttempts"][&intent_id][0]["attemptNumber"] = json!(0);
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("tampered DeliveryAttemptRecord must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::InvalidDeliveryAttemptRecord {
                                    intent_id: id,
                                    attempt_index: 0,
                                    ..
                                } if id == &intent_id
                            ))
                    ),
                    "expected InvalidDeliveryAttemptRecord on tampered DeliveryAttemptRecord, got {err:?}"
                );
            }
        }

        #[test]
        fn f3_superseded_policy_digest_blocks_handoff_and_missing_auth_snapshot_fails_closed() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f3-policy-superseded");

            // 1) Commit a 5-unit candidate under min_distinct_units = 5.
            let policy_min5 = build_policy_with_min_distinct(
                &pair,
                "policy.u10.f3",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                5,
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.f3", &policy_min5, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store.clone());

            let auth_req = build_auth_request(
                &pair,
                &policy_min5,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.f3")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy_min5,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate_for_store(
                &store,
                &pair,
                &policy_min5,
                &auth_req,
                &history_req,
                &queries[0],
                "f3-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.f3.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let CommitOutcome::CommittedAllow { .. } =
                store.evaluate_and_commit(&input_a).expect("commit A")
            else {
                panic!("expected CommittedAllow");
            };

            // 2) Tighten min_distinct_units to 10 under the SAME (policy_id, revision)!
            let policy_min10 = build_policy_with_min_distinct(
                &pair,
                "policy.u10.f3",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                10,
                None,
                BTreeSet::new(),
            );
            assert_ne!(policy_min5.policy_digest(), policy_min10.policy_digest());
            store
                .update_policy(policy_min10.clone())
                .expect("tighten policy under same (policy_id, rev)");

            // 3) deliver_request MUST block with BlockedReauthorization, 0 sink bytes, 100% retained exposures!
            let mut sink = InstrumentedSink::new(&fx.destinations.primary);
            let out = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.f3.A".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject {
                            staged_bytes: Some(staged_a.staged_bytes()),
                            ..ExpectedDeliverySubject::default()
                        },
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                    &mut sink,
                )
                .expect("deliver_request blocked by superseded policy");
            assert!(
                matches!(
                    out,
                    DeliveryHandoffOutcome::BlockedReauthorization {
                        ref block_reason,
                        public_status: PublicReleaseStatus::Blocked {
                            code: RELEASE_BLOCKED_CODE
                        },
                        ..
                    } if matches!(
                        block_reason,
                        ReauthorizationBlockReason::PolicySuperseded {
                            committed_policy_digest,
                            current_policy_digest,
                        } if committed_policy_digest == policy_min5.policy_digest()
                            && current_policy_digest.as_deref() == Some(policy_min10.policy_digest())
                    )
                ),
                "expected BlockedReauthorization(PolicySuperseded), got {out:?}"
            );
            assert_eq!(out.bytes_written_this_attempt(), 0);
            assert_eq!(sink.total_bytes_written(), 0);
            assert_eq!(sink.call_count(), 0);
            assert_eq!(
                store.read_snapshot().expect("snap").total_exposure_count(),
                3
            );

            // 4) Committed Allow decision lacking authorizationSnapshot must fail integrity verification!
            let tmp2 = TempStoreDir::new("f3-missing-auth-snapshot");
            let store2 =
                init_enabled_store(tmp2.path(), "store.u10.f3.snap", &policy_min5, &fx.domains);
            let CommitOutcome::CommittedAllow {
                generation,
                decision,
                delivery_intent,
                ..
            } = store2.evaluate_and_commit(&input_a).expect("commit A2")
            else {
                panic!("expected CommittedAllow");
            };
            let old_dec_id = decision.decision_digest().to_owned();
            let intent_id = delivery_intent.intent_id().to_owned();

            resign_state_and_head(tmp2.path(), generation, &|payload| {
                // Remove authorizationSnapshot and recompute valid digests so only verify_decisions catches it!
                let mut dec = payload["decisions"]
                    .as_object_mut()
                    .expect("decisions map")
                    .remove(&old_dec_id)
                    .expect("old decision");
                dec["authorizationSnapshot"] = JsonValue::Null;

                let subject_payload = json!({
                    "audience": dec["audience"],
                    "authorizationSnapshot": JsonValue::Null,
                    "coverageOutcome": dec["coverageOutcome"],
                    "destination": dec["destination"],
                    "disclosureInventoryDigest": dec["disclosureInventoryDigest"],
                    "historySnapshotDigest": dec["historySnapshotDigest"],
                    "orderedDomainHeadsRead": dec["orderedDomainHeadsRead"],
                    "overlapIndexDigest": dec["overlapIndexDigest"],
                    "overlapIndexGeneration": dec["overlapIndexGeneration"],
                    "policyDigest": dec["policyDigest"],
                    "policyId": dec["policyId"],
                    "policyRevision": dec["policyRevision"],
                    "principal": dec["principal"],
                    "projectedIdentities": dec["projectedIdentities"],
                    "purpose": dec["purpose"],
                    "releaseMode": dec["releaseMode"],
                    "requestId": dec["requestId"],
                    "ruleVersion": DISCLOSURE_RULE_VERSION,
                    "sourceIdentities": dec["sourceIdentities"],
                    "stagedSubject": dec["stagedSubject"],
                    "version": RELEASE_DECISION_SUBJECT_DOMAIN,
                });
                let new_subj_digest =
                    domain_digest_hex(RELEASE_DECISION_SUBJECT_DOMAIN, &subject_payload)
                        .expect("subj digest");
                dec["decisionSubjectDigest"] = JsonValue::String(new_subj_digest.clone());

                let dec_payload = json!({
                    "audience": dec["audience"],
                    "authorizationSnapshot": JsonValue::Null,
                    "coverageOutcome": dec["coverageOutcome"],
                    "decisionSubjectDigest": new_subj_digest,
                    "denyReasons": dec["denyReasons"],
                    "destination": dec["destination"],
                    "disclosureInventoryDigest": dec["disclosureInventoryDigest"],
                    "historySnapshotDigest": dec["historySnapshotDigest"],
                    "orderedDomainHeadsRead": dec["orderedDomainHeadsRead"],
                    "outcome": dec["verdict"],
                    "overlapIndexDigest": dec["overlapIndexDigest"],
                    "overlapIndexGeneration": dec["overlapIndexGeneration"],
                    "phase": dec["phase"],
                    "policyDigest": dec["policyDigest"],
                    "policyId": dec["policyId"],
                    "policyRevision": dec["policyRevision"],
                    "principal": dec["principal"],
                    "projectedIdentities": dec["projectedIdentities"],
                    "purpose": dec["purpose"],
                    "releaseMode": dec["releaseMode"],
                    "requestId": dec["requestId"],
                    "residualPartitionDigest": dec["residualPartitionDigest"],
                    "reviewReasons": dec["reviewReasons"],
                    "ruleVersion": DISCLOSURE_RULE_VERSION,
                    "sourceIdentities": dec["sourceIdentities"],
                    "stagedSubject": dec["stagedSubject"],
                    "version": RELEASE_DECISION_VERSION,
                });
                let new_dec_id =
                    domain_digest_hex(RELEASE_DECISION_DOMAIN, &dec_payload).expect("dec digest");
                dec["decisionDigest"] = JsonValue::String(new_dec_id.clone());
                payload["decisions"]
                    .as_object_mut()
                    .unwrap()
                    .insert(new_dec_id.clone(), dec);

                // Update delivery intent decisionId + intentDigest.
                let intent = &mut payload["deliveryIntents"][&intent_id];
                intent["decisionId"] = JsonValue::String(new_dec_id.clone());
                let intent_body = json!({
                    "applicableDomains": intent["applicableDomains"],
                    "artifactDigest": intent["artifactDigest"],
                    "audience": intent["audience"],
                    "carrierKind": intent["carrierKind"],
                    "committedGeneration": intent["committedGeneration"],
                    "decisionId": intent["decisionId"],
                    "destination": intent["destination"],
                    "distributionDigest": intent["distributionDigest"],
                    "exposureIds": intent["exposureIds"],
                    "finalByteDigest": intent["finalByteDigest"],
                    "finalByteLen": intent["finalByteLen"],
                    "intentId": intent["intentId"],
                    "policyDigest": intent["policyDigest"],
                    "policyId": intent["policyId"],
                    "policyRevision": intent["policyRevision"],
                    "principal": intent["principal"],
                    "purpose": intent["purpose"],
                    "releaseMode": intent["releaseMode"],
                    "requestId": intent["requestId"],
                    "stagedCandidateDigest": intent["stagedCandidateDigest"],
                });
                intent["intentDigest"] = JsonValue::String(
                    domain_digest_hex(DELIVERY_INTENT_DOMAIN, &intent_body).expect("intent digest"),
                );

                // Update request binding decisionId.
                payload["requestBindings"]["req.u10.f3.A"]["decisionId"] =
                    JsonValue::String(new_dec_id.clone());

                // Update exposures & partition head digests + watermarks.
                let parts = payload["ledger"]["partitions"]
                    .as_object_mut()
                    .expect("partitions");
                let mut new_heads = BTreeMap::new();
                for (dom, part) in parts.iter_mut() {
                    let mut head_digest = domain_digest_hex(
                        DOMAIN_HEAD_DOMAIN,
                        &json!({ "domainId": dom, "sequence": 0, "kind": "genesis" }),
                    )
                    .expect("genesis");
                    for exp in part["exposures"].as_array_mut().expect("exposures") {
                        if exp["decisionId"] == old_dec_id {
                            exp["decisionId"] = JsonValue::String(new_dec_id.clone());
                        }
                        let exp_digest =
                            domain_digest_hex(EXPOSURE_RECORD_DOMAIN, exp).expect("exp digest");
                        let seq = exp["sequence"].as_u64().unwrap();
                        head_digest = domain_digest_hex(
                            DOMAIN_HEAD_DOMAIN,
                            &json!({
                                "domainId": dom,
                                "prevHeadDigest": head_digest,
                                "sequence": seq,
                                "exposureDigest": exp_digest,
                            }),
                        )
                        .expect("chain head");
                    }
                    part["claimedHeadDigest"] = JsonValue::String(head_digest.clone());
                    new_heads.insert(dom.clone(), head_digest);
                }
                if let Some(wms) = payload["ledger"]["watermarks"].as_object_mut() {
                    for (dom, wm) in wms.iter_mut() {
                        if let Some(hd) = new_heads.get(dom) {
                            wm["expectedHeadDigest"] = JsonValue::String(hd.clone());
                        }
                    }
                }
            });

            let err = PublisherStore::open(tmp2.path()).expect_err(
                "committed Allow decision missing authorizationSnapshot must fail closed",
            );
            assert!(
                matches!(
                    err,
                    StoreError::IntegrityCheckFailed { ref violations }
                        if violations.iter().any(|v| matches!(
                            v,
                            IntegrityViolation::AllowDecisionMissingAuthorizationSnapshot { .. }
                        ))
                ),
                "expected AllowDecisionMissingAuthorizationSnapshot, got {err:?}"
            );
        }

        #[test]
        fn f4_inspect_uncommitted_trailing_commits_verifies_integrity_and_envelope_identity() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                "policy.u10.f4",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let queries = [public_projection_query("ds.u10.f4")];
            let empty_labels = BTreeMap::new();
            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );

            // 1) Corrupted store fails closed on inspect_uncommitted_trailing_commits!
            {
                let tmp = TempStoreDir::new("f4-corrupt-inspect");
                let store =
                    init_enabled_store(tmp.path(), "store.u10.f4.corrupt", &policy, &fx.domains);
                let staged_a = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
                    &queries[0],
                    "f4-corrupt-a",
                );
                let input_a = build_commit_input(
                    "req.u10.f4.corrupt",
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged_a,
                    Some(&restricted_a),
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    delivery_intent, ..
                } = store.evaluate_and_commit(&input_a).expect("commit A")
                else {
                    panic!("expected CommittedAllow");
                };
                // Corrupt the committed blob on disk.
                let blob_path = tmp
                    .path()
                    .join("blobs")
                    .join(format!("{}.blob", delivery_intent.final_byte_digest()));
                fs::write(&blob_path, b"corrupted").expect("corrupt blob");

                let err = store.inspect_uncommitted_trailing_commits().expect_err(
                    "corrupted store must fail closed on inspect_uncommitted_trailing_commits",
                );
                assert!(
                    matches!(err, StoreError::IntegrityCheckFailed { .. }),
                    "expected IntegrityCheckFailed, got {err:?}"
                );
            }

            // 2) Foreign store_id and wrong inner generation trailing .tx envelopes report valid_envelope: false!
            {
                let tmp = TempStoreDir::new("f4-spoofed-trailing");
                let store =
                    init_enabled_store(tmp.path(), "store.u10.f4.real", &policy, &fx.domains);
                let committed_gen = store.read_snapshot().expect("snap").generation();

                let write_sealed_tx = |filename_gen: u64, tx_store_id: &str, inner_gen: u64| {
                    let payload = json!({
                        "storeId": tx_store_id,
                        "generation": inner_gen,
                        "prevGeneration": committed_gen,
                        "prevStateDigest": null,
                        "prevTxDigest": null,
                        "operation": "commit_allow",
                        "requestId": "req.spoofed",
                        "decisionId": "dec.spoofed",
                        "deliveryIntentId": "intent.spoofed",
                        "advancedDomains": []
                    });
                    let digest = domain_digest_hex(STORE_TX_DOMAIN, &payload).expect("tx digest");
                    let env = json!({
                        "magic": PUBLISHER_STORE_MAGIC,
                        "formatVersion": PUBLISHER_STORE_FORMAT_VERSION,
                        "domain": STORE_TX_DOMAIN,
                        "payload": payload,
                        "envelopeDigest": digest,
                    });
                    let path = tmp
                        .path()
                        .join("tx")
                        .join(format!("gen-{filename_gen:020}.tx"));
                    fs::write(&path, canonicalize_value_jcs(&env).expect("jcs")).expect("write tx");
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                            .expect("chmod 0600");
                    }
                };

                // Foreign store_id with matching generation.
                write_sealed_tx(committed_gen + 1, "store.foreign.evil", committed_gen + 1);
                // Matching store_id with mismatched inner generation.
                write_sealed_tx(committed_gen + 2, "store.u10.f4.real", committed_gen + 99);

                let trailing = store
                    .inspect_uncommitted_trailing_commits()
                    .expect("inspect trailing");
                assert_eq!(trailing.len(), 2);
                for entry in &trailing {
                    assert!(
                        !entry.valid_envelope,
                        "spoofed trailing tx must have valid_envelope == false: {entry:?}"
                    );
                    assert_eq!(entry.operation, None);
                    assert_eq!(entry.request_id, None);
                    assert_eq!(entry.decision_id, None);
                    assert_eq!(entry.delivery_intent_id, None);
                }

                // Also confirm open_and_reconcile & reconcile_pending_deliveries see the exact same consistent snapshot.
                let (reopened, report) =
                    PublisherDeliveryWorker::open_and_reconcile(tmp.path()).expect("reconcile");
                assert_eq!(
                    report.committed_generation,
                    report.store_recovery.committed_generation
                );
                assert_eq!(report.uncommitted_trailing_commits, trailing);

                let report2 = reopened
                    .reconcile_pending_deliveries()
                    .expect("reconcile_pending_deliveries");
                assert_eq!(
                    report2.committed_generation,
                    report2.store_recovery.committed_generation
                );
                assert_eq!(report2.uncommitted_trailing_commits, trailing);
            }
        }

        #[test]
        fn f5_audit_event_rejects_transfer_kinds_and_non_ambiguous_states_without_bricking_store() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f5-audit-event-guard");
            let policy = build_policy(
                &pair,
                "policy.u10.f5",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.f5", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store.clone());

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.f5")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "f5-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.f5.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let CommitOutcome::CommittedAllow {
                delivery_intent, ..
            } = store.evaluate_and_commit(&input_a).expect("commit A")
            else {
                panic!("expected CommittedAllow");
            };
            let intent_id = delivery_intent.intent_id().to_owned();
            let byte_len = u64::try_from(delivery_intent.final_byte_len()).unwrap();

            // 1) BlockedAmbiguousCommit MUST be rejected on a Pending intent.
            let blocked_on_pending = DeliveryAttemptRecord {
                intent_id: intent_id.clone(),
                request_id: "req.u10.f5.A".to_owned(),
                attempt_number: 0,
                recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                destination: fx.destinations.primary.clone(),
                kind: DeliveryAttemptKind::BlockedAmbiguousCommit,
                state_before: DeliveryIntentState::Pending,
                state_after: DeliveryIntentState::Pending,
                bytes_written_this_attempt: 0,
                detail: "blocked audit on pending".to_owned(),
            };
            assert!(
                matches!(
                    store.record_delivery_audit_event(&intent_id, blocked_on_pending),
                    Err(StoreError::InvalidDeliveryAttempt { .. })
                ),
                "BlockedAmbiguousCommit must be rejected on Pending intent"
            );

            // 2) Move intent to InProgress(attempt_count: 1, bytes_written: 16).
            let mut sink = InstrumentedSink::with_actions(
                &fx.destinations.primary,
                [
                    SinkFaultAction::InterruptAfterBytes {
                        bytes_to_write: 16,
                        detail: "interrupt at 16".to_owned(),
                    },
                    SinkFaultAction::AcceptFull,
                ],
            );
            let interrupted = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.f5.A".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 2,
                    },
                    &mut sink,
                )
                .expect("interrupted attempt 1");
            let in_prog_state = interrupted.intent().state().clone();

            // Calling record_delivery_audit_event with transfer kinds (attempt_number: 2 > 1)
            // MUST fail with InvalidDeliveryAttempt and NEVER brick store integrity!
            for (kind, bytes) in [
                (DeliveryAttemptKind::Started, 0),
                (DeliveryAttemptKind::PartialTransfer, 16),
                (DeliveryAttemptKind::AmbiguousSinkOutcome, 16),
                (DeliveryAttemptKind::Delivered, byte_len),
            ] {
                let bad_audit = DeliveryAttemptRecord {
                    intent_id: intent_id.clone(),
                    request_id: "req.u10.f5.A".to_owned(),
                    attempt_number: 2,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 3,
                    destination: fx.destinations.primary.clone(),
                    kind,
                    state_before: in_prog_state.clone(),
                    state_after: in_prog_state.clone(),
                    bytes_written_this_attempt: bytes,
                    detail: format!("forged {kind:?} audit on InProgress"),
                };
                assert!(
                    matches!(
                        store.record_delivery_audit_event(&intent_id, bad_audit),
                        Err(StoreError::InvalidDeliveryAttempt { .. })
                    ),
                    "record_delivery_audit_event must reject {kind:?} on InProgress intent"
                );
            }
            let _ = store
                .verify_integrity()
                .expect("store integrity must remain clean after rejected InProgress audit events");

            // 3) Complete delivery to Delivered(attempt_count: 2).
            let delivered = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.f5.A".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 4,
                    },
                    &mut sink,
                )
                .expect("delivered attempt 2");
            let delivered_state = delivered.intent().state().clone();

            // Transfer kinds (attempt_number: 3 > 2) and BlockedAmbiguousCommit MUST be rejected on Delivered!
            for (kind, attempt_number, bytes) in [
                (DeliveryAttemptKind::Started, 3, 0),
                (DeliveryAttemptKind::PartialTransfer, 3, 16),
                (DeliveryAttemptKind::Delivered, 3, byte_len),
                (DeliveryAttemptKind::BlockedAmbiguousCommit, 0, 0),
            ] {
                let bad_audit = DeliveryAttemptRecord {
                    intent_id: intent_id.clone(),
                    request_id: "req.u10.f5.A".to_owned(),
                    attempt_number,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 5,
                    destination: fx.destinations.primary.clone(),
                    kind,
                    state_before: delivered_state.clone(),
                    state_after: delivered_state.clone(),
                    bytes_written_this_attempt: bytes,
                    detail: format!("forged {kind:?} audit on Delivered"),
                };
                assert!(
                    matches!(
                        store.record_delivery_audit_event(&intent_id, bad_audit),
                        Err(StoreError::InvalidDeliveryAttempt { .. })
                    ),
                    "record_delivery_audit_event must reject {kind:?} on Delivered intent"
                );
            }
            let _ = store
                .verify_integrity()
                .expect("store integrity must remain clean after rejected Delivered audit events");
        }

        #[test]
        fn mark_ambiguous_commit_succeeds_from_blocked_on_reauthorization() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f2-blocked-to-ambig");
            let policy = build_policy(
                &pair,
                "policy.u10.b1.f2",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.b1.f2", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store.clone());

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.b1.f2")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "b1-f2-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.u10.b1.f2.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            let CommitOutcome::CommittedAllow {
                delivery_intent, ..
            } = store.evaluate_and_commit(&input_a).expect("commit A")
            else {
                panic!("expected CommittedAllow");
            };
            let intent_id = delivery_intent.intent_id().to_owned();

            // Disable publication so live reauthorization moves the intent into BlockedOnReauthorization.
            store.disable_publication().expect("disable publication");
            let mut sink = InstrumentedSink::new(&fx.destinations.primary);
            let blocked = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.b1.f2.A".to_owned(),
                        auth_request: &auth_req,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 5,
                    },
                    &mut sink,
                )
                .expect("deliver_request blocks on reauthorization");
            assert!(matches!(
                blocked,
                DeliveryHandoffOutcome::BlockedReauthorization { .. }
            ));
            assert!(matches!(
                blocked.intent().state(),
                DeliveryIntentState::BlockedOnReauthorization { .. }
            ));
            assert_eq!(sink.total_bytes_written(), 0);

            // Quarantining a BlockedOnReauthorization intent as AmbiguousCommit must succeed.
            let flagged = worker
                .mark_ambiguous_commit(
                    "req.u10.b1.f2.A",
                    "uncertain prior transfer detected while blocked on reauthorization",
                    EVAL_EPOCH_SECS + 10,
                )
                .expect("mark_ambiguous_commit must succeed from BlockedOnReauthorization");
            assert_eq!(
                flagged.state(),
                &DeliveryIntentState::AmbiguousCommit {
                    detail: "uncertain prior transfer detected while blocked on reauthorization"
                        .to_owned(),
                }
            );

            let snap = store.read_snapshot().expect("snap");
            let attempts = snap.delivery_attempts_for(&intent_id);
            let last = attempts
                .last()
                .expect("FlaggedAmbiguousCommit record must be logged");
            assert_eq!(last.kind, DeliveryAttemptKind::FlaggedAmbiguousCommit);
            assert!(matches!(
                last.state_before,
                DeliveryIntentState::BlockedOnReauthorization { .. }
            ));
            assert_eq!(&last.state_after, flagged.state());

            let _ = store.verify_integrity().expect(
                "store integrity must pass after BlockedOnReauthorization -> AmbiguousCommit",
            );
        }

        #[test]
        fn verify_integrity_rejects_mismatched_delivery_attempt_kind_and_states() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                "policy.u10.b1.f3",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                &fx.destinations.primary,
            );
            let queries = [public_projection_query("ds.u10.b1.f3")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );

            // Each case tampers deliveryAttempts[intent_id][attempt_index] so that all identity
            // and numeric fields remain individually valid, while (kind, stateBefore, stateAfter)
            // disagree.
            let cases: &[(&str, usize, &str)] = &[
                (
                    "started-wrong-state-after",
                    0,
                    "Started with Pending state_after",
                ),
                (
                    "delivered-wrong-state-after",
                    1,
                    "Delivered with InProgress state_after",
                ),
                (
                    "blocked-ambiguous-non-ambiguous-states",
                    0,
                    "BlockedAmbiguousCommit with Pending states",
                ),
                (
                    "reconciled-ambiguous-non-ambiguous-before",
                    0,
                    "ReconciledAmbiguousCommit with Pending state_before",
                ),
                (
                    "flagged-ambiguous-wrong-after",
                    0,
                    "FlaggedAmbiguousCommit with Pending state_after",
                ),
                (
                    "blocked-reauth-wrong-after",
                    0,
                    "BlockedOnReauthorization with Pending state_after",
                ),
                (
                    "partial-transfer-wrong-before",
                    0,
                    "PartialTransfer with Pending state_before",
                ),
                (
                    "ambiguous-sink-wrong-bytes",
                    0,
                    "AmbiguousSinkOutcome with mismatched bytes_written",
                ),
            ];

            for &(case_slug, target_index, label) in cases {
                let tmp = TempStoreDir::new(&format!("f3-tamper-{case_slug}"));
                let store = init_enabled_store(
                    tmp.path(),
                    &format!("store.u10.b1.f3.{case_slug}"),
                    &policy,
                    &fx.domains,
                );
                let worker = PublisherDeliveryWorker::new(store.clone());
                let staged_a = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
                    &queries[0],
                    &format!("b1-f3-{case_slug}"),
                );
                let input_a = build_commit_input(
                    &format!("req.u10.b1.f3.{case_slug}"),
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged_a,
                    Some(&restricted_a),
                    &fx.worked_trace.cut_digest,
                );
                let mut sink = InstrumentedSink::new(&fx.destinations.primary);
                let out = worker
                    .commit_and_deliver(&input_a, &mut sink)
                    .expect("deliver baseline");
                let intent = out.handoff().unwrap().intent();
                let intent_id = intent.intent_id().to_owned();
                let byte_len = u64::try_from(intent.final_byte_len()).unwrap();
                let generation = store.read_snapshot().expect("snap").generation();

                let pending_json = serde_json::to_value(DeliveryIntentState::Pending).unwrap();
                let in_prog_1_0_json = serde_json::to_value(DeliveryIntentState::InProgress {
                    attempt_count: 1,
                    bytes_written: 0,
                })
                .unwrap();
                let in_prog_1_full_json = serde_json::to_value(DeliveryIntentState::InProgress {
                    attempt_count: 1,
                    bytes_written: byte_len,
                })
                .unwrap();

                resign_state_and_head(tmp.path(), generation, &|payload| {
                    let rec = &mut payload["deliveryAttempts"][&intent_id][target_index];
                    match case_slug {
                        "started-wrong-state-after" => {
                            rec["stateAfter"] = pending_json.clone();
                        }
                        "delivered-wrong-state-after" => {
                            rec["stateAfter"] = in_prog_1_full_json.clone();
                        }
                        "blocked-ambiguous-non-ambiguous-states" => {
                            rec["kind"] = JsonValue::String("blocked_ambiguous_commit".to_owned());
                            rec["attemptNumber"] = json!(0);
                            rec["bytesWrittenThisAttempt"] = json!(0);
                            rec["stateBefore"] = pending_json.clone();
                            rec["stateAfter"] = pending_json.clone();
                        }
                        "reconciled-ambiguous-non-ambiguous-before" => {
                            rec["kind"] =
                                JsonValue::String("reconciled_ambiguous_commit".to_owned());
                            rec["attemptNumber"] = json!(0);
                            rec["bytesWrittenThisAttempt"] = json!(0);
                            rec["stateBefore"] = pending_json.clone();
                            rec["stateAfter"] = pending_json.clone();
                        }
                        "flagged-ambiguous-wrong-after" => {
                            rec["kind"] = JsonValue::String("flagged_ambiguous_commit".to_owned());
                            rec["attemptNumber"] = json!(0);
                            rec["bytesWrittenThisAttempt"] = json!(0);
                            rec["stateBefore"] = pending_json.clone();
                            rec["stateAfter"] = pending_json.clone();
                        }
                        "blocked-reauth-wrong-after" => {
                            rec["kind"] =
                                JsonValue::String("blocked_on_reauthorization".to_owned());
                            rec["attemptNumber"] = json!(0);
                            rec["bytesWrittenThisAttempt"] = json!(0);
                            rec["stateBefore"] = pending_json.clone();
                            rec["stateAfter"] = pending_json.clone();
                        }
                        "partial-transfer-wrong-before" => {
                            rec["kind"] = JsonValue::String("partial_transfer".to_owned());
                            rec["attemptNumber"] = json!(1);
                            rec["bytesWrittenThisAttempt"] = json!(0);
                            rec["stateBefore"] = pending_json.clone();
                            rec["stateAfter"] = in_prog_1_0_json.clone();
                        }
                        "ambiguous-sink-wrong-bytes" => {
                            rec["kind"] = JsonValue::String("ambiguous_sink_outcome".to_owned());
                            rec["attemptNumber"] = json!(1);
                            rec["bytesWrittenThisAttempt"] = json!(1);
                            rec["stateBefore"] = in_prog_1_0_json.clone();
                            rec["stateAfter"] = in_prog_1_0_json.clone();
                        }
                        other => panic!("unexpected tamper case {other}"),
                    }
                });

                let err = store
                    .verify_integrity()
                    .expect_err(&format!("{label} must fail verify_integrity()"));
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::InvalidDeliveryAttemptRecord {
                                    intent_id: id,
                                    attempt_index,
                                    ..
                                } if id == &intent_id && *attempt_index == target_index
                            ))
                    ),
                    "case {label}: expected InvalidDeliveryAttemptRecord at index {target_index}, got {err:?}"
                );
            }
        }

        #[test]
        fn cr1_concurrent_deliver_request_serializes_live_handoff_without_superseding_attempt_one()
        {
            use std::sync::atomic::AtomicUsize;
            use std::sync::{Arc, Condvar, Mutex, mpsc};
            use std::thread;
            use std::time::Duration;

            use ken_bundle::publisher::{
                DeliverySink, SinkDeliveryRequest, SinkWriteOutcome, StoreLimits,
            };

            struct BarrierSink {
                destination: String,
                in_sink_tx: Option<mpsc::Sender<u64>>,
                release_rx: Option<mpsc::Receiver<()>>,
                total_calls: Arc<AtomicUsize>,
            }

            impl DeliverySink for BarrierSink {
                fn destination_id(&self) -> &str {
                    &self.destination
                }

                fn write_committed_bytes(
                    &mut self,
                    request: &SinkDeliveryRequest<'_>,
                ) -> SinkWriteOutcome {
                    self.total_calls.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = self.in_sink_tx.take() {
                        let _ = tx.send(request.attempt_number);
                    }
                    if let Some(rx) = self.release_rx.take() {
                        let _ = rx.recv();
                    }
                    SinkWriteOutcome::Accepted {
                        bytes_written: u64::try_from(request.bytes.len()).unwrap(),
                    }
                }
            }

            struct ContendingCountingSink {
                destination: String,
                total_calls: Arc<AtomicUsize>,
                called_signal: Arc<(Mutex<bool>, Condvar)>,
            }

            impl DeliverySink for ContendingCountingSink {
                fn destination_id(&self) -> &str {
                    &self.destination
                }

                fn write_committed_bytes(
                    &mut self,
                    request: &SinkDeliveryRequest<'_>,
                ) -> SinkWriteOutcome {
                    self.total_calls.fetch_add(1, Ordering::SeqCst);
                    let (mu, cv) = &*self.called_signal;
                    *mu.lock().expect("lock called_signal") = true;
                    cv.notify_all();
                    SinkWriteOutcome::Accepted {
                        bytes_written: u64::try_from(request.bytes.len()).unwrap(),
                    }
                }
            }

            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("cr1-concurrent-handoff");
            let policy = build_policy(
                &pair,
                "policy.u10.cr1",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.cr1", &policy, &fx.domains);
            let queries = [public_projection_query("ds.u10.cr1")];
            let empty_labels = BTreeMap::new();
            let auth_pub = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::PublicMaterial,
                &fx.destinations.public_cdn,
            );
            let hreq_pub = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "cr1.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let commit_pub = |req_id: &str, tag: &str| {
                let staged = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_pub,
                    &hreq_pub,
                    &queries[0],
                    tag,
                );
                let input = build_commit_input(
                    req_id,
                    &format!("{tag}.ken"),
                    &auth_pub,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_pub,
                    &staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    delivery_intent, ..
                } = store.evaluate_and_commit(&input).expect("commit")
                else {
                    panic!("expected CommittedAllow");
                };
                delivery_intent
            };

            let intent_a = commit_pub("req.u10.cr1.A", "cr1-a");
            let intent_b = commit_pub("req.u10.cr1.B", "cr1-b");
            let intent_c = commit_pub("req.u10.cr1.C", "cr1-c");

            // Part 1: Two concurrent workers targeting the same intent serialize through
            // [Started -> sink -> Delivered], while an unrelated intent B delivers freely.
            let total_sink_calls_a = Arc::new(AtomicUsize::new(0));
            let (in_sink_tx, in_sink_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();

            let worker_a = PublisherDeliveryWorker::new(store.clone());
            let auth_a = auth_pub.clone();
            let dest_a = fx.destinations.public_cdn.clone();
            let calls_a = Arc::clone(&total_sink_calls_a);
            let handle_a = thread::spawn(move || {
                let mut sink_a = BarrierSink {
                    destination: dest_a,
                    in_sink_tx: Some(in_sink_tx),
                    release_rx: Some(release_rx),
                    total_calls: calls_a,
                };
                worker_a.deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr1.A".to_owned(),
                        auth_request: &auth_a,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                    },
                    &mut sink_a,
                )
            });

            // Wait until Worker A has durably persisted Started(1) and is live inside the sink.
            let attempt_in_sink = in_sink_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("Worker A must enter sink");
            assert_eq!(attempt_in_sink, 1);

            let mid_snap = store.read_snapshot().expect("mid-transfer snapshot");
            assert_eq!(
                mid_snap
                    .delivery_intents()
                    .get(intent_a.intent_id())
                    .expect("intent A")
                    .state(),
                &DeliveryIntentState::InProgress {
                    attempt_count: 1,
                    bytes_written: 0,
                }
            );

            // Unrelated intent B must NOT block while Worker A is in sink I/O.
            let worker_unrelated = PublisherDeliveryWorker::new(
                PublisherStore::open(tmp.path()).expect("open unrelated worker"),
            );
            let mut sink_unrelated = InstrumentedSink::new(&fx.destinations.public_cdn);
            let out_unrelated = worker_unrelated
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr1.B".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 2,
                    },
                    &mut sink_unrelated,
                )
                .expect("unrelated intent B must deliver while A is in sink");
            assert!(matches!(
                out_unrelated,
                DeliveryHandoffOutcome::Delivered {
                    attempt_number: 1,
                    ..
                }
            ));
            assert_eq!(out_unrelated.intent().intent_id(), intent_b.intent_id());

            // Spawn contending Worker B targeting the exact same intent A.
            let (b_started_tx, b_started_rx) = mpsc::channel();
            let b_sink_called = Arc::new((Mutex::new(false), Condvar::new()));
            let b_sink_called_clone = Arc::clone(&b_sink_called);
            let calls_b = Arc::clone(&total_sink_calls_a);
            let store_root_b = tmp.path().to_path_buf();
            let auth_b = auth_pub.clone();
            let dest_b = fx.destinations.public_cdn.clone();
            let handle_b = thread::spawn(move || {
                let worker_b = PublisherDeliveryWorker::new(
                    PublisherStore::open(&store_root_b).expect("open worker B"),
                );
                let mut sink_b = ContendingCountingSink {
                    destination: dest_b,
                    total_calls: calls_b,
                    called_signal: b_sink_called_clone,
                };
                let _ = b_started_tx.send(());
                worker_b.deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr1.A".to_owned(),
                        auth_request: &auth_b,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 3,
                    },
                    &mut sink_b,
                )
            });

            b_started_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("Worker B thread started");
            {
                let (mu, cv) = &*b_sink_called;
                let guard = mu.lock().expect("lock b_sink_called");
                let (guard, _timeout) = cv
                    .wait_timeout_while(guard, Duration::from_millis(60), |called| !*called)
                    .expect("wait b_sink_called");
                assert!(
                    !*guard,
                    "Worker B must NOT invoke its sink while Worker A holds live transfer attempt 1"
                );
            }

            // Release Worker A so it finishes writing and finalizes Delivered(1).
            release_tx.send(()).expect("release Worker A");

            let res_a = handle_a
                .join()
                .expect("join Worker A")
                .expect("Worker A must finalize Delivered(1) without CAS failure");
            let res_b = handle_b
                .join()
                .expect("join Worker B")
                .expect("Worker B must observe idempotent AlreadyDelivered");

            assert!(matches!(
                res_a,
                DeliveryHandoffOutcome::Delivered {
                    attempt_number: 1,
                    ..
                }
            ));
            assert!(matches!(
                res_b,
                DeliveryHandoffOutcome::AlreadyDelivered { .. }
            ));
            assert_eq!(
                total_sink_calls_a.load(Ordering::SeqCst),
                1,
                "exact sink call count across both concurrent workers must be 1"
            );

            let final_snap = store.read_snapshot().expect("final snapshot");
            let attempts_a = final_snap.delivery_attempts_for(intent_a.intent_id());
            assert_eq!(attempts_a.len(), 2);
            assert_eq!(attempts_a[0].kind, DeliveryAttemptKind::Started);
            assert_eq!(attempts_a[0].attempt_number, 1);
            assert_eq!(attempts_a[1].kind, DeliveryAttemptKind::Delivered);
            assert_eq!(attempts_a[1].attempt_number, 1);
            let _ = store
                .verify_integrity()
                .expect("store integrity after concurrent handoff");

            // Part 2: Cross-process lock file contention fails closed with LockAcquisitionTimeout
            // (zero sink calls, no attempt started), and explicit break_stale_lock restores recovery.
            let locks_dir = tmp.path().join("locks");
            fs::create_dir_all(&locks_dir).expect("create locks dir");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&locks_dir, fs::Permissions::from_mode(0o700))
                    .expect("chmod locks dir");
            }
            let intent_c_hash = hex::encode(Sha256::digest(intent_c.intent_id().as_bytes()));
            let intent_c_lock = locks_dir.join(format!("intent-{intent_c_hash}.lock"));
            fs::write(&intent_c_lock, b"pid=99999\n").expect("write simulated peer lock");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&intent_c_lock, fs::Permissions::from_mode(0o600))
                    .expect("chmod lock file");
            }

            let short_limits = StoreLimits {
                max_lock_wait_attempts: 3,
                lock_retry_delay_ms: 1,
                ..StoreLimits::default()
            };
            let contended_store =
                PublisherStore::open_with_limits(tmp.path(), short_limits).expect("open C");
            let contended_worker = PublisherDeliveryWorker::new(contended_store);
            let mut sink_c = InstrumentedSink::new(&fx.destinations.public_cdn);
            let err_c = contended_worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr1.C".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 4,
                    },
                    &mut sink_c,
                )
                .expect_err("live peer intent lock must prevent concurrent handoff");
            assert!(
                matches!(
                    err_c,
                    DeliveryError::Store(StoreError::LockAcquisitionTimeout { .. })
                ),
                "expected LockAcquisitionTimeout, got {err_c:?}"
            );
            assert_eq!(sink_c.call_count(), 0);
            assert_eq!(
                store
                    .read_snapshot()
                    .expect("snap C")
                    .delivery_intents()
                    .get(intent_c.intent_id())
                    .expect("intent C")
                    .state(),
                &DeliveryIntentState::Pending
            );

            // Explicit operator break_stale_lock removes the stale intent lock and allows delivery.
            assert!(
                PublisherStore::break_stale_lock(tmp.path())
                    .expect("break_stale_lock must clean stale intent lock"),
                "break_stale_lock must report true when removing stale intent lock"
            );
            let delivered_c = contended_worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr1.C".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 5,
                    },
                    &mut sink_c,
                )
                .expect("delivery succeeds after breaking stale intent lock");
            assert!(matches!(
                delivered_c,
                DeliveryHandoffOutcome::Delivered {
                    attempt_number: 1,
                    ..
                }
            ));
            assert_eq!(sink_c.call_count(), 1);
        }

        #[test]
        fn cr2_keep_blocked_preserves_operator_hold_until_explicit_release() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("cr2-keep-blocked-hold");
            let policy = build_policy(
                &pair,
                "policy.u10.cr2",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.cr2", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store.clone());
            let queries = [public_projection_query("ds.u10.cr2")];
            let empty_labels = BTreeMap::new();
            let auth_pub = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::PublicMaterial,
                &fx.destinations.public_cdn,
            );
            let hreq_pub = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "cr2.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let commit_pub = |req_id: &str, tag: &str| {
                let staged = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_pub,
                    &hreq_pub,
                    &queries[0],
                    tag,
                );
                let input = build_commit_input(
                    req_id,
                    &format!("{tag}.ken"),
                    &auth_pub,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_pub,
                    &staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    delivery_intent, ..
                } = store.evaluate_and_commit(&input).expect("commit")
                else {
                    panic!("expected CommittedAllow");
                };
                delivery_intent
            };

            // 1) AmbiguousCommit -> KeepBlocked -> normal deliver_request with live Allow stays blocked (0 sink calls)
            //    -> explicit AllowRetryAfterVerification releases hold -> deliver_request succeeds.
            let _intent_retry = commit_pub("req.u10.cr2.retry", "cr2-retry");
            let _ = worker
                .mark_ambiguous_commit(
                    "req.u10.cr2.retry",
                    "uncertain commit boundary",
                    EVAL_EPOCH_SECS + 1,
                )
                .expect("mark ambiguous");
            let held = worker
                .reconcile_ambiguous_commit(
                    "req.u10.cr2.retry",
                    AmbiguousCommitResolution::KeepBlocked {
                        reason: "operator hold pending audit".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 2,
                )
                .expect("keep blocked");
            assert_eq!(
                held.state(),
                &DeliveryIntentState::AmbiguousCommit {
                    detail: "operator hold pending audit".to_owned(),
                }
            );

            let mut sink = InstrumentedSink::new(&fx.destinations.public_cdn);
            let blocked_out = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr2.retry".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 3,
                    },
                    &mut sink,
                )
                .expect("normal deliver_request must remain blocked under operator hold");
            assert!(
                matches!(
                    blocked_out,
                    DeliveryHandoffOutcome::BlockedAmbiguousCommit {
                        ref detail,
                        public_status: PublicReleaseStatus::Blocked {
                            code: RELEASE_BLOCKED_CODE
                        },
                        ..
                    } if detail == "operator hold pending audit"
                ),
                "expected BlockedAmbiguousCommit under KeepBlocked hold, got {blocked_out:?}"
            );
            assert_eq!(sink.call_count(), 0);
            assert_eq!(sink.total_bytes_written(), 0);

            let recon = worker
                .reconcile_pending_deliveries()
                .expect("reconcile while held");
            assert_eq!(recon.ambiguous_commit_intents().len(), 1);
            assert_eq!(
                recon.ambiguous_commit_intents()[0].request_id,
                "req.u10.cr2.retry"
            );

            // Explicit audited operator release transitions to Pending, allowing retry.
            let released = worker
                .reconcile_ambiguous_commit(
                    "req.u10.cr2.retry",
                    AmbiguousCommitResolution::AllowRetryAfterVerification {
                        audit_note: "operator verified nondelivery and released hold".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 4,
                )
                .expect("explicit AllowRetryAfterVerification must release KeepBlocked hold");
            assert_eq!(released.state(), &DeliveryIntentState::Pending);

            let delivered = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr2.retry".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 5,
                    },
                    &mut sink,
                )
                .expect("delivery succeeds after explicit hold release");
            assert!(matches!(
                delivered,
                DeliveryHandoffOutcome::Delivered {
                    attempt_number: 1,
                    ..
                }
            ));
            assert_eq!(sink.call_count(), 1);

            // 2) KeepBlocked can also be explicitly released via ConfirmDelivered.
            let intent_confirm = commit_pub("req.u10.cr2.confirm", "cr2-confirm");
            let confirm_len = u64::try_from(intent_confirm.final_byte_len()).unwrap();
            let _ = worker
                .mark_ambiguous_commit("req.u10.cr2.confirm", "uncertain ack", EVAL_EPOCH_SECS + 6)
                .expect("mark confirm ambiguous");
            let _ = worker
                .reconcile_ambiguous_commit(
                    "req.u10.cr2.confirm",
                    AmbiguousCommitResolution::KeepBlocked {
                        reason: "awaiting recipient receipt".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 7,
                )
                .expect("keep blocked confirm");
            let confirmed = worker
                .reconcile_ambiguous_commit(
                    "req.u10.cr2.confirm",
                    AmbiguousCommitResolution::ConfirmDelivered {
                        attempt_count: 1,
                        bytes_delivered: confirm_len,
                        audit_note: "recipient confirmed exact digest".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 8,
                )
                .expect("ConfirmDelivered must release KeepBlocked hold");
            assert_eq!(
                confirmed.state(),
                &DeliveryIntentState::Delivered {
                    attempt_count: 1,
                    bytes_delivered: confirm_len,
                }
            );

            // 3) Ordinary BlockedOnReauthorization (from disabled publication) still retries cleanly
            //    once authority is restored.
            let _intent_reauth = commit_pub("req.u10.cr2.reauth", "cr2-reauth");
            let _ = store.disable_publication().expect("disable pub");
            let mut reauth_sink = InstrumentedSink::new(&fx.destinations.public_cdn);
            let blocked_reauth = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr2.reauth".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 9,
                    },
                    &mut reauth_sink,
                )
                .expect("disabled publication blocks on reauthorization");
            assert!(matches!(
                blocked_reauth,
                DeliveryHandoffOutcome::BlockedReauthorization {
                    block_reason: ReauthorizationBlockReason::PublicationDisabled,
                    ..
                }
            ));
            assert_eq!(reauth_sink.call_count(), 0);

            let _ = store.enable_publication().expect("enable pub");
            let recovered = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr2.reauth".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                    },
                    &mut reauth_sink,
                )
                .expect(
                    "ordinary BlockedOnReauthorization retries cleanly once authority restored",
                );
            assert!(matches!(
                recovered,
                DeliveryHandoffOutcome::Delivered {
                    attempt_number: 1,
                    ..
                }
            ));
            assert_eq!(reauth_sink.call_count(), 1);
            let _ = store
                .verify_integrity()
                .expect("store integrity after CR-2 hold/release lifecycle");
        }

        #[test]
        fn cr3_historical_in_progress_attempt_count_survives_reauthorization_block_and_ambiguity() {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("cr3-historical-attempts");
            let policy = build_policy(
                &pair,
                "policy.u10.cr3",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let store = init_enabled_store(tmp.path(), "store.u10.cr3", &policy, &fx.domains);
            let worker = PublisherDeliveryWorker::new(store.clone());
            let queries = [public_projection_query("ds.u10.cr3")];
            let empty_labels = BTreeMap::new();
            let auth_pub = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::PublicMaterial,
                &fx.destinations.public_cdn,
            );
            let hreq_pub = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "cr3.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let commit_pub = |req_id: &str, tag: &str| {
                let staged = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_pub,
                    &hreq_pub,
                    &queries[0],
                    tag,
                );
                let input = build_commit_input(
                    req_id,
                    &format!("{tag}.ken"),
                    &auth_pub,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_pub,
                    &staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    delivery_intent, ..
                } = store.evaluate_and_commit(&input).expect("commit")
                else {
                    panic!("expected CommittedAllow");
                };
                delivery_intent
            };

            // Scenario 1: InProgress(attempt_count=3) with NO prior attempt log -> publication
            // disabled -> BlockedOnReauthorization (attempt_number=0, state_before=InProgress(3))
            // -> re-enable publication -> next handoff MUST start attempt 4 (not 1).
            let intent_a = commit_pub("req.u10.cr3.reauth", "cr3-reauth");
            let _ = store
                .transition_delivery_intent(
                    intent_a.intent_id(),
                    DeliveryIntentState::InProgress {
                        attempt_count: 3,
                        bytes_written: 10,
                    },
                )
                .expect("legacy unaudited transition to InProgress(3)");
            assert_eq!(
                store
                    .read_snapshot()
                    .expect("snap")
                    .delivery_attempts_for(intent_a.intent_id()),
                &[]
            );

            let _ = store.disable_publication().expect("disable publication");
            let mut sink = InstrumentedSink::new(&fx.destinations.public_cdn);
            let blocked = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr3.reauth".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                    },
                    &mut sink,
                )
                .expect("disabled publication blocks handoff");
            assert!(matches!(
                blocked,
                DeliveryHandoffOutcome::BlockedReauthorization { .. }
            ));

            // Raw transition_delivery_intent must also refuse regressing below historical attempt 3.
            assert!(
                store
                    .transition_delivery_intent(
                        intent_a.intent_id(),
                        DeliveryIntentState::InProgress {
                            attempt_count: 2,
                            bytes_written: 0,
                        },
                    )
                    .is_err(),
                "transition_delivery_intent must preserve attempt floor from historical state_before"
            );

            let _ = store.enable_publication().expect("enable publication");
            let delivered = worker
                .deliver_request(
                    &HandoffRequest {
                        request_id: "req.u10.cr3.reauth".to_owned(),
                        auth_request: &auth_pub,
                        expected_subject: ExpectedDeliverySubject::default(),
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 2,
                    },
                    &mut sink,
                )
                .expect("delivery succeeds after re-enable");
            assert!(
                matches!(
                    delivered,
                    DeliveryHandoffOutcome::Delivered {
                        attempt_number: 4,
                        ..
                    }
                ),
                "expected attempt_number == 4 after historical InProgress(3), got {delivered:?}"
            );

            // Scenario 2: InProgress(attempt_count=3) with no prior log -> FlaggedAmbiguousCommit
            // -> ConfirmDelivered must enforce attempt_count >= 3.
            let intent_b = commit_pub("req.u10.cr3.ambig", "cr3-ambig");
            let byte_len_b = u64::try_from(intent_b.final_byte_len()).unwrap();
            let _ = store
                .transition_delivery_intent(
                    intent_b.intent_id(),
                    DeliveryIntentState::InProgress {
                        attempt_count: 3,
                        bytes_written: 10,
                    },
                )
                .expect("legacy unaudited transition to InProgress(3) on B");
            let _ = worker
                .mark_ambiguous_commit(
                    "req.u10.cr3.ambig",
                    "ambiguous after legacy attempt 3",
                    EVAL_EPOCH_SECS + 3,
                )
                .expect("mark ambiguous B");
            let under_err = worker
                .reconcile_ambiguous_commit(
                    "req.u10.cr3.ambig",
                    AmbiguousCommitResolution::ConfirmDelivered {
                        attempt_count: 2,
                        bytes_delivered: byte_len_b,
                        audit_note: "understated attempt count".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 4,
                )
                .expect_err("ConfirmDelivered below historical state_before attempt 3 must fail");
            assert!(matches!(
                under_err,
                DeliveryError::InvalidReconciliationResolution { .. }
            ));

            let confirmed = worker
                .reconcile_ambiguous_commit(
                    "req.u10.cr3.ambig",
                    AmbiguousCommitResolution::ConfirmDelivered {
                        attempt_count: 3,
                        bytes_delivered: byte_len_b,
                        audit_note: "confirmed attempt 3 delivery".to_owned(),
                    },
                    EVAL_EPOCH_SECS + 5,
                )
                .expect("ConfirmDelivered at attempt 3 succeeds");
            assert_eq!(
                confirmed.state(),
                &DeliveryIntentState::Delivered {
                    attempt_count: 3,
                    bytes_delivered: byte_len_b,
                }
            );
            let _ = store
                .verify_integrity()
                .expect("store integrity after CR-3 historical attempt preservation");
        }

        #[test]
        fn cr4_verify_integrity_rejects_duplicate_or_regressing_started_attempts_and_accepts_legacy_histories()
         {
            let fx = load_u10_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                "policy.u10.cr4",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
                BTreeSet::new(),
            );
            let queries = [public_projection_query("ds.u10.cr4")];
            let empty_labels = BTreeMap::new();
            let auth_pub = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::PublicMaterial,
                &fx.destinations.public_cdn,
            );
            let hreq_pub = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "cr4.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // Case 1: Duplicate Started(1) after Started(1), Delivered(1) MUST fail verify_integrity().
            {
                let tmp = TempStoreDir::new("cr4-dup-started");
                let store =
                    init_enabled_store(tmp.path(), "store.u10.cr4.dup", &policy, &fx.domains);
                let worker = PublisherDeliveryWorker::new(store.clone());
                let staged = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_pub,
                    &hreq_pub,
                    &queries[0],
                    "cr4-dup",
                );
                let input = build_commit_input(
                    "req.u10.cr4.dup",
                    "cr4-dup.ken",
                    &auth_pub,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_pub,
                    &staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                let mut sink = InstrumentedSink::new(&fx.destinations.public_cdn);
                let out = worker
                    .commit_and_deliver(&input, &mut sink)
                    .expect("deliver baseline");
                let intent_id = out.handoff().unwrap().intent().intent_id().to_owned();
                let generation = store.read_snapshot().expect("snap").generation();

                let duplicate_start = DeliveryAttemptRecord {
                    intent_id: intent_id.clone(),
                    request_id: "req.u10.cr4.dup".to_owned(),
                    attempt_number: 1,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS + 99,
                    destination: fx.destinations.public_cdn.clone(),
                    kind: DeliveryAttemptKind::Started,
                    state_before: DeliveryIntentState::Pending,
                    state_after: DeliveryIntentState::InProgress {
                        attempt_count: 1,
                        bytes_written: 0,
                    },
                    bytes_written_this_attempt: 0,
                    detail: "tampered duplicate Started(1)".to_owned(),
                };
                let dup_json = serde_json::to_value(&duplicate_start).unwrap();
                resign_state_and_head(tmp.path(), generation, &|payload| {
                    payload["deliveryAttempts"][&intent_id]
                        .as_array_mut()
                        .expect("attempts array")
                        .push(dup_json.clone());
                });

                let err = store
                    .verify_integrity()
                    .expect_err("Started(1), Delivered(1), Started(1) must fail integrity");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::InvalidDeliveryAttemptRecord {
                                    intent_id: id,
                                    attempt_index: 2,
                                    ..
                                } if id == &intent_id
                            ))
                    ),
                    "expected InvalidDeliveryAttemptRecord at index 2 for duplicate Started(1), got {err:?}"
                );
            }

            // Case 2: Regressing Started(2), PartialTransfer(2), Started(1) MUST fail verify_integrity().
            {
                let tmp = TempStoreDir::new("cr4-regress-started");
                let store =
                    init_enabled_store(tmp.path(), "store.u10.cr4.reg", &policy, &fx.domains);
                let staged = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_pub,
                    &hreq_pub,
                    &queries[0],
                    "cr4-reg",
                );
                let input = build_commit_input(
                    "req.u10.cr4.reg",
                    "cr4-reg.ken",
                    &auth_pub,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_pub,
                    &staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    delivery_intent, ..
                } = store.evaluate_and_commit(&input).expect("commit reg")
                else {
                    panic!("expected CommittedAllow");
                };
                let intent_id = delivery_intent.intent_id().to_owned();
                let _ = store
                    .transition_delivery_intent(
                        &intent_id,
                        DeliveryIntentState::InProgress {
                            attempt_count: 2,
                            bytes_written: 10,
                        },
                    )
                    .expect("set InProgress(2, 10)");
                let generation = store.read_snapshot().expect("snap").generation();

                let tampered_history = vec![
                    DeliveryAttemptRecord {
                        intent_id: intent_id.clone(),
                        request_id: "req.u10.cr4.reg".to_owned(),
                        attempt_number: 2,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 1,
                        destination: fx.destinations.public_cdn.clone(),
                        kind: DeliveryAttemptKind::Started,
                        state_before: DeliveryIntentState::InProgress {
                            attempt_count: 1,
                            bytes_written: 0,
                        },
                        state_after: DeliveryIntentState::InProgress {
                            attempt_count: 2,
                            bytes_written: 0,
                        },
                        bytes_written_this_attempt: 0,
                        detail: "attempt 2 start".to_owned(),
                    },
                    DeliveryAttemptRecord {
                        intent_id: intent_id.clone(),
                        request_id: "req.u10.cr4.reg".to_owned(),
                        attempt_number: 2,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 2,
                        destination: fx.destinations.public_cdn.clone(),
                        kind: DeliveryAttemptKind::PartialTransfer,
                        state_before: DeliveryIntentState::InProgress {
                            attempt_count: 2,
                            bytes_written: 0,
                        },
                        state_after: DeliveryIntentState::InProgress {
                            attempt_count: 2,
                            bytes_written: 10,
                        },
                        bytes_written_this_attempt: 10,
                        detail: "attempt 2 partial".to_owned(),
                    },
                    DeliveryAttemptRecord {
                        intent_id: intent_id.clone(),
                        request_id: "req.u10.cr4.reg".to_owned(),
                        attempt_number: 1,
                        recorded_at_epoch_secs: EVAL_EPOCH_SECS + 3,
                        destination: fx.destinations.public_cdn.clone(),
                        kind: DeliveryAttemptKind::Started,
                        state_before: DeliveryIntentState::Pending,
                        state_after: DeliveryIntentState::InProgress {
                            attempt_count: 1,
                            bytes_written: 0,
                        },
                        bytes_written_this_attempt: 0,
                        detail: "regressing Started(1)".to_owned(),
                    },
                ];
                let history_json = serde_json::to_value(&tampered_history).unwrap();
                resign_state_and_head(tmp.path(), generation, &|payload| {
                    payload["deliveryAttempts"][&intent_id] = history_json.clone();
                });

                let err = store
                    .verify_integrity()
                    .expect_err("regressing Started(2) -> Started(1) must fail integrity");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::InvalidDeliveryAttemptRecord {
                                    intent_id: id,
                                    attempt_index: 2,
                                    ..
                                } if id == &intent_id
                            ))
                    ),
                    "expected InvalidDeliveryAttemptRecord at index 2 for regressing Started(1), got {err:?}"
                );
            }

            // Case 3: Valid legacy history beginning after an unaudited transition still passes.
            {
                let tmp = TempStoreDir::new("cr4-legacy-valid");
                let store =
                    init_enabled_store(tmp.path(), "store.u10.cr4.legacy", &policy, &fx.domains);
                let worker = PublisherDeliveryWorker::new(store.clone());
                let staged = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_pub,
                    &hreq_pub,
                    &queries[0],
                    "cr4-legacy",
                );
                let input = build_commit_input(
                    "req.u10.cr4.legacy",
                    "cr4-legacy.ken",
                    &auth_pub,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_pub,
                    &staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    delivery_intent, ..
                } = store.evaluate_and_commit(&input).expect("commit legacy")
                else {
                    panic!("expected CommittedAllow");
                };
                let _ = store
                    .transition_delivery_intent(
                        delivery_intent.intent_id(),
                        DeliveryIntentState::InProgress {
                            attempt_count: 3,
                            bytes_written: 10,
                        },
                    )
                    .expect("unaudited legacy transition");
                let mut sink = InstrumentedSink::new(&fx.destinations.public_cdn);
                let delivered = worker
                    .deliver_request(
                        &HandoffRequest {
                            request_id: "req.u10.cr4.legacy".to_owned(),
                            auth_request: &auth_pub,
                            expected_subject: ExpectedDeliverySubject::default(),
                            recorded_at_epoch_secs: EVAL_EPOCH_SECS + 10,
                        },
                        &mut sink,
                    )
                    .expect("deliver after legacy transition");
                assert!(matches!(
                    delivered,
                    DeliveryHandoffOutcome::Delivered {
                        attempt_number: 4,
                        ..
                    }
                ));
                let _ = store
                    .verify_integrity()
                    .expect("valid legacy history starting at Started(4) must pass integrity");
            }
        }
    }
}
