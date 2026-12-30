//! Contract tests for `U09` — Commit every exposure and delivery intent atomically
//! (`RFC 12` §5–§6, `DC06`, `flyingrobots/ken#114`).
//!
//! Structured into `ken_u09_contract::golden` and `ken_u09_contract::boundary` so:
//! - `cargo test -p ken-bundle --test ken_u09_contract`
//! - `cargo test -p ken-bundle --test ken_u09_contract ken_u09_contract::golden`
//! - `cargo test -p ken-bundle --test ken_u09_contract ken_u09_contract::boundary`
//!
//! execute the exact acceptance probes for `flyingrobots/ken#114`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_u09_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ken_bundle::publisher::{
        AnalysisLimits, AudienceRecord, BranchValueBasis, CONTRIBUTION_MAP_DOMAIN,
        CandidateCellComponent, CandidateCellRole, CandidateQuerySpec, CatalogPairBinding,
        CellResolutionRequest, CheckedCellContributions, CommitCandidateInput,
        CommitConflictPolicy, CommitOutcome, CommitStatement, ContributionBounds,
        ContributionRecord, DELIVERY_INTENT_DOMAIN, DOMAIN_HEAD_DOMAIN, DecisionReason,
        DeliveryIntentState, DisclosureClassifier, DisclosureContext, EXPOSURE_RECORD_DOMAIN,
        EXPOSURE_WITNESS_DOMAIN, EffectiveInterval, ExactContributionBounds, FaultPlan,
        FieldClassification, GrantEffect, HistoryAvailability, HistoryQueryRequest,
        HistoryResolutionOutcome, HistoryWatermarkCheck, IntegrityViolation, OverlapEdge,
        OverlapIndex, OverlapIndexSpec, OverlapResolution, PreaggregationMode,
        PriorExposureModeling, ProtectedSnapshotDescriptor, ProtectionUnitSpec,
        PublicReleaseStatus, PublisherStore, QueryAccessState, RELEASE_BLOCKED_CODE,
        ReleaseAuthRequest, ReleaseAuthorizer, ReleaseCoverageBinding, ReleaseEvaluationError,
        ReleaseGrant, ReleaseMode, ReleasePolicy, ReleasePolicySpec, ReleaseVerdict,
        RendererApproval, RestrictedAggregateRules, RestrictedCompositionInput, STORE_HEAD_DOMAIN,
        STORE_STATE_DOMAIN, SeparationEvidence, SessionExportState, SnapshotConflictReason,
        SourceFanout, StagedCandidateInput, StagedCarrierKind, StagedPublicationCandidate,
        StagingBlockReason, StagingLimits, StagingOutcome, StagingRequest, StagingTarget,
        StoreError, StoreInitConfig, StoreLimits, TrustedPolicyRegistry, UnitKeyValue, UnitMapping,
        UnitResolutionError, UnitResolutionOutcome, resolve_cell_contributions,
        resolve_history_snapshot, stage_publication,
    };
    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, PortableBundleV2,
        export_bundle_v2,
    };
    use ken_canon::{ExactInt, canonicalize_value_jcs, domain_digest_hex, encode_exact_int};
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, ProjectedField, QueryIr,
        QueryNode, RelationRef, SemanticType,
    };
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};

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
            let path = std::env::temp_dir().join(format!("ken-u09-{label}-{pid}-{seq}"));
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
        reason = "field names match camelCase keys in fixtures/publisher/dc06_atomic_commit_cases.json"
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
    struct RaceScheduleFixture {
        name: String,
        first_winner: String,
        second_loser: String,
        expected_final_domain_sequence: u64,
        expected_delivery_intent_count: usize,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Dc06AtomicCommitFixture {
        worked_trace: WorkedTraceFixture,
        domains: DomainsFixture,
        expected_race_schedules: Vec<RaceScheduleFixture>,
    }

    fn load_u09_fixture() -> Dc06AtomicCommitFixture {
        let path = repo_root().join("fixtures/publisher/dc06_atomic_commit_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc06_atomic_commit_cases.json");
        serde_json::from_str(&raw).expect("parse dc06_atomic_commit_cases.json")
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
    ) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair binding");
        let effective_interval =
            EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
        let bounds = ContributionBounds::new(0, 50).expect("contribution bounds");
        let restricted = RestrictedAggregateRules::new(5, bounds).expect("restricted rules");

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
            review_triggers: BTreeSet::new(),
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

    fn stage_candidate_with_context(
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        query: &CandidateQuerySpec,
        context: &DisclosureContext,
        bundle_tag: &str,
    ) -> StagedPublicationCandidate {
        let mut reg = TrustedPolicyRegistry::new([ISSUER_ID]);
        reg.register_policy(policy.clone()).expect("register");
        let authorizer = ReleaseAuthorizer::new(reg);
        let disclosure = DisclosureClassifier::new()
            .evaluate(pair, &authorizer, auth_req, query, context)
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

    fn stage_candidate(
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        query: &CandidateQuerySpec,
        bundle_tag: &str,
    ) -> StagedPublicationCandidate {
        stage_candidate_with_context(
            pair,
            policy,
            auth_req,
            query,
            &DisclosureContext::default(),
            bundle_tag,
        )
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
        stage_candidate_with_context(pair, policy, auth_req, query, &context, bundle_tag)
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

    mod golden {
        use super::*;

        #[test]
        fn restricted_store_requires_initialization_and_enablement_before_publication() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("init-enable");

            // Uninitialized path must fail closed.
            let open_uninit = PublisherStore::open(tmp.path());
            assert!(
                matches!(open_uninit, Err(StoreError::StoreNotInitialized { .. })),
                "uninitialized store must refuse open, got: {open_uninit:?}"
            );

            let policy = build_policy(
                &pair,
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let cfg = StoreInitConfig::new(
                "store.u09.init",
                BTreeSet::from([ISSUER_ID.to_owned()]),
                vec![policy.clone()],
                index,
            );
            assert!(
                !cfg.publication_enabled,
                "restricted store must default to publication disabled until enabled"
            );

            let store =
                PublisherStore::initialize(tmp.path(), cfg).expect("initialize restricted store");

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let dir_mode = fs::metadata(tmp.path())
                    .expect("stat store dir")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(dir_mode, 0o700, "store root must be 0o700 restricted");
                let head_mode = fs::metadata(tmp.path().join("HEAD"))
                    .expect("stat HEAD")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(head_mode, 0o600, "HEAD file must be 0o600 restricted");
            }

            // Re-initializing an existing store must fail closed.
            let second_init = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.dup",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    build_multi_domain_overlap_index(&fx.domains, 1),
                ),
            );
            assert!(matches!(
                second_init,
                Err(StoreError::StoreAlreadyInitialized { .. })
            ));

            // Attempting to publish while disabled must fail closed with zero mutations.
            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.a")];
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cand-a");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let empty_labels = BTreeMap::new();
            let input = build_commit_input(
                "req.disabled.1",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let disabled_res = store.evaluate_and_commit(&input);
            assert!(matches!(disabled_res, Err(StoreError::PublicationDisabled)));

            let snap_before = store.read_snapshot().expect("snapshot before enable");
            assert!(!snap_before.publication_enabled());
            assert_eq!(snap_before.generation(), 0);
            assert_eq!(snap_before.total_exposure_count(), 0);
            assert!(snap_before.delivery_intents().is_empty());

            // Enabling publication advances generation cleanly and persists across reopen.
            let enabled_gen = store.enable_publication().expect("enable publication");
            assert_eq!(enabled_gen, 1);

            let reopened = PublisherStore::open(tmp.path()).expect("reopen after enable");
            let snap_after = reopened.read_snapshot().expect("snapshot after reopen");
            assert!(snap_after.publication_enabled());
            assert_eq!(snap_after.generation(), 1);
        }

        #[test]
        fn allowed_multi_domain_candidate_advances_every_applicable_domain_once_with_one_delivery_intent_and_survives_reopen()
         {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-allow");

            let policy = build_policy(
                &pair,
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.golden",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.a")];
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cand-a");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let empty_labels = BTreeMap::new();
            let input = build_commit_input(
                "req.u09.A",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );

            let outcome = store.evaluate_and_commit(&input).expect("commit A");
            let CommitOutcome::CommittedAllow {
                generation,
                decision,
                committed_exposures,
                delivery_intent,
                updated_domain_heads,
                trace,
            } = outcome
            else {
                panic!("expected CommittedAllow, got {outcome:?}");
            };

            let expected_advanced = BTreeSet::from([
                fx.domains.partner_a_domain.clone(),
                fx.domains.partner_b_domain.clone(),
                fx.domains.partner_c_domain.clone(),
            ]);
            assert_eq!(decision.verdict(), ReleaseVerdict::Allow);
            assert_eq!(
                updated_domain_heads
                    .keys()
                    .cloned()
                    .collect::<BTreeSet<_>>(),
                expected_advanced,
                "must advance all 3 overlapping applicable domains and no unrelated domain"
            );
            for dom in &expected_advanced {
                assert_eq!(updated_domain_heads[dom].head_sequence, 1);
            }
            assert_eq!(committed_exposures.len(), 3);
            assert_eq!(delivery_intent.applicable_domains(), &expected_advanced);
            assert_eq!(delivery_intent.exposure_ids().len(), 3);
            assert_eq!(delivery_intent.decision_id(), decision.decision_digest());
            assert_eq!(delivery_intent.committed_generation(), generation);
            assert_eq!(delivery_intent.state(), &DeliveryIntentState::Pending);
            assert_eq!(
                delivery_intent.final_byte_digest(),
                staged.final_file_sha256()
            );
            assert_eq!(delivery_intent.final_byte_len(), staged.final_byte_len());
            assert_eq!(trace.outcome_label, "committed_allow");

            // RFC 12 §5: decision record must retain pre-commit heads (seq 0), NEVER post-commit heads.
            for head in decision
                .ordered_domain_heads_read()
                .expect("ordered domain heads read")
            {
                assert_eq!(
                    head.head_sequence, 0,
                    "decision must never contain post-commit ledger head"
                );
            }

            // Reopen from scratch and check all affected heads in one freshly reopened snapshot.
            let reopened = PublisherStore::open(tmp.path()).expect("reopen store");
            let report = reopened.verify_integrity().expect("integrity check");
            assert_eq!(report.committed_generation, generation);
            assert_eq!(report.verified_exposure_count, 3);
            assert_eq!(report.verified_decision_count, 1);
            assert_eq!(report.verified_delivery_intent_count, 1);

            let snap = reopened.read_snapshot().expect("fresh reopened snapshot");
            let heads = snap.domain_heads();
            assert_eq!(heads[&fx.domains.partner_a_domain].head_sequence, 1);
            assert_eq!(heads[&fx.domains.partner_b_domain].head_sequence, 1);
            assert_eq!(heads[&fx.domains.partner_c_domain].head_sequence, 1);
            assert_eq!(heads[&fx.domains.disjoint_domain].head_sequence, 0);
            assert_eq!(heads[&fx.domains.public_domain].head_sequence, 0);
            assert_eq!(snap.pending_delivery_intents().len(), 1);
            assert_eq!(
                snap.pending_delivery_intents()[0].intent_id(),
                delivery_intent.intent_id()
            );

            // Committed immutable bytes match staged candidate byte-for-byte.
            let persisted_bytes = reopened
                .read_committed_blob(delivery_intent.intent_id())
                .expect("read committed blob");
            assert_eq!(persisted_bytes.as_slice(), staged.staged_bytes());
        }

        #[test]
        fn public_material_release_advances_public_and_applicable_domains_with_one_intent() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-public");

            let policy = build_policy(
                &pair,
                "policy.u09.public",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.public",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::PublicMaterial,
                "dest.public-cdn",
            );
            let queries = [public_projection_query("ds.pub")];
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cand-pub");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "pub.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let empty_labels = BTreeMap::new();
            let input = build_commit_input(
                "req.u09.pub",
                "pub.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                None,
                &fx.worked_trace.cut_digest,
            );

            let outcome = store.evaluate_and_commit(&input).expect("commit public");
            let CommitOutcome::CommittedAllow {
                updated_domain_heads,
                delivery_intent,
                ..
            } = outcome
            else {
                panic!("expected CommittedAllow, got {outcome:?}");
            };
            assert!(
                updated_domain_heads.contains_key(&fx.domains.public_domain),
                "public release must advance public composition domain"
            );
            assert_eq!(
                updated_domain_heads[&fx.domains.public_domain].head_sequence,
                1
            );
            assert_eq!(delivery_intent.state(), &DeliveryIntentState::Pending);

            let reopened = PublisherStore::open(tmp.path()).expect("reopen");
            let snap = reopened.read_snapshot().expect("snapshot");
            assert_eq!(
                snap.domain_heads()[&fx.domains.public_domain].head_sequence,
                1
            );
            assert_eq!(snap.delivery_intents().len(), 1);
        }

        #[test]
        fn deny_and_review_outcomes_record_only_refusal_with_zero_domain_advance_and_zero_delivery_intents()
         {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-blocked");

            let policy = build_policy(
                &pair,
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.blocked",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.abc")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "abc.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // Commit A and B first (both Allow).
            for (req_id, key, tag) in [("req.A", "A", "tag-a"), ("req.B", "B", "tag-b")] {
                let staged = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy,
                    &auth_req,
                    &history_req,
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
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged,
                    Some(&restricted),
                    &fx.worked_trace.cut_digest,
                );
                assert!(matches!(
                    store.evaluate_and_commit(&input).expect("commit"),
                    CommitOutcome::CommittedAllow { .. }
                ));
            }

            let snap_before = store.read_snapshot().expect("snapshot after A+B");
            let heads_before = snap_before.domain_heads();
            assert_eq!(heads_before[&fx.domains.partner_a_domain].head_sequence, 2);
            assert_eq!(heads_before[&fx.domains.partner_b_domain].head_sequence, 2);
            assert_eq!(heads_before[&fx.domains.partner_c_domain].head_sequence, 2);
            assert_eq!(snap_before.delivery_intents().len(), 2);

            // 1) Candidate C isolates unit 11 -> Deny! Must record ONLY refusal decision.
            let staged_c = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "tag-c",
            );
            let restricted_c = build_restricted_input(
                &fx.worked_trace,
                "C",
                BranchValueBasis::FrozenContributions,
            );
            let input_c = build_commit_input(
                "req.C.deny",
                "C.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_c,
                Some(&restricted_c),
                &fx.worked_trace.cut_digest,
            );
            let out_c = store
                .evaluate_and_commit(&input_c)
                .expect("commit C refusal");
            let CommitOutcome::CommittedRefusal {
                decision: dec_c,
                public_status: status_c,
                ..
            } = out_c
            else {
                panic!("expected CommittedRefusal for C, got {out_c:?}");
            };
            assert_eq!(dec_c.verdict(), ReleaseVerdict::Deny);
            assert_eq!(
                status_c,
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );

            // 2) Candidate with restored earlier winner -> Review! Must record ONLY refusal decision.
            let staged_rev = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "tag-rev",
            );
            let restricted_rev = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::RestoredEarlierWinner {
                    scenario_id: "scen.restore.1".to_owned(),
                    detail: "retracted winner restored earlier value".to_owned(),
                },
            );
            let input_rev = build_commit_input(
                "req.R.review",
                "R.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_rev,
                Some(&restricted_rev),
                &fx.worked_trace.cut_digest,
            );
            let out_rev = store
                .evaluate_and_commit(&input_rev)
                .expect("commit Review refusal");
            let CommitOutcome::CommittedRefusal {
                decision: dec_rev,
                public_status: status_rev,
                ..
            } = out_rev
            else {
                panic!("expected CommittedRefusal for Review, got {out_rev:?}");
            };
            assert_eq!(dec_rev.verdict(), ReleaseVerdict::Review);
            assert_eq!(
                status_rev,
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );

            // Reopen and verify zero domain head advance, zero new exposures, zero new intents.
            let reopened = PublisherStore::open(tmp.path()).expect("reopen after refusals");
            let snap_after = reopened.read_snapshot().expect("snapshot after refusals");
            assert_eq!(snap_after.domain_heads(), heads_before);
            assert_eq!(
                snap_after.total_exposure_count(),
                snap_before.total_exposure_count()
            );
            assert_eq!(snap_after.delivery_intents().len(), 2);
            assert_eq!(snap_after.decisions().len(), 4);

            let deny_entry = &snap_after.decisions()[dec_c.decision_digest()];
            assert!(deny_entry.exposure_ids().is_empty());
            assert!(deny_entry.delivery_intent_id().is_none());

            let review_entry = &snap_after.decisions()[dec_rev.decision_digest()];
            assert!(review_entry.exposure_ids().is_empty());
            assert!(review_entry.delivery_intent_id().is_none());
        }

        #[test]
        fn identical_retry_reuses_committed_allow_without_double_advancing_and_changed_subject_fails()
         {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-idempotent");

            let policy = build_policy(
                &pair,
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.idempotent",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.a")];
            let staged_a = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cand-a");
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
            let empty_labels = BTreeMap::new();
            let input_a = build_commit_input(
                "req.u09.idem",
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

            let first = store.evaluate_and_commit(&input_a).expect("first commit");
            let CommitOutcome::CommittedAllow {
                decision: dec1,
                delivery_intent: intent1,
                ..
            } = first
            else {
                panic!("expected CommittedAllow, got {first:?}");
            };

            // Identical retry reuses existing committed record without advancing domains again.
            let retry = store
                .evaluate_and_commit(&input_a)
                .expect("identical retry");
            let CommitOutcome::ReusedExistingAllow {
                decision: dec2,
                delivery_intent: intent2,
                current_authorization_verdict,
                ..
            } = retry
            else {
                panic!("expected ReusedExistingAllow, got {retry:?}");
            };
            assert_eq!(dec1.decision_digest(), dec2.decision_digest());
            assert_eq!(intent1.intent_id(), intent2.intent_id());
            assert_eq!(current_authorization_verdict, ReleaseVerdict::Allow);

            let snap = store.read_snapshot().expect("snapshot after retry");
            assert_eq!(
                snap.domain_heads()[&fx.domains.partner_a_domain].head_sequence,
                1
            );
            assert_eq!(snap.delivery_intents().len(), 1);

            // Changed bytes under the same request_id must fail closed.
            let staged_modified =
                stage_candidate(&pair, &policy, &auth_req, &queries[0], "cand-a-modified");
            let input_changed_bytes = build_commit_input(
                "req.u09.idem",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_modified,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            assert!(matches!(
                store.evaluate_and_commit(&input_changed_bytes),
                Err(StoreError::RequestIdSubjectConflict { .. })
            ));

            // Changed destination under the same request_id must also fail closed.
            let auth_alt_dest = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-portal",
            );
            let staged_alt_dest =
                stage_candidate(&pair, &policy, &auth_alt_dest, &queries[0], "cand-a");
            let input_changed_dest = build_commit_input(
                "req.u09.idem",
                "a.ken",
                &auth_alt_dest,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_alt_dest,
                Some(&restricted_a),
                &fx.worked_trace.cut_digest,
            );
            assert!(matches!(
                store.evaluate_and_commit(&input_changed_dest),
                Err(StoreError::RequestIdSubjectConflict { .. })
            ));
        }

        #[test]
        fn rollback_disabling_publication_preserves_complete_exposure_history() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-rollback");

            let policy = build_policy(
                &pair,
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.rollback",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.a")];
            let staged_a = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cand-a");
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
            let empty_labels = BTreeMap::new();
            let input_a = build_commit_input(
                "req.u09.rb.A",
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

            let snap_before_rb = store.read_snapshot().expect("snapshot before rollback");
            let heads_before_rb = snap_before_rb.domain_heads();

            // Rollback disables publication but MUST preserve all committed history.
            store.disable_publication().expect("disable publication");

            let reopened = PublisherStore::open(tmp.path()).expect("reopen after rollback");
            reopened
                .verify_integrity()
                .expect("integrity after rollback");
            let snap_after_rb = reopened.read_snapshot().expect("snapshot after rollback");
            assert!(!snap_after_rb.publication_enabled());
            assert_eq!(snap_after_rb.domain_heads(), heads_before_rb);
            assert_eq!(snap_after_rb.total_exposure_count(), 3);
            assert_eq!(snap_after_rb.delivery_intents().len(), 1);
            assert_eq!(snap_after_rb.decisions().len(), 1);

            // New publication attempts are blocked while rolled back.
            let staged_b = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cand-b");
            let restricted_b = build_restricted_input(
                &fx.worked_trace,
                "B",
                BranchValueBasis::FrozenContributions,
            );
            let input_b = build_commit_input(
                "req.u09.rb.B",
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
                reopened.evaluate_and_commit(&input_b),
                Err(StoreError::PublicationDisabled)
            ));
        }

        #[test]
        fn delivery_intent_transitions_persist_without_mutating_exposure_history() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("golden-intent-lifecycle");

            let policy = build_policy(
                &pair,
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.lifecycle",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init");
            store.enable_publication().expect("enable");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.lc")];
            let staged_a = stage_candidate(&pair, &policy, &auth_req, &queries[0], "lc-a");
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
            let empty_labels = BTreeMap::new();
            let input_a = build_commit_input(
                "req.u09.lc.A",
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
            let heads_before = store.read_snapshot().expect("snap").domain_heads();

            let in_prog = store
                .transition_delivery_intent(
                    delivery_intent.intent_id(),
                    DeliveryIntentState::InProgress {
                        attempt_count: 1,
                        bytes_written: 64,
                    },
                )
                .expect("Pending -> InProgress");
            assert_eq!(
                in_prog.state(),
                &DeliveryIntentState::InProgress {
                    attempt_count: 1,
                    bytes_written: 64
                }
            );

            let delivered = store
                .transition_delivery_intent(
                    delivery_intent.intent_id(),
                    DeliveryIntentState::Delivered {
                        attempt_count: 1,
                        bytes_delivered: u64::try_from(delivery_intent.final_byte_len()).unwrap(),
                    },
                )
                .expect("InProgress -> Delivered");
            assert!(matches!(
                delivered.state(),
                DeliveryIntentState::Delivered { .. }
            ));

            // Terminal Delivered state rejects any further state transition.
            assert!(matches!(
                store.transition_delivery_intent(
                    delivery_intent.intent_id(),
                    DeliveryIntentState::Pending
                ),
                Err(StoreError::InvalidIntentTransition { .. })
            ));

            // Reopen confirms exposure heads and history remain untouched.
            let reopened = PublisherStore::open(tmp.path()).expect("reopen");
            let snap = reopened.read_snapshot().expect("snap");
            assert_eq!(snap.domain_heads(), heads_before);
            assert_eq!(snap.pending_delivery_intents().len(), 0);
            assert_eq!(snap.total_exposure_count(), 3);
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn changed_overlap_index_invalidates_snapshot_even_when_all_old_heads_match() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-overlap-stale");

            // At generation 1, aud.partner-a and aud.partner-b are verified-disjoint!
            let index_g1 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                audiences: vec![
                    make_audience("aud.partner-a", &[&fx.domains.partner_a_domain], &[]),
                    make_audience("aud.partner-b", &[&fx.domains.partner_b_domain], &[]),
                ],
                edges: vec![],
            })
            .expect("index g1");

            let policy_a = build_policy(
                &pair,
                "policy.u09.a",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let policy_b = build_policy(
                &pair,
                "policy.u09.b",
                1,
                &fx.domains.partner_b_domain,
                &["aud.partner-b"],
                None,
            );

            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.overlap",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy_a.clone(), policy_b.clone()],
                    index_g1,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable");

            let queries = [public_projection_query("ds.overlap")];
            let empty_labels = BTreeMap::new();

            // Commit A and B to aud.partner-b (advances comp.partner-b to seq 2; comp.partner-a stays at 0!).
            let auth_b = build_auth_request(
                &pair,
                &policy_b,
                "aud.partner-b",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let hreq_b = HistoryQueryRequest::from_policy(
                &policy_b,
                "aud.partner-b",
                "b.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            for (req_id, key, tag) in [("req.b.A", "A", "b-a"), ("req.b.B", "B", "b-b")] {
                let staged = stage_candidate_for_store(
                    &store,
                    &pair,
                    &policy_b,
                    &auth_b,
                    &hreq_b,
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
                    &auth_b,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_b,
                    &staged,
                    Some(&restricted),
                    &fx.worked_trace.cut_digest,
                );
                assert!(matches!(
                    store.evaluate_and_commit(&input).expect("commit on b"),
                    CommitOutcome::CommittedAllow { .. }
                ));
            }

            // Now aud.partner-a preflight-evaluates C at generation 1 (disjoint -> preflight is Allow!).
            let snap_g1 = store.read_snapshot().expect("snapshot g1");
            assert_eq!(
                snap_g1.domain_heads()[&fx.domains.partner_a_domain].head_sequence,
                0
            );
            assert_eq!(
                snap_g1.domain_heads()[&fx.domains.public_domain].head_sequence,
                0
            );

            let auth_a = build_auth_request(
                &pair,
                &policy_a,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let hreq_a = HistoryQueryRequest::from_policy(
                &policy_a,
                "aud.partner-a",
                "c.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_c = stage_candidate(&pair, &policy_a, &auth_a, &queries[0], "a-c");
            let restricted_c = build_restricted_input(
                &fx.worked_trace,
                "C",
                BranchValueBasis::FrozenContributions,
            );
            let input_c = build_commit_input(
                "req.a.C",
                "c.ken",
                &auth_a,
                &pair,
                &queries,
                &empty_labels,
                &hreq_a,
                &staged_c,
                Some(&restricted_c),
                &fx.worked_trace.cut_digest,
            );
            let preflight = store
                .preflight_evaluate(&snap_g1, &input_c)
                .expect("preflight at g1");
            assert_eq!(preflight.outcome().verdict(), ReleaseVerdict::Allow);

            // Update overlap index to generation 2 linking aud.partner-a and aud.partner-b.
            // Notice comp.partner-a is STILL seq 0 and domain.public is STILL seq 0!
            let index_g2 = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 2,
                public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                audiences: vec![
                    make_audience("aud.partner-a", &[&fx.domains.partner_a_domain], &[]),
                    make_audience("aud.partner-b", &[&fx.domains.partner_b_domain], &[]),
                ],
                edges: vec![OverlapEdge::Collusion {
                    audience_a: "aud.partner-a".to_owned(),
                    audience_b: "aud.partner-b".to_owned(),
                    basis: "shared.analyst".to_owned(),
                }],
            })
            .expect("index g2");
            store
                .update_overlap_index(index_g2)
                .expect("update overlap index");

            let snap_g2 = store.read_snapshot().expect("snapshot g2");
            assert_eq!(
                snap_g2.domain_heads()[&fx.domains.partner_a_domain],
                snap_g1.domain_heads()[&fx.domains.partner_a_domain],
                "old bound domain head comp.partner-a still matches"
            );
            assert_eq!(
                snap_g2.domain_heads()[&fx.domains.public_domain],
                snap_g1.domain_heads()[&fx.domains.public_domain],
                "old bound domain head domain.public still matches"
            );

            // 1) FailOnConflict MUST reject the stale snapshot even though all old heads match.
            let conflict_out = store
                .commit_preflight(&preflight, &input_c, CommitConflictPolicy::FailOnConflict)
                .expect("conflict detection");
            let CommitOutcome::Conflict { reasons, .. } = conflict_out else {
                panic!("expected Conflict when overlap index changed, got {conflict_out:?}");
            };
            assert!(
                reasons.iter().any(|r| matches!(
                    r,
                    SnapshotConflictReason::OverlapIndexGenerationChanged {
                        snapshot_generation: 1,
                        current_generation: 2
                    }
                )),
                "must report OverlapIndexGenerationChanged, got: {reasons:?}"
            );
            assert!(
                reasons
                    .iter()
                    .any(|r| matches!(r, SnapshotConflictReason::OverlapIndexDigestChanged { .. })),
                "must report OverlapIndexDigestChanged, got: {reasons:?}"
            );

            // Zero writes occurred on conflict.
            let reopened_after_conflict = PublisherStore::open(tmp.path()).expect("reopen");
            assert_eq!(
                reopened_after_conflict
                    .read_snapshot()
                    .expect("snap")
                    .delivery_intents()
                    .len(),
                2
            );

            // 2) Reevaluate MUST re-evaluate against g2 (now seeing A+B in comp.partner-b) and Deny!
            let reeval_out = store
                .commit_preflight(
                    &preflight,
                    &input_c,
                    CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                )
                .expect("reevaluate on overlap conflict");
            let CommitOutcome::CommittedRefusal {
                decision,
                public_status,
                trace,
                ..
            } = reeval_out
            else {
                panic!(
                    "expected CommittedRefusal after re-evaluation against g2, got {reeval_out:?}"
                );
            };
            assert_eq!(decision.verdict(), ReleaseVerdict::Deny);
            assert_eq!(
                public_status,
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
            assert_ne!(trace.conflicts.len(), 0);

            let final_snap = PublisherStore::open(tmp.path())
                .expect("reopen final")
                .read_snapshot()
                .expect("final snap");
            assert_eq!(
                final_snap.domain_heads()[&fx.domains.partner_a_domain].head_sequence,
                0
            );
            assert_eq!(
                final_snap.domain_heads()[&fx.domains.partner_b_domain].head_sequence,
                2
            );
            assert_eq!(final_snap.delivery_intents().len(), 2);
        }

        #[test]
        fn changed_policy_or_revoked_grant_invalidates_snapshot_and_reevaluates_to_deny() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-policy-stale");

            let policy_v1 = build_policy(
                &pair,
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.policy",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy_v1.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable");

            let auth_req = build_auth_request(
                &pair,
                &policy_v1,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.a")];
            let staged_a = stage_candidate(&pair, &policy_v1, &auth_req, &queries[0], "cand-a");
            let history_req = HistoryQueryRequest::from_policy(
                &policy_v1,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let empty_labels = BTreeMap::new();
            let input_a = build_commit_input(
                "req.u09.pol.A",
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

            let snap1 = store.read_snapshot().expect("snap1");
            let preflight = store
                .preflight_evaluate(&snap1, &input_a)
                .expect("preflight");
            assert_eq!(preflight.outcome().verdict(), ReleaseVerdict::Allow);

            // Add an explicit Deny grant on the live policy before commit!
            let catalog_pair =
                CatalogPairBinding::new(pair.base_digest(), pair.companion_digest()).expect("pair");
            let deny_grant = ReleaseGrant {
                grant_id: "grant.explicit.deny.alice".to_owned(),
                effect: GrantEffect::Deny,
                effective_interval: EffectiveInterval::new(INTERVAL_START, INTERVAL_END)
                    .expect("interval"),
                mode: ReleaseMode::RestrictedAggregate,
                principals: BTreeSet::from(["analyst.alice".to_owned()]),
                audience: "aud.partner-a".to_owned(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: "dest.partner-sftp".to_owned(),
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
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                Some(deny_grant),
            );
            store
                .update_policy(policy_revoked)
                .expect("update policy with deny grant");

            let conflict = store
                .commit_preflight(&preflight, &input_a, CommitConflictPolicy::FailOnConflict)
                .expect("conflict");
            assert!(matches!(
                conflict,
                CommitOutcome::Conflict { ref reasons, .. }
                    if reasons
                        .iter()
                        .any(|r| matches!(r, SnapshotConflictReason::PolicyOrGrantsChanged { .. }))
            ));

            let reeval = store
                .commit_preflight(
                    &preflight,
                    &input_a,
                    CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                )
                .expect("reevaluate");
            assert!(matches!(
                reeval,
                CommitOutcome::CommittedRefusal { ref decision, .. }
                    if decision.verdict() == ReleaseVerdict::Deny
            ));

            let snap_end = PublisherStore::open(tmp.path())
                .expect("reopen")
                .read_snapshot()
                .expect("snap");
            assert_eq!(snap_end.total_exposure_count(), 0);
            assert!(snap_end.delivery_intents().is_empty());
        }

        #[test]
        fn two_independent_connections_racing_b_and_c_after_a_serialize_in_both_orders() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();

            for sched in &fx.expected_race_schedules {
                let tmp = TempStoreDir::new(&format!("boundary-race-{}", sched.name));
                let policy_a = build_policy(
                    &pair,
                    "policy.u09.a",
                    1,
                    &fx.domains.partner_a_domain,
                    &["aud.partner-a"],
                    None,
                );
                let policy_b = build_policy(
                    &pair,
                    "policy.u09.b",
                    1,
                    &fx.domains.partner_b_domain,
                    &["aud.partner-b"],
                    None,
                );
                let index = OverlapIndex::from_spec(OverlapIndexSpec {
                    generation: 1,
                    public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                    audiences: vec![
                        make_audience(
                            "aud.partner-a",
                            &[&fx.domains.partner_a_domain],
                            &["grp.ab"],
                        ),
                        make_audience(
                            "aud.partner-b",
                            &[&fx.domains.partner_b_domain],
                            &["grp.ab"],
                        ),
                    ],
                    edges: vec![],
                })
                .expect("index");

                let init_store = PublisherStore::initialize(
                    tmp.path(),
                    StoreInitConfig::new(
                        format!("store.u09.{}", sched.name),
                        BTreeSet::from([ISSUER_ID.to_owned()]),
                        vec![policy_a.clone(), policy_b.clone()],
                        index,
                    ),
                )
                .expect("init");
                init_store.enable_publication().expect("enable");

                let queries = [public_projection_query("ds.race")];
                let empty_labels = BTreeMap::new();

                // Record A first.
                let auth_a = build_auth_request(
                    &pair,
                    &policy_a,
                    "aud.partner-a",
                    ReleaseMode::RestrictedAggregate,
                    "dest.partner-sftp",
                );
                let hreq_a = HistoryQueryRequest::from_policy(
                    &policy_a,
                    "aud.partner-a",
                    "a.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                );
                let staged_a = stage_candidate(&pair, &policy_a, &auth_a, &queries[0], "race-a");
                let restricted_a = build_restricted_input(
                    &fx.worked_trace,
                    "A",
                    BranchValueBasis::FrozenContributions,
                );
                let input_a = build_commit_input(
                    "req.race.A",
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
                assert!(matches!(
                    init_store.evaluate_and_commit(&input_a).expect("commit A"),
                    CommitOutcome::CommittedAllow { .. }
                ));

                // Open two independent connections reading the SAME starting snapshot after A.
                let conn1 = PublisherStore::open(tmp.path()).expect("open conn1");
                let conn2 = PublisherStore::open(tmp.path()).expect("open conn2");
                let snap1 = conn1.read_snapshot().expect("snap1");
                let snap2 = conn2.read_snapshot().expect("snap2");

                let auth_b_aud = build_auth_request(
                    &pair,
                    &policy_b,
                    "aud.partner-b",
                    ReleaseMode::RestrictedAggregate,
                    "dest.partner-sftp",
                );
                let hreq_b = HistoryQueryRequest::from_policy(
                    &policy_b,
                    "aud.partner-b",
                    "c.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                );

                let staged_first = stage_candidate_for_store(
                    &conn1,
                    &pair,
                    &policy_a,
                    &auth_a,
                    &hreq_a,
                    &queries[0],
                    &format!("race-{}", sched.first_winner),
                );
                let restricted_first = build_restricted_input(
                    &fx.worked_trace,
                    &sched.first_winner,
                    BranchValueBasis::FrozenContributions,
                );
                let input_first = build_commit_input(
                    &format!("req.race.{}", sched.first_winner),
                    &format!("{}.ken", sched.first_winner),
                    &auth_a,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_a,
                    &staged_first,
                    Some(&restricted_first),
                    &fx.worked_trace.cut_digest,
                );

                let staged_second = stage_candidate_for_store(
                    &conn2,
                    &pair,
                    &policy_b,
                    &auth_b_aud,
                    &hreq_b,
                    &queries[0],
                    &format!("race-{}", sched.second_loser),
                );
                let restricted_second = build_restricted_input(
                    &fx.worked_trace,
                    &sched.second_loser,
                    BranchValueBasis::FrozenContributions,
                );
                let input_second = build_commit_input(
                    &format!("req.race.{}", sched.second_loser),
                    &format!("{}.ken", sched.second_loser),
                    &auth_b_aud,
                    &pair,
                    &queries,
                    &empty_labels,
                    &hreq_b,
                    &staged_second,
                    Some(&restricted_second),
                    &fx.worked_trace.cut_digest,
                );

                let pre1 = conn1
                    .preflight_evaluate(&snap1, &input_first)
                    .expect("preflight 1");
                let pre2 = conn2
                    .preflight_evaluate(&snap2, &input_second)
                    .expect("preflight 2");
                assert_eq!(pre1.outcome().verdict(), ReleaseVerdict::Allow);
                assert_eq!(pre2.outcome().verdict(), ReleaseVerdict::Allow);

                // First writer commits cleanly; second writer detects head conflict and flips to Deny!
                let out1 = conn1
                    .commit_preflight(
                        &pre1,
                        &input_first,
                        CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                    )
                    .expect("commit first");
                assert!(matches!(out1, CommitOutcome::CommittedAllow { .. }));

                let out2 = conn2
                    .commit_preflight(
                        &pre2,
                        &input_second,
                        CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                    )
                    .expect("commit second");
                assert!(matches!(
                    out2,
                    CommitOutcome::CommittedRefusal { ref decision, ref trace, .. }
                        if decision.verdict() == ReleaseVerdict::Deny && !trace.conflicts.is_empty()
                ));

                // Fresh reopen verifies both domains advanced together for A + winner only.
                let verify_store = PublisherStore::open(tmp.path()).expect("reopen verify");
                let snap_final = verify_store.read_snapshot().expect("final snap");
                assert_eq!(
                    snap_final.domain_heads()[&fx.domains.partner_a_domain].head_sequence,
                    sched.expected_final_domain_sequence
                );
                assert_eq!(
                    snap_final.domain_heads()[&fx.domains.partner_b_domain].head_sequence,
                    sched.expected_final_domain_sequence
                );
                assert_eq!(
                    snap_final.delivery_intents().len(),
                    sched.expected_delivery_intent_count
                );
            }
        }

        #[test]
        fn abort_midway_through_multi_domain_update_leaves_zero_partial_append_after_reopen() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-mid-abort");

            let policy = build_policy(
                &pair,
                "policy.u09.main",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.midabort",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init");
            store.enable_publication().expect("enable");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.mid")];
            let staged_a = stage_candidate(&pair, &policy, &auth_req, &queries[0], "mid-a");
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
            let empty_labels = BTreeMap::new();
            let input_a = build_commit_input(
                "req.u09.mid.A",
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

            let snap_before = store.read_snapshot().expect("snap before");
            let heads_before = snap_before.domain_heads();

            // Abort right after staging domain 0 (and again after domain 1) of a 3-domain update.
            for domain_index in [0usize, 1usize] {
                let res = store.evaluate_and_commit_with_faults(
                    &input_a,
                    &FaultPlan::abort_after(CommitStatement::StageDomainExposure { domain_index }),
                );
                assert!(
                    matches!(
                        res,
                        Err(StoreError::InjectedFault {
                            statement: CommitStatement::StageDomainExposure { domain_index: idx },
                            ..
                        }) if idx == domain_index
                    ),
                    "expected InjectedFault at domain {domain_index}, got: {res:?}"
                );

                // Reopen with recovery and verify ALL 3 domains are completely untouched!
                let (reopened, report) =
                    PublisherStore::open_and_recover(tmp.path()).expect("open and recover");
                assert_eq!(report.committed_generation, snap_before.generation());
                assert!(
                    !report.aborted_temp_files_cleaned.is_empty(),
                    "recovery must clean leftover staged temp files from aborted multi-domain tx"
                );
                let snap_after = reopened.read_snapshot().expect("snap after recovery");
                assert_eq!(snap_after.domain_heads(), heads_before);
                assert_eq!(snap_after.total_exposure_count(), 0);
                assert!(snap_after.delivery_intents().is_empty());
                assert!(snap_after.decisions().is_empty());
            }

            // A clean commit after recovery succeeds atomically across all 3 domains.
            let clean = store
                .evaluate_and_commit(&input_a)
                .expect("clean commit after mid-abort recovery");
            assert!(matches!(clean, CommitOutcome::CommittedAllow { .. }));
        }

        #[test]
        fn inject_aborts_at_every_statement_before_and_after_and_inspect_all_domains_after_reopen()
        {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let statements = CommitStatement::all_for_domain_count(3);

            for &stmt in &statements {
                for (is_after, plan) in [
                    (false, FaultPlan::abort_before(stmt)),
                    (true, FaultPlan::abort_after(stmt)),
                ] {
                    let label = format!(
                        "sweep-{}-{}",
                        stmt.crash_point_id(),
                        if is_after { "after" } else { "before" }
                    );
                    let tmp = TempStoreDir::new(&label);
                    let policy = build_policy(
                        &pair,
                        "policy.u09.main",
                        1,
                        &fx.domains.partner_a_domain,
                        &[
                            "aud.partner-a",
                            "aud.partner-b",
                            "aud.partner-c",
                            "aud.disjoint",
                        ],
                        None,
                    );
                    let index = build_multi_domain_overlap_index(&fx.domains, 1);
                    let store = PublisherStore::initialize(
                        tmp.path(),
                        StoreInitConfig::new(
                            format!("store.{label}"),
                            BTreeSet::from([ISSUER_ID.to_owned()]),
                            vec![policy.clone()],
                            index,
                        ),
                    )
                    .expect("init");
                    store.enable_publication().expect("enable");

                    let auth_req = build_auth_request(
                        &pair,
                        &policy,
                        "aud.partner-a",
                        ReleaseMode::RestrictedAggregate,
                        "dest.partner-sftp",
                    );
                    let queries = [public_projection_query("ds.sweep")];
                    let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "sweep-a");
                    let history_req = HistoryQueryRequest::from_policy(
                        &policy,
                        "aud.partner-a",
                        "a.ken",
                        HistoryWatermarkCheck::LedgerOnly,
                    );
                    let restricted = build_restricted_input(
                        &fx.worked_trace,
                        "A",
                        BranchValueBasis::FrozenContributions,
                    );
                    let empty_labels = BTreeMap::new();
                    let input = build_commit_input(
                        "req.u09.sweep",
                        "a.ken",
                        &auth_req,
                        &pair,
                        &queries,
                        &empty_labels,
                        &history_req,
                        &staged,
                        Some(&restricted),
                        &fx.worked_trace.cut_digest,
                    );

                    let snap_before = store.read_snapshot().expect("snap before");
                    let res = store.evaluate_and_commit_with_faults(&input, &plan);
                    assert!(
                        matches!(res, Err(StoreError::InjectedFault { .. })),
                        "fault {label} must return InjectedFault, got: {res:?}"
                    );

                    let (reopened, report) =
                        PublisherStore::open_and_recover(tmp.path()).expect("open and recover");
                    let snap_after = reopened.read_snapshot().expect("snap after");

                    let post_commit = matches!(
                        (stmt, is_after),
                        (CommitStatement::PublishHead, true)
                            | (CommitStatement::CleanupTempAndReleaseLock, _)
                    );
                    if post_commit {
                        assert_eq!(
                            report.committed_generation,
                            snap_before.generation() + 1,
                            "{label}: commit point passed; generation must advance"
                        );
                        for dom in [
                            &fx.domains.partner_a_domain,
                            &fx.domains.partner_b_domain,
                            &fx.domains.partner_c_domain,
                        ] {
                            assert_eq!(
                                snap_after.domain_heads()[dom].head_sequence,
                                1,
                                "{label}: domain {dom} must be atomically committed"
                            );
                        }
                        assert_eq!(snap_after.delivery_intents().len(), 1);
                        // Idempotent retry after post-commit crash must not double-advance.
                        let retry = reopened
                            .evaluate_and_commit(&input)
                            .expect("retry after post-commit crash");
                        assert!(matches!(retry, CommitOutcome::ReusedExistingAllow { .. }));
                    } else {
                        assert_eq!(
                            report.committed_generation,
                            snap_before.generation(),
                            "{label}: pre-commit abort must not advance generation"
                        );
                        for dom in [
                            &fx.domains.partner_a_domain,
                            &fx.domains.partner_b_domain,
                            &fx.domains.partner_c_domain,
                        ] {
                            assert_eq!(
                                snap_after.domain_heads()[dom].head_sequence,
                                0,
                                "{label}: domain {dom} must have zero partial append"
                            );
                        }
                        assert_eq!(snap_after.total_exposure_count(), 0);
                        assert!(snap_after.delivery_intents().is_empty());
                        assert!(snap_after.decisions().is_empty());
                        // After pre-commit abort and recovery, a fresh clean commit must succeed.
                        let clean_after = reopened
                            .evaluate_and_commit(&input)
                            .expect("clean commit after pre-commit abort recovery");
                        assert!(matches!(clean_after, CommitOutcome::CommittedAllow { .. }));
                    }
                }
            }
        }

        #[test]
        fn concurrent_threads_with_independent_connections_serialize_conflicting_releases() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("boundary-threaded-race");

            let policy_a = build_policy(
                &pair,
                "policy.u09.a",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let policy_b = build_policy(
                &pair,
                "policy.u09.b",
                1,
                &fx.domains.partner_b_domain,
                &["aud.partner-b"],
                None,
            );
            let index = OverlapIndex::from_spec(OverlapIndexSpec {
                generation: 1,
                public_domains: BTreeSet::from([fx.domains.public_domain.clone()]),
                audiences: vec![
                    make_audience(
                        "aud.partner-a",
                        &[&fx.domains.partner_a_domain],
                        &["grp.ab"],
                    ),
                    make_audience(
                        "aud.partner-b",
                        &[&fx.domains.partner_b_domain],
                        &["grp.ab"],
                    ),
                ],
                edges: vec![],
            })
            .expect("index");
            let init_store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.threaded",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy_a.clone(), policy_b.clone()],
                    index,
                ),
            )
            .expect("init");
            init_store.enable_publication().expect("enable");

            let queries = [public_projection_query("ds.thread")];
            let empty_labels = BTreeMap::new();
            let auth_a = build_auth_request(
                &pair,
                &policy_a,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let hreq_a = HistoryQueryRequest::from_policy(
                &policy_a,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate(&pair, &policy_a, &auth_a, &queries[0], "th-a");
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.th.A",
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
            assert!(matches!(
                init_store.evaluate_and_commit(&input_a).expect("commit A"),
                CommitOutcome::CommittedAllow { .. }
            ));

            let auth_b = build_auth_request(
                &pair,
                &policy_b,
                "aud.partner-b",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let hreq_b = HistoryQueryRequest::from_policy(
                &policy_b,
                "aud.partner-b",
                "c.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_b = stage_candidate_for_store(
                &init_store,
                &pair,
                &policy_a,
                &auth_a,
                &hreq_a,
                &queries[0],
                "th-b",
            );
            let restricted_b = build_restricted_input(
                &fx.worked_trace,
                "B",
                BranchValueBasis::FrozenContributions,
            );
            let staged_c = stage_candidate_for_store(
                &init_store,
                &pair,
                &policy_b,
                &auth_b,
                &hreq_b,
                &queries[0],
                "th-c",
            );
            let restricted_c = build_restricted_input(
                &fx.worked_trace,
                "C",
                BranchValueBasis::FrozenContributions,
            );

            let barrier = std::sync::Barrier::new(2);
            let root_path = tmp.path();
            let (res_b, res_c) = std::thread::scope(|s| {
                let b_ref = &barrier;
                let pair_ref = &pair;
                let queries_ref = &queries;
                let labels_ref = &empty_labels;
                let cut_ref = &fx.worked_trace.cut_digest;

                let t1 = s.spawn(|| {
                    let conn = PublisherStore::open(root_path).expect("conn B");
                    let snap = conn.read_snapshot().expect("snap B");
                    let input_b = build_commit_input(
                        "req.th.B",
                        "b.ken",
                        &auth_a,
                        pair_ref,
                        queries_ref,
                        labels_ref,
                        &hreq_a,
                        &staged_b,
                        Some(&restricted_b),
                        cut_ref,
                    );
                    let pre = conn.preflight_evaluate(&snap, &input_b).expect("pre B");
                    b_ref.wait();
                    conn.commit_preflight(
                        &pre,
                        &input_b,
                        CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                    )
                    .expect("commit B")
                });

                let t2 = s.spawn(|| {
                    let conn = PublisherStore::open(root_path).expect("conn C");
                    let snap = conn.read_snapshot().expect("snap C");
                    let input_c = build_commit_input(
                        "req.th.C",
                        "c.ken",
                        &auth_b,
                        pair_ref,
                        queries_ref,
                        labels_ref,
                        &hreq_b,
                        &staged_c,
                        Some(&restricted_c),
                        cut_ref,
                    );
                    let pre = conn.preflight_evaluate(&snap, &input_c).expect("pre C");
                    b_ref.wait();
                    conn.commit_preflight(
                        &pre,
                        &input_c,
                        CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                    )
                    .expect("commit C")
                });

                (t1.join().expect("join B"), t2.join().expect("join C"))
            });

            let allows = usize::from(matches!(res_b, CommitOutcome::CommittedAllow { .. }))
                + usize::from(matches!(res_c, CommitOutcome::CommittedAllow { .. }));
            let denies = usize::from(matches!(
                res_b,
                CommitOutcome::CommittedRefusal { ref decision, .. }
                    if decision.verdict() == ReleaseVerdict::Deny
            )) + usize::from(matches!(
                res_c,
                CommitOutcome::CommittedRefusal { ref decision, .. }
                    if decision.verdict() == ReleaseVerdict::Deny
            ));
            assert_eq!(
                allows, 1,
                "at most one conflicting candidate may commit Allow"
            );
            assert_eq!(
                denies, 1,
                "the losing conflicting candidate must re-evaluate to Deny"
            );

            let reopened = PublisherStore::open(tmp.path()).expect("reopen after threaded race");
            reopened
                .verify_integrity()
                .expect("integrity after threaded race");
            let snap = reopened.read_snapshot().expect("final snap");
            assert_eq!(
                snap.domain_heads()[&fx.domains.partner_a_domain].head_sequence,
                2
            );
            assert_eq!(
                snap.domain_heads()[&fx.domains.partner_b_domain].head_sequence,
                2
            );
            assert_eq!(snap.delivery_intents().len(), 2);
        }

        #[test]
        fn recovery_detects_orphan_exposure_without_decision_and_all_storage_corruptions() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();

            let build_committed_store = |label: &str| -> (TempStoreDir, String, String, u64) {
                let tmp = TempStoreDir::new(label);
                let policy = build_policy(
                    &pair,
                    "policy.u09.main",
                    1,
                    &fx.domains.partner_a_domain,
                    &[
                        "aud.partner-a",
                        "aud.partner-b",
                        "aud.partner-c",
                        "aud.disjoint",
                    ],
                    None,
                );
                let index = build_multi_domain_overlap_index(&fx.domains, 1);
                let store = PublisherStore::initialize(
                    tmp.path(),
                    StoreInitConfig::new(
                        format!("store.{label}"),
                        BTreeSet::from([ISSUER_ID.to_owned()]),
                        vec![policy.clone()],
                        index,
                    ),
                )
                .expect("init");
                store.enable_publication().expect("enable");

                let auth_req = build_auth_request(
                    &pair,
                    &policy,
                    "aud.partner-a",
                    ReleaseMode::RestrictedAggregate,
                    "dest.partner-sftp",
                );
                let queries = [public_projection_query("ds.corrupt")];
                let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "corrupt-a");
                let history_req = HistoryQueryRequest::from_policy(
                    &policy,
                    "aud.partner-a",
                    "a.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                );
                let restricted = build_restricted_input(
                    &fx.worked_trace,
                    "A",
                    BranchValueBasis::FrozenContributions,
                );
                let empty_labels = BTreeMap::new();
                let input = build_commit_input(
                    "req.u09.corrupt",
                    "a.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &empty_labels,
                    &history_req,
                    &staged,
                    Some(&restricted),
                    &fx.worked_trace.cut_digest,
                );
                let CommitOutcome::CommittedAllow {
                    generation,
                    decision,
                    delivery_intent,
                    ..
                } = store.evaluate_and_commit(&input).expect("commit")
                else {
                    panic!("expected CommittedAllow");
                };
                (
                    tmp,
                    decision.decision_digest().to_owned(),
                    delivery_intent.final_byte_digest().to_owned(),
                    generation,
                )
            };

            // Helper that re-signs the outer state & HEAD envelope digests after a semantic mutation,
            // proving that recovery's cross-table semantic invariants (not only outer checksums) catch it.
            let resign_state_and_head =
                |root: &Path, generation: u64, mutator: &dyn Fn(&mut JsonValue)| {
                    let state_path = root
                        .join("state")
                        .join(format!("gen-{generation:020}.state"));
                    let mut state_env: JsonValue =
                        serde_json::from_slice(&fs::read(&state_path).expect("read state"))
                            .expect("parse state");
                    mutator(state_env.get_mut("payload").expect("state payload"));
                    let new_state_digest =
                        domain_digest_hex(STORE_STATE_DOMAIN, &state_env["payload"])
                            .expect("digest state");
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
                        domain_digest_hex(STORE_HEAD_DOMAIN, &head_env["payload"])
                            .expect("digest head");
                    head_env["envelopeDigest"] = JsonValue::String(new_head_digest);
                    fs::write(
                        &head_path,
                        canonicalize_value_jcs(&head_env).expect("jcs head"),
                    )
                    .expect("write HEAD");
                };

            // (a) Semantically re-signed orphan exposure without its decision record!
            {
                let (tmp, decision_id, _blob_sha, generation) =
                    build_committed_store("corrupt-orphan");
                resign_state_and_head(tmp.path(), generation, &|payload| {
                    payload["decisions"]
                        .as_object_mut()
                        .expect("decisions map")
                        .remove(&decision_id);
                });
                let err =
                    PublisherStore::open(tmp.path()).expect_err("must detect orphan exposure");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::OrphanExposureWithoutDecision { decision_id: d, .. }
                                    if d == &decision_id
                            ))
                    ),
                    "expected OrphanExposureWithoutDecision, got: {err:?}"
                );
            }

            // (b) Semantically re-signed missing protected membership witness!
            {
                let (tmp, _decision_id, _blob_sha, generation) =
                    build_committed_store("corrupt-witness");
                resign_state_and_head(tmp.path(), generation, &|payload| {
                    payload["witnesses"]
                        .as_object_mut()
                        .expect("witnesses map")
                        .clear();
                });
                let err =
                    PublisherStore::open(tmp.path()).expect_err("must detect missing witness");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::MissingOrMismatchedWitness { .. }
                            ))
                    ),
                    "expected MissingOrMismatchedWitness, got: {err:?}"
                );
            }

            // (c) Corrupted committed blob bytes!
            {
                let (tmp, _decision_id, blob_sha, _gen) = build_committed_store("corrupt-blob");
                let blob_path = tmp.path().join("blobs").join(format!("{blob_sha}.blob"));
                fs::write(&blob_path, b"tampered-bytes").expect("tamper blob");
                let err = PublisherStore::open(tmp.path()).expect_err("must detect corrupted blob");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::DeliveryIntentMissingOrCorruptedBlob { .. }
                            ))
                    ),
                    "expected DeliveryIntentMissingOrCorruptedBlob, got: {err:?}"
                );
            }

            // (d) Raw trailing bytes on HEAD envelope!
            {
                let (tmp, _decision_id, _blob_sha, _gen) =
                    build_committed_store("corrupt-trailing");
                let head_path = tmp.path().join("HEAD");
                let mut bytes = fs::read(&head_path).expect("read HEAD");
                bytes.extend_from_slice(b"TRAILING");
                fs::write(&head_path, bytes).expect("write tampered HEAD");
                let err = PublisherStore::open(tmp.path()).expect_err("must detect trailing bytes");
                assert!(
                    matches!(err, StoreError::CorruptedRecord { .. }),
                    "expected CorruptedRecord, got: {err:?}"
                );
            }

            // (e) Tampered sealed transaction journal breaks chain verification!
            {
                let (tmp, _decision_id, _blob_sha, _gen) = build_committed_store("corrupt-tx");
                let tx_path = tmp.path().join("tx").join(format!("gen-{:020}.tx", 0u64));
                fs::write(&tx_path, b"corrupted-tx-record").expect("corrupt tx");
                let err =
                    PublisherStore::open(tmp.path()).expect_err("must detect broken tx chain");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::TransactionChainBroken { generation: 0, .. }
                            ))
                    ),
                    "expected TransactionChainBroken, got: {err:?}"
                );
            }

            // (f) Insecure permissions on restricted store root (Unix)!
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let (tmp, _decision_id, _blob_sha, _gen) = build_committed_store("corrupt-perms");
                fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))
                    .expect("loosen perms");
                let err =
                    PublisherStore::open(tmp.path()).expect_err("must reject 0o755 store dir");
                assert!(
                    matches!(err, StoreError::InsecurePermissions { .. }),
                    "expected InsecurePermissions refusal, got: {err:?}"
                );
            }
        }

        #[test]
        fn review_decisions_with_carrier_and_html_size_limits_survive_reopen_and_integrity_check() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f1-limit-kinds");

            let policy = build_policy(
                &pair,
                "policy.u09.f1",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.f1",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init");
            store.enable_publication().expect("enable");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.f1")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "f1.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );

            let limit_kinds = [
                "html_document_bytes",
                "carrier_bytes",
                "entries",
                "entry_bytes",
                "manifest_bytes",
                "parent_depth",
                "path_bytes",
                "total_bytes",
                "decoded_payload_bytes",
                "html_tag_attributes",
                "html_tag_bytes",
            ];

            for (idx, kind) in limit_kinds.iter().enumerate() {
                let blocked = StagingOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    deny_reasons: Vec::new(),
                    review_reasons: vec![StagingBlockReason::DecodedSizeLimitExceeded {
                        limit_kind: kind,
                        limit: 1024,
                        actual: 2048,
                    }],
                };
                let input = CommitCandidateInput {
                    request_id: format!("req.f1.{idx}"),
                    package_id: None,
                    artifact_name: format!("f1-{idx}.ken"),
                    auth_request: &auth_req,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &empty_labels,
                    coverage: coverage_established(),
                    source_cut_digests: BTreeSet::from([fx.worked_trace.cut_digest.clone()]),
                    parent_artifact_digest: None,
                    scenario_digest: None,
                    overlay_digest: None,
                    branch_receipt_digest: None,
                    staged_projection: None,
                    history_request: &history_req,
                    staged_candidate: StagedCandidateInput::Blocked(&blocked),
                    restricted_composition: Some(&restricted),
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                };
                let out = store
                    .evaluate_and_commit(&input)
                    .expect("commit review decision");
                assert!(matches!(
                    out,
                    CommitOutcome::CommittedRefusal { ref decision, .. }
                        if decision.verdict() == ReleaseVerdict::Review
                ));
            }

            let reopened =
                PublisherStore::open(tmp.path()).expect("reopen store with limit_kind reviews");
            let report = reopened
                .verify_integrity()
                .expect("verify_integrity after limit_kind reviews");
            assert_eq!(report.verified_decision_count, limit_kinds.len());
            assert_eq!(report.verified_exposure_count, 0);
            assert_eq!(report.verified_delivery_intent_count, 0);
        }

        #[test]
        fn commit_preflight_rejects_swapped_candidate_or_cross_store_preflight() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp_a = TempStoreDir::new("f2-store-a");
            let tmp_b = TempStoreDir::new("f2-store-b");

            let policy = build_policy(
                &pair,
                "policy.u09.f2",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a", "aud.partner-b", "aud.partner-c"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store_a = PublisherStore::initialize(
                tmp_a.path(),
                StoreInitConfig::new(
                    "store.u09.f2.a",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index.clone(),
                ),
            )
            .expect("init store A");
            store_a.enable_publication().expect("enable store A");

            let store_b = PublisherStore::initialize(
                tmp_b.path(),
                StoreInitConfig::new(
                    "store.u09.f2.b",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store B");
            store_b.enable_publication().expect("enable store B");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.f2")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate(&pair, &policy, &auth_req, &queries[0], "f2-a");
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let restricted_b = build_restricted_input(
                &fx.worked_trace,
                "B",
                BranchValueBasis::FrozenContributions,
            );

            let input_a = build_commit_input(
                "req.f2.a",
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
            let snap_a = store_a.read_snapshot().expect("snap A");
            let preflight_a = store_a
                .preflight_evaluate(&snap_a, &input_a)
                .expect("preflight A");
            assert_eq!(preflight_a.outcome().verdict(), ReleaseVerdict::Allow);

            // (a) Swapped restricted_composition must fail closed.
            let input_swapped_restricted = build_commit_input(
                "req.f2.a",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&restricted_b),
                &fx.worked_trace.cut_digest,
            );
            let swapped_comp_res = store_a.commit_preflight(
                &preflight_a,
                &input_swapped_restricted,
                CommitConflictPolicy::Reevaluate { max_attempts: 2 },
            );
            assert!(
                matches!(
                    swapped_comp_res,
                    Err(StoreError::PreflightBindingMismatch { .. })
                ),
                "swapped restricted_composition must fail closed with PreflightBindingMismatch, got: {swapped_comp_res:?}"
            );

            // (b) Swapped request_id must fail closed.
            let input_swapped_req = build_commit_input(
                "req.f2.other",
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
            let swapped_req_res = store_a.commit_preflight(
                &preflight_a,
                &input_swapped_req,
                CommitConflictPolicy::FailOnConflict,
            );
            assert!(
                matches!(
                    swapped_req_res,
                    Err(StoreError::PreflightBindingMismatch { .. })
                ),
                "swapped request_id must fail closed with PreflightBindingMismatch, got: {swapped_req_res:?}"
            );

            // (c) Cross-store preflight from store A submitted to store B must fail closed.
            let cross_store_res = store_b.commit_preflight(
                &preflight_a,
                &input_a,
                CommitConflictPolicy::Reevaluate { max_attempts: 2 },
            );
            assert!(
                matches!(
                    cross_store_res,
                    Err(StoreError::PreflightBindingMismatch { .. })
                ),
                "cross-store preflight must fail closed with PreflightBindingMismatch, got: {cross_store_res:?}"
            );
            assert_eq!(
                store_b.read_snapshot().expect("snap B").generation(),
                1,
                "store B must not mutate on rejected cross-store preflight"
            );
        }

        #[test]
        fn retrying_committed_request_id_with_changed_policy_revision_or_mode_fails_closed() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f3-retry-subject");

            let policy_v1 = build_policy(
                &pair,
                "policy.u09.f3",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let policy_v2 = build_policy(
                &pair,
                "policy.u09.f3",
                2,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let policy_other = build_policy(
                &pair,
                "policy.u09.f3.other",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.f3",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy_v1.clone(), policy_v2, policy_other],
                    index,
                ),
            )
            .expect("init");
            store.enable_publication().expect("enable");

            let auth_v1 = build_auth_request(
                &pair,
                &policy_v1,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.f3")];
            let staged_v1 = stage_candidate(&pair, &policy_v1, &auth_v1, &queries[0], "f3-a");
            let history_req = HistoryQueryRequest::from_policy(
                &policy_v1,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let empty_labels = BTreeMap::new();
            let input_v1 = build_commit_input(
                "req.f3.idem",
                "a.ken",
                &auth_v1,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_v1,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            assert!(matches!(
                store.evaluate_and_commit(&input_v1).expect("commit v1"),
                CommitOutcome::CommittedAllow { .. }
            ));

            // (a) Different policy_id with identical staged bytes -> RequestIdSubjectConflict
            let mut auth_other_policy = auth_v1.clone();
            auth_other_policy.policy_id = "policy.u09.f3.other".to_owned();
            let input_other_policy = build_commit_input(
                "req.f3.idem",
                "a.ken",
                &auth_other_policy,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_v1,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            assert!(
                matches!(
                    store.evaluate_and_commit(&input_other_policy),
                    Err(StoreError::RequestIdSubjectConflict { .. })
                ),
                "retrying committed request_id with different policy_id must fail closed"
            );

            // (b) Different policy_revision with identical staged bytes -> RequestIdSubjectConflict
            let mut auth_v2 = auth_v1.clone();
            auth_v2.policy_revision = 2;
            let input_v2 = build_commit_input(
                "req.f3.idem",
                "a.ken",
                &auth_v2,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_v1,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            assert!(
                matches!(
                    store.evaluate_and_commit(&input_v2),
                    Err(StoreError::RequestIdSubjectConflict { .. })
                ),
                "retrying committed request_id with different policy_revision must fail closed"
            );

            // (c) Different release_mode with identical staged bytes -> RequestIdSubjectConflict
            let mut auth_full = auth_v1.clone();
            auth_full.mode = ReleaseMode::FullDisclosure;
            let input_full = build_commit_input(
                "req.f3.idem",
                "a.ken",
                &auth_full,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_v1,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            assert!(
                matches!(
                    store.evaluate_and_commit(&input_full),
                    Err(StoreError::RequestIdSubjectConflict { .. })
                ),
                "retrying committed request_id with different release_mode must fail closed"
            );
        }

        #[cfg(unix)]
        #[test]
        fn symlink_and_loose_state_file_permissions_and_symlink_lock_fail_closed() {
            use std::os::unix::fs::{PermissionsExt, symlink};
            use std::time::Instant;

            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                "policy.u09.f4",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);

            // (a) Loosened 0o644 permission on state/gen-*.state must fail closed.
            {
                let tmp = TempStoreDir::new("f4-state-perms");
                let store = PublisherStore::initialize(
                    tmp.path(),
                    StoreInitConfig::new(
                        "store.u09.f4.perms",
                        BTreeSet::from([ISSUER_ID.to_owned()]),
                        vec![policy.clone()],
                        index.clone(),
                    ),
                )
                .expect("init");
                let state_path = tmp
                    .path()
                    .join("state")
                    .join(format!("gen-{:020}.state", 0u64));
                fs::set_permissions(&state_path, fs::Permissions::from_mode(0o644))
                    .expect("loosen state perms");

                let open_err = PublisherStore::open(tmp.path())
                    .expect_err("open must reject 0o644 state file");
                assert!(
                    matches!(open_err, StoreError::InsecurePermissions { .. }),
                    "expected InsecurePermissions on state file, got: {open_err:?}"
                );
                let snap_err = store
                    .read_snapshot()
                    .expect_err("read_snapshot must reject 0o644 state file");
                assert!(
                    matches!(snap_err, StoreError::InsecurePermissions { .. }),
                    "expected InsecurePermissions on read_snapshot, got: {snap_err:?}"
                );
            }

            // (b) Symlink inside store (state file replaced by symlink) must fail closed.
            {
                let tmp = TempStoreDir::new("f4-symlink-state");
                let outside = TempStoreDir::new("f4-symlink-outside");
                fs::create_dir_all(outside.path()).expect("create outside dir");
                let _store = PublisherStore::initialize(
                    tmp.path(),
                    StoreInitConfig::new(
                        "store.u09.f4.symlink",
                        BTreeSet::from([ISSUER_ID.to_owned()]),
                        vec![policy.clone()],
                        index.clone(),
                    ),
                )
                .expect("init");
                let state_path = tmp
                    .path()
                    .join("state")
                    .join(format!("gen-{:020}.state", 0u64));
                let target_path = outside.path().join("copied.state");
                fs::copy(&state_path, &target_path).expect("copy state");
                fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600))
                    .expect("chmod target 0o600");
                fs::remove_file(&state_path).expect("remove original state");
                symlink(&target_path, &state_path).expect("create symlink");

                let open_err = PublisherStore::open(tmp.path())
                    .expect_err("open must reject symlinked state file");
                assert!(
                    matches!(open_err, StoreError::DisallowedFileType { .. }),
                    "symlinked state file must fail closed with DisallowedFileType, got: {open_err:?}"
                );
            }

            // (c) Symlinked store.lock must fail closed immediately without spinning to timeout.
            {
                let tmp = TempStoreDir::new("f4-symlink-lock");
                let outside = TempStoreDir::new("f4-symlink-lock-target");
                fs::create_dir_all(outside.path()).expect("create outside");
                let target_lock = outside.path().join("real.lock");
                fs::write(&target_lock, b"pid=99999\n").expect("write target lock");

                let mut cfg = StoreInitConfig::new(
                    "store.u09.f4.lock",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy],
                    index,
                );
                cfg.limits = StoreLimits {
                    max_lock_wait_attempts: 200,
                    lock_retry_delay_ms: 25,
                    ..StoreLimits::default()
                };
                let store = PublisherStore::initialize(tmp.path(), cfg).expect("init");
                symlink(&target_lock, tmp.path().join("store.lock")).expect("symlink store.lock");

                let started = Instant::now();
                let err = store
                    .enable_publication()
                    .expect_err("symlinked store.lock must fail closed immediately");
                let elapsed = started.elapsed();
                assert!(
                    matches!(err, StoreError::DisallowedFileType { .. }),
                    "symlinked store.lock must fail immediately with DisallowedFileType, got: {err:?}"
                );
                assert!(
                    elapsed.as_millis() < 1_000,
                    "symlinked store.lock must not spin; took {elapsed:?}"
                );

                // break_stale_lock must also refuse symlinked store.lock, and only remove a real stale file.
                assert!(
                    matches!(
                        PublisherStore::break_stale_lock(tmp.path()),
                        Err(StoreError::DisallowedFileType { .. })
                    ),
                    "break_stale_lock must refuse symlinked store.lock"
                );
                fs::remove_file(tmp.path().join("store.lock")).expect("remove symlink");
                fs::write(tmp.path().join("store.lock"), b"pid=99999\n")
                    .expect("write simulated SIGKILL stale lock");
                assert!(
                    PublisherStore::break_stale_lock(tmp.path()).expect("break regular stale lock")
                );
                assert!(!PublisherStore::break_stale_lock(tmp.path()).expect("no lock remaining"));
                store
                    .enable_publication()
                    .expect("enable succeeds after operator broke stale lock");
            }
        }

        #[test]
        fn read_snapshot_and_admin_transactions_fail_closed_on_corrupted_store() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f5-corrupt-ops");

            let policy = build_policy(
                &pair,
                "policy.u09.f5",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a", "aud.partner-b", "aud.partner-c"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.f5",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init");
            store.enable_publication().expect("enable");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.f5")];
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "f5-a");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let empty_labels = BTreeMap::new();
            let input = build_commit_input(
                "req.f5.1",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let CommitOutcome::CommittedAllow {
                delivery_intent, ..
            } = store.evaluate_and_commit(&input).expect("commit")
            else {
                panic!("expected CommittedAllow");
            };

            // Corrupt the committed blob while keeping the live PublisherStore handle.
            let blob_path = tmp
                .path()
                .join("blobs")
                .join(format!("{}.blob", delivery_intent.final_byte_digest()));
            fs::write(&blob_path, b"corrupted-blob-bytes").expect("corrupt blob");

            assert!(
                matches!(
                    store.read_snapshot(),
                    Err(StoreError::IntegrityCheckFailed { .. })
                ),
                "read_snapshot must fail closed on corrupted blob"
            );
            assert!(
                matches!(
                    store.disable_publication(),
                    Err(StoreError::IntegrityCheckFailed { .. })
                ),
                "disable_publication must fail closed on corrupted blob"
            );
            assert!(
                matches!(
                    store.transition_delivery_intent(
                        delivery_intent.intent_id(),
                        DeliveryIntentState::InProgress {
                            attempt_count: 1,
                            bytes_written: 0,
                        },
                    ),
                    Err(StoreError::IntegrityCheckFailed { .. })
                ),
                "transition_delivery_intent must fail closed on corrupted blob"
            );
        }

        #[test]
        fn restricted_commit_does_not_write_to_unrelated_mounted_domain() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f6-unrelated-domain");

            let policy = build_policy(
                &pair,
                "policy.u09.f6",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a", "aud.partner-b", "aud.partner-c"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.f6",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init");
            store
                .ensure_domain_partition("comp.unassigned-future")
                .expect("mount unrelated partition");
            store.enable_publication().expect("enable");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.f6")];
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "f6-a");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let empty_labels = BTreeMap::new();
            let input = build_commit_input(
                "req.f6.1",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let CommitOutcome::CommittedAllow {
                updated_domain_heads,
                delivery_intent,
                ..
            } = store.evaluate_and_commit(&input).expect("commit")
            else {
                panic!("expected CommittedAllow");
            };

            assert!(
                !updated_domain_heads.contains_key("comp.unassigned-future"),
                "unrelated mounted domain must NOT be advanced by restricted release"
            );
            assert!(
                !delivery_intent
                    .applicable_domains()
                    .contains("comp.unassigned-future"),
                "unrelated mounted domain must NOT appear in delivery_intent.applicable_domains"
            );
            let snap = store.read_snapshot().expect("snapshot");
            assert_eq!(
                snap.domain_heads()["comp.unassigned-future"].head_sequence,
                0,
                "unrelated mounted domain must remain at genesis sequence 0"
            );
            assert_eq!(
                snap.domain_heads()[&fx.domains.partner_a_domain].head_sequence,
                1
            );
            assert_eq!(
                snap.domain_heads()[&fx.domains.partner_b_domain].head_sequence,
                1
            );
            assert_eq!(
                snap.domain_heads()[&fx.domains.partner_c_domain].head_sequence,
                1
            );
        }

        #[test]
        fn reevaluate_max_attempts_counts_total_attempts_including_preflight() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("f6-max-attempts");

            let policy = build_policy(
                &pair,
                "policy.u09.attempts",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a", "aud.partner-b", "aud.partner-c"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.attempts",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init");
            store.enable_publication().expect("enable");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.attempts")];
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "attempts-a");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let empty_labels = BTreeMap::new();
            let input = build_commit_input(
                "req.attempts.1",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );

            let snap = store.read_snapshot().expect("snap");
            let preflight = store
                .preflight_evaluate(&snap, &input)
                .expect("preflight at gen 1");
            assert_eq!(preflight.outcome().verdict(), ReleaseVerdict::Allow);

            // Bump policy generation to make preflight stale.
            store
                .add_trusted_issuer("ken.policy-owner.extra/v1")
                .expect("bump policy gen");

            // max_attempts: 1 means 1 total attempt (0 retries beyond preflight) -> Conflict.
            let one_attempt = store
                .commit_preflight(
                    &preflight,
                    &input,
                    CommitConflictPolicy::Reevaluate { max_attempts: 1 },
                )
                .expect("commit with max_attempts 1");
            assert!(
                matches!(
                    one_attempt,
                    CommitOutcome::Conflict { ref trace, .. } if trace.attempts == 1
                ),
                "max_attempts: 1 must return Conflict without retrying, got: {one_attempt:?}"
            );

            // max_attempts: 2 allows 1 live retry (2 total attempts) -> commits cleanly.
            let two_attempts = store
                .commit_preflight(
                    &preflight,
                    &input,
                    CommitConflictPolicy::Reevaluate { max_attempts: 2 },
                )
                .expect("commit with max_attempts 2");
            assert!(
                matches!(
                    two_attempts,
                    CommitOutcome::CommittedAllow { ref trace, .. } if trace.attempts == 2
                ),
                "max_attempts: 2 must re-evaluate on attempt 2 and commit, got: {two_attempts:?}"
            );
        }

        #[test]
        fn unrelated_to_measure_witness_scope_fields_round_trip_and_bind_preflight_and_composition()
        {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let unit_spec = ProtectionUnitSpec::new(
                fx.worked_trace.unit_domain.clone(),
                fx.worked_trace.unit_key_fields.clone(),
            )
            .expect("unit spec");
            let alt_unit_spec = ProtectionUnitSpec::new(
                fx.worked_trace.unit_domain.clone(),
                vec!["alt_employee_id".to_owned()],
            )
            .expect("alt unit spec");

            let matching_witness = PriorExposureModeling::UnrelatedToMeasure {
                attestation_id: "att.u09.unrelated.matching".to_owned(),
                attested_by: ISSUER_ID.to_owned(),
                measure_name: fx.worked_trace.measure_name.clone(),
                unit_spec: unit_spec.clone(),
                time_basis: fx.worked_trace.time_basis.clone(),
                cut_digest: fx.worked_trace.cut_digest.clone(),
            };

            let tmp = TempStoreDir::new("u09-unrelated-scope-roundtrip");
            let policy = build_policy(
                &pair,
                "policy.u09.unrelated",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a", "aud.partner-b", "aud.partner-c"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.unrelated.match",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index.clone(),
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let pub_auth = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::PublicMaterial,
                "dest.public-cdn",
            );
            let pub_queries = [public_projection_query("ds.unrelated.pub")];
            let pub_staged =
                stage_candidate(&pair, &policy, &pub_auth, &pub_queries[0], "unrelated-pub");
            let pub_hist = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "pub-unrelated.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let empty_labels = BTreeMap::new();
            let mut pub_input = build_commit_input(
                "req.u09.unrelated.pub",
                "pub-unrelated.ken",
                &pub_auth,
                &pair,
                &pub_queries,
                &empty_labels,
                &pub_hist,
                &pub_staged,
                None,
                &fx.worked_trace.cut_digest,
            );
            pub_input.non_restricted_witness = Some(matching_witness.clone());

            let snap = store.read_snapshot().expect("snapshot before preflight");
            let preflight = store
                .preflight_evaluate(&snap, &pub_input)
                .expect("preflight public release with UnrelatedToMeasure witness");
            assert_eq!(preflight.outcome().verdict(), ReleaseVerdict::Allow);

            // Mutating any of the 4 scope fields must invalidate the preflight binding digest.
            let mutated_witnesses = [
                (
                    "measure_name",
                    PriorExposureModeling::UnrelatedToMeasure {
                        attestation_id: "att.u09.unrelated.matching".to_owned(),
                        attested_by: ISSUER_ID.to_owned(),
                        measure_name: "other_measure_minor_units".to_owned(),
                        unit_spec: unit_spec.clone(),
                        time_basis: fx.worked_trace.time_basis.clone(),
                        cut_digest: fx.worked_trace.cut_digest.clone(),
                    },
                ),
                (
                    "unit_spec",
                    PriorExposureModeling::UnrelatedToMeasure {
                        attestation_id: "att.u09.unrelated.matching".to_owned(),
                        attested_by: ISSUER_ID.to_owned(),
                        measure_name: fx.worked_trace.measure_name.clone(),
                        unit_spec: alt_unit_spec,
                        time_basis: fx.worked_trace.time_basis.clone(),
                        cut_digest: fx.worked_trace.cut_digest.clone(),
                    },
                ),
                (
                    "time_basis",
                    PriorExposureModeling::UnrelatedToMeasure {
                        attestation_id: "att.u09.unrelated.matching".to_owned(),
                        attested_by: ISSUER_ID.to_owned(),
                        measure_name: fx.worked_trace.measure_name.clone(),
                        unit_spec: unit_spec.clone(),
                        time_basis: "INGEST_TIME".to_owned(),
                        cut_digest: fx.worked_trace.cut_digest.clone(),
                    },
                ),
                (
                    "cut_digest",
                    PriorExposureModeling::UnrelatedToMeasure {
                        attestation_id: "att.u09.unrelated.matching".to_owned(),
                        attested_by: ISSUER_ID.to_owned(),
                        measure_name: fx.worked_trace.measure_name.clone(),
                        unit_spec: unit_spec.clone(),
                        time_basis: fx.worked_trace.time_basis.clone(),
                        cut_digest: "9".repeat(64),
                    },
                ),
            ];
            for (field, mutated_witness) in mutated_witnesses {
                let mut mutated_input = build_commit_input(
                    "req.u09.unrelated.pub",
                    "pub-unrelated.ken",
                    &pub_auth,
                    &pair,
                    &pub_queries,
                    &empty_labels,
                    &pub_hist,
                    &pub_staged,
                    None,
                    &fx.worked_trace.cut_digest,
                );
                mutated_input.non_restricted_witness = Some(mutated_witness);
                let res = store.commit_preflight(
                    &preflight,
                    &mutated_input,
                    CommitConflictPolicy::FailOnConflict,
                );
                assert!(
                    matches!(res, Err(StoreError::PreflightBindingMismatch { .. })),
                    "mutating UnrelatedToMeasure.{field} must fail closed with PreflightBindingMismatch, got: {res:?}"
                );
            }

            let commit_pub = store
                .commit_preflight(&preflight, &pub_input, CommitConflictPolicy::FailOnConflict)
                .expect("commit matching UnrelatedToMeasure public release");
            assert!(
                matches!(commit_pub, CommitOutcome::CommittedAllow { .. }),
                "expected CommittedAllow for public release, got: {commit_pub:?}"
            );

            // Reopen from disk and confirm all 4 scope fields round-tripped with intact digest.
            let reopened = PublisherStore::open(tmp.path()).expect("reopen store");
            let report = reopened.verify_integrity().expect("verify integrity");
            assert_eq!(report.verified_decision_count, 1);
            assert!(report.verified_exposure_count >= 1);
            let reopened_snap = reopened.read_snapshot().expect("reopened snapshot");
            assert_eq!(
                reopened_snap.witness_store().witnesses().len(),
                report.verified_exposure_count,
                "expected one persisted witness per committed exposure"
            );
            assert!(
                !reopened_snap.witness_store().witnesses().is_empty(),
                "expected non-zero persisted witnesses"
            );
            for persisted in reopened_snap.witness_store().witnesses().values() {
                assert_eq!(
                    persisted.modeling(),
                    &matching_witness,
                    "UnrelatedToMeasure must round-trip all 4 scope fields identically across reopen"
                );
            }

            // Subsequent RestrictedAggregate release matching those 4 scope fields must Allow.
            let rest_auth = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let rest_queries = [public_projection_query("ds.unrelated.rest")];
            let rest_hist = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "rest-after-unrelated.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let rest_staged = stage_candidate_for_store(
                &reopened,
                &pair,
                &policy,
                &rest_auth,
                &rest_hist,
                &rest_queries[0],
                "rest-after-unrelated",
            );
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let rest_input = build_commit_input(
                "req.u09.unrelated.rest",
                "rest-after-unrelated.ken",
                &rest_auth,
                &pair,
                &rest_queries,
                &empty_labels,
                &rest_hist,
                &rest_staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let rest_outcome = reopened
                .evaluate_and_commit(&rest_input)
                .expect("commit restricted release after matching UnrelatedToMeasure");
            assert!(
                matches!(rest_outcome, CommitOutcome::CommittedAllow { .. }),
                "expected CommittedAllow when persisted UnrelatedToMeasure scope matches, got: {rest_outcome:?}"
            );

            // Persisting a mismatched-scope UnrelatedToMeasure witness must survive reopen and
            // block the subsequent RestrictedAggregate release with Review (ExposureWitnessMismatch).
            let tmp_mismatch = TempStoreDir::new("u09-unrelated-scope-mismatch");
            let mismatch_store = PublisherStore::initialize(
                tmp_mismatch.path(),
                StoreInitConfig::new(
                    "store.u09.unrelated.mismatch",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init mismatch store");
            mismatch_store
                .enable_publication()
                .expect("enable mismatch store");

            let mismatched_witness = PriorExposureModeling::UnrelatedToMeasure {
                attestation_id: "att.u09.unrelated.mismatched".to_owned(),
                attested_by: ISSUER_ID.to_owned(),
                measure_name: "different_measure_minor_units".to_owned(),
                unit_spec,
                time_basis: fx.worked_trace.time_basis.clone(),
                cut_digest: fx.worked_trace.cut_digest.clone(),
            };
            let mut mismatch_pub_input = build_commit_input(
                "req.u09.unrelated.mismatch.pub",
                "pub-unrelated.ken",
                &pub_auth,
                &pair,
                &pub_queries,
                &empty_labels,
                &pub_hist,
                &pub_staged,
                None,
                &fx.worked_trace.cut_digest,
            );
            mismatch_pub_input.non_restricted_witness = Some(mismatched_witness);
            let commit_mismatch_pub = mismatch_store
                .evaluate_and_commit(&mismatch_pub_input)
                .expect("commit mismatched-scope public release");
            assert!(matches!(
                commit_mismatch_pub,
                CommitOutcome::CommittedAllow { .. }
            ));

            let reopened_mismatch =
                PublisherStore::open(tmp_mismatch.path()).expect("reopen mismatch store");
            let mismatch_report = reopened_mismatch
                .verify_integrity()
                .expect("verify integrity mismatch");
            assert_eq!(mismatch_report.verified_decision_count, 1);
            assert!(mismatch_report.verified_exposure_count >= 1);
            let rest_staged_mismatch = stage_candidate_for_store(
                &reopened_mismatch,
                &pair,
                &policy,
                &rest_auth,
                &rest_hist,
                &rest_queries[0],
                "rest-after-mismatched",
            );
            let rest_input_mismatch = build_commit_input(
                "req.u09.unrelated.mismatch.rest",
                "rest-after-unrelated.ken",
                &rest_auth,
                &pair,
                &rest_queries,
                &empty_labels,
                &rest_hist,
                &rest_staged_mismatch,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let blocked_outcome = reopened_mismatch
                .evaluate_and_commit(&rest_input_mismatch)
                .expect("evaluate restricted after mismatched UnrelatedToMeasure");
            let CommitOutcome::CommittedRefusal { decision, .. } = blocked_outcome else {
                panic!(
                    "expected CommittedRefusal when persisted UnrelatedToMeasure scope disagrees, got: {blocked_outcome:?}"
                );
            };
            assert_eq!(decision.verdict(), ReleaseVerdict::Review);
            assert!(
                decision
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::ExposureWitnessMismatch { .. })),
                "expected ExposureWitnessMismatch review reason, got: {:?}",
                decision.review_reasons()
            );
        }

        fn resign_store_state_and_head(
            root: &Path,
            generation: u64,
            mutator: impl FnOnce(&mut JsonValue),
        ) {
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

        fn recompute_stored_intent_digest(intent: &JsonValue) -> String {
            let immutable = json!({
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
            domain_digest_hex(DELIVERY_INTENT_DOMAIN, &immutable).expect("digest delivery intent")
        }

        fn commit_two_allowed_releases(
            label: &str,
        ) -> (
            TempStoreDir,
            Dc06AtomicCommitFixture,
            u64,
            String,
            String,
            String,
            String,
        ) {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new(label);
            let policy = build_policy(
                &pair,
                "policy.u09.s1f1",
                1,
                &fx.domains.partner_a_domain,
                &[
                    "aud.partner-a",
                    "aud.partner-b",
                    "aud.partner-c",
                    "aud.disjoint",
                ],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    format!("store.{label}"),
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.s1f1")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "s1f1.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let staged_a = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "s1f1-a",
            );
            let restricted_a = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input_a = build_commit_input(
                "req.s1f1.a",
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
                decision: dec_a,
                delivery_intent: intent_a,
                ..
            } = store.evaluate_and_commit(&input_a).expect("commit A")
            else {
                panic!("expected CommittedAllow for A");
            };

            let staged_b = stage_candidate_for_store(
                &store,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "s1f1-b",
            );
            let restricted_b = build_restricted_input(
                &fx.worked_trace,
                "B",
                BranchValueBasis::FrozenContributions,
            );
            let input_b = build_commit_input(
                "req.s1f1.b",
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
            let CommitOutcome::CommittedAllow {
                generation,
                decision: dec_b,
                delivery_intent: intent_b,
                ..
            } = store.evaluate_and_commit(&input_b).expect("commit B")
            else {
                panic!("expected CommittedAllow for B");
            };

            (
                tmp,
                fx,
                generation,
                dec_a.decision_digest().to_owned(),
                intent_a.intent_id().to_owned(),
                dec_b.decision_digest().to_owned(),
                intent_b.intent_id().to_owned(),
            )
        }

        #[test]
        fn integrity_rejects_swapped_delivery_intent_id_and_mismatched_exposure_ids() {
            // (a) Swapped deliveryIntentId between two Allow decisions must fail closed.
            {
                let (tmp, _fx, generation, dec_a, intent_a, dec_b, intent_b) =
                    commit_two_allowed_releases("s1f1-swap-intent");
                resign_store_state_and_head(tmp.path(), generation, |payload| {
                    payload["decisions"][&dec_a]["deliveryIntentId"] =
                        JsonValue::String(intent_b.clone());
                    payload["decisions"][&dec_b]["deliveryIntentId"] =
                        JsonValue::String(intent_a.clone());
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("swapped deliveryIntentId must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::AllowDecisionMissingDeliveryIntent { decision_id }
                                    if decision_id == &dec_a
                            ))
                            && violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::AllowDecisionMissingDeliveryIntent { decision_id }
                                    if decision_id == &dec_b
                            ))
                    ),
                    "expected AllowDecisionMissingDeliveryIntent for both swapped decisions, got: {err:?}"
                );
            }

            // (b) Decision entry carrying bogus or subset exposureIds must fail closed.
            {
                let (tmp, _fx, generation, dec_a, _intent_a, _dec_b, _intent_b) =
                    commit_two_allowed_releases("s1f1-bogus-dec-exps");
                resign_store_state_and_head(tmp.path(), generation, |payload| {
                    payload["decisions"][&dec_a]["exposureIds"] = json!(["exp.bogus.forged"]);
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("bogus decision exposureIds must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::AllowDecisionMissingExposure { decision_id }
                                    if decision_id == &dec_a
                            ))
                    ),
                    "expected AllowDecisionMissingExposure for bogus exposureIds, got: {err:?}"
                );
            }
            {
                let (tmp, _fx, generation, dec_a, _intent_a, _dec_b, _intent_b) =
                    commit_two_allowed_releases("s1f1-subset-dec-exps");
                resign_store_state_and_head(tmp.path(), generation, |payload| {
                    let arr = payload["decisions"][&dec_a]["exposureIds"]
                        .as_array_mut()
                        .expect("exposureIds array");
                    assert!(arr.len() >= 2, "need multi-domain exposures to test subset");
                    arr.pop();
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("subset decision exposureIds must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::AllowDecisionMissingExposure { decision_id }
                                    if decision_id == &dec_a
                            ))
                    ),
                    "expected AllowDecisionMissingExposure for subset exposureIds, got: {err:?}"
                );
            }

            // (c) Delivery intent carrying a strict subset of its decision's ledger exposures must fail closed.
            {
                let (tmp, _fx, generation, _dec_a, intent_a, _dec_b, _intent_b) =
                    commit_two_allowed_releases("s1f1-subset-intent-exps");
                let mut dropped_exp_id = String::new();
                resign_store_state_and_head(tmp.path(), generation, |payload| {
                    let intent = &mut payload["deliveryIntents"][&intent_a];
                    let arr = intent["exposureIds"]
                        .as_array_mut()
                        .expect("exposureIds array");
                    assert!(arr.len() >= 2, "need multi-domain exposures to test subset");
                    dropped_exp_id = arr
                        .pop()
                        .expect("pop exposure id")
                        .as_str()
                        .expect("string")
                        .to_owned();
                    let new_digest = recompute_stored_intent_digest(intent);
                    intent["intentDigest"] = JsonValue::String(new_digest);
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("subset delivery intent exposureIds must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::DeliveryIntentMissingExposure {
                                    intent_id,
                                    exposure_id,
                                } if intent_id == &intent_a && exposure_id == &dropped_exp_id
                            ))
                    ),
                    "expected DeliveryIntentMissingExposure for dropped exposure {dropped_exp_id}, got: {err:?}"
                );
            }
        }

        #[test]
        fn integrity_rejects_dropped_or_field_altered_request_bindings() {
            // (a) Dropping a committed Allow decision's request_bindings entry must fail closed.
            {
                let (tmp, _fx, generation, _dec_a, _intent_a, _dec_b, _intent_b) =
                    commit_two_allowed_releases("s1f1-drop-rb");
                resign_store_state_and_head(tmp.path(), generation, |payload| {
                    payload["requestBindings"]
                        .as_object_mut()
                        .expect("requestBindings map")
                        .remove("req.s1f1.a");
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("dropped request_binding must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::RequestBindingInconsistent { request_id, .. }
                                    if request_id == "req.s1f1.a"
                            ))
                    ),
                    "expected RequestBindingInconsistent for dropped binding, got: {err:?}"
                );
            }

            // (b) Altering any single bound field of CommittedRequestBinding must fail closed.
            let field_mutations: [(&str, JsonValue); 11] = [
                ("principal", json!("analyst.tampered")),
                ("purpose", json!("purpose.tampered")),
                ("policyId", json!("policy.tampered")),
                ("policyRevision", json!(999)),
                ("policyDigest", json!("0".repeat(64))),
                ("stagedCandidateDigest", json!("1".repeat(64))),
                ("finalByteLen", json!(1)),
                ("finalByteDigest", json!("2".repeat(64))),
                ("destination", json!("dest.tampered")),
                ("audience", json!("aud.tampered")),
                ("exposureIds", json!(["exp.tampered"])),
            ];

            for (field, tampered_value) in field_mutations {
                let (tmp, _fx, generation, _dec_a, _intent_a, _dec_b, _intent_b) =
                    commit_two_allowed_releases(&format!("s1f1-rb-{field}"));
                resign_store_state_and_head(tmp.path(), generation, |payload| {
                    payload["requestBindings"]["req.s1f1.a"][field] = tampered_value;
                });
                let err = PublisherStore::open(tmp.path()).expect_err(&format!(
                    "tampered request_binding.{field} must fail integrity check"
                ));
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::RequestBindingInconsistent { request_id, .. }
                                    if request_id == "req.s1f1.a"
                            ))
                    ),
                    "expected RequestBindingInconsistent for tampered field {field}, got: {err:?}"
                );
            }
        }

        #[test]
        fn integrity_rejects_deleted_watermarked_or_expected_ledger_partition() {
            // (a) Deleting an untouched expected domain partition (seq 0, no exposures) must fail closed.
            {
                let (tmp, fx, generation, _dec_a, _intent_a, _dec_b, _intent_b) =
                    commit_two_allowed_releases("s1f1-del-expected-part");
                let target_domain = fx.domains.disjoint_domain.clone();
                resign_store_state_and_head(tmp.path(), generation, |payload| {
                    payload["ledger"]["partitions"]
                        .as_object_mut()
                        .expect("partitions map")
                        .remove(&target_domain);
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("deleted expected ledger partition must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::PartitionChainCorrupted { domain_id, .. }
                                    if domain_id == &target_domain
                            ))
                    ),
                    "expected PartitionChainCorrupted for missing expected domain {target_domain}, got: {err:?}"
                );
            }

            // (b) Deleting a watermarked ledger partition (min_expected_sequence > 0) must emit
            //     PartitionWatermarkViolated (observed_sequence: 0) and PartitionChainCorrupted.
            {
                let (tmp, fx, generation, _dec_a, _intent_a, _dec_b, _intent_b) =
                    commit_two_allowed_releases("s1f1-del-watermarked-part");
                let target_domain = fx.domains.disjoint_domain.clone();
                resign_store_state_and_head(tmp.path(), generation, |payload| {
                    payload["ledger"]["partitions"]
                        .as_object_mut()
                        .expect("partitions map")
                        .remove(&target_domain);
                    payload["ledger"]["watermarks"]
                        .as_object_mut()
                        .expect("watermarks map")
                        .insert(
                            target_domain.clone(),
                            json!({
                                "domainId": target_domain,
                                "minExpectedSequence": 3,
                            }),
                        );
                });
                let err = PublisherStore::open(tmp.path())
                    .expect_err("deleted watermarked ledger partition must fail integrity check");
                assert!(
                    matches!(
                        err,
                        StoreError::IntegrityCheckFailed { ref violations }
                            if violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::PartitionWatermarkViolated {
                                    domain_id,
                                    expected_min_sequence: 3,
                                    observed_sequence: 0,
                                } if domain_id == &target_domain
                            ))
                            && violations.iter().any(|v| matches!(
                                v,
                                IntegrityViolation::PartitionChainCorrupted { domain_id, .. }
                                    if domain_id == &target_domain
                            ))
                    ),
                    "expected PartitionWatermarkViolated + PartitionChainCorrupted for missing watermarked domain {target_domain}, got: {err:?}"
                );
            }
        }

        #[test]
        fn open_fails_closed_on_stored_witness_cell_below_min_distinct_units_with_matching_digest()
        {
            let (tmp, fx, generation, _dec_a, _intent_a, _dec_b, _intent_b) =
                commit_two_allowed_releases("s1f2-undersized-witness-cell");

            // Tamper the first stored RestrictedCells witness cell to have only 1 unit (< min_distinct_units 5),
            // recomputing its exact mapDigest, witnessDigest, exposure witnessDigest, partition head chain,
            // state envelopeDigest, and HEAD so the ONLY invariant violated is k-distinct-units.
            resign_store_state_and_head(tmp.path(), generation, |payload| {
                let target_domain = fx.domains.partner_a_domain.clone();
                let exp_id =
                    payload["ledger"]["partitions"][&target_domain]["exposures"][0]["exposureId"]
                        .as_str()
                        .expect("exposureId")
                        .to_owned();

                let witness = &mut payload["witnesses"][&exp_id];
                let witness_id = witness["witnessId"].as_str().expect("witnessId").to_owned();
                let cell = &mut witness["modeling"]["cells"][0];
                let sole = {
                    let contribs = cell["contributions"]
                        .as_array_mut()
                        .expect("contributions array");
                    contribs.truncate(1);
                    contribs[0].clone()
                };
                let amt_str = sole["amountMinorUnits"]
                    .as_str()
                    .expect("amountMinorUnits")
                    .to_owned();
                let amt_exact = ExactInt::parse(&amt_str).expect("exact amt");
                let min_exact =
                    ExactInt::parse(cell["minMinorUnits"].as_str().expect("min")).expect("min");
                let max_exact =
                    ExactInt::parse(cell["maxMinorUnits"].as_str().expect("max")).expect("max");
                let sole_comp_val = sole["unit"]["components"][0]["value"]
                    .as_str()
                    .expect("unit string value");
                let map_payload = json!({
                    "format": CONTRIBUTION_MAP_DOMAIN,
                    "cellId": cell["cellId"],
                    "cutDigest": cell["cutDigest"],
                    "measureName": cell["measureName"],
                    "timeBasis": cell["timeBasis"],
                    "unitSpec": {
                        "domain": cell["unitSpec"]["domain"],
                        "keyFields": cell["unitSpec"]["keyFields"],
                    },
                    "minDistinctUnits": cell["minDistinctUnits"],
                    "bounds": {
                        "minMinorUnits": encode_exact_int(&min_exact),
                        "maxMinorUnits": encode_exact_int(&max_exact),
                    },
                    "cellTotal": encode_exact_int(&amt_exact),
                    "entries": [
                        {
                            "domain": sole["unit"]["domain"],
                            "components": [
                                { "kind": "string", "value": sole_comp_val }
                            ],
                            "contribution": encode_exact_int(&amt_exact),
                        }
                    ],
                });
                let new_map_digest = domain_digest_hex(CONTRIBUTION_MAP_DOMAIN, &map_payload)
                    .expect("recompute mapDigest");
                cell["mapDigest"] = JsonValue::String(new_map_digest.clone());
                let cell_id = cell["cellId"].as_str().expect("cellId").to_owned();

                let witness_payload = json!({
                    "exposureId": exp_id,
                    "modeling": {
                        "kind": "restricted_cells",
                        "cellMapDigests": { cell_id: new_map_digest },
                        "knownUnits": [],
                    },
                    "version": EXPOSURE_WITNESS_DOMAIN,
                    "witnessId": witness_id,
                });
                let new_witness_digest =
                    domain_digest_hex(EXPOSURE_WITNESS_DOMAIN, &witness_payload)
                        .expect("recompute witnessDigest");
                witness["witnessDigest"] = JsonValue::String(new_witness_digest.clone());

                // Update the matching exposure's witness_digest and recompute the partition's head chain.
                let partition = &mut payload["ledger"]["partitions"][&target_domain];
                partition["exposures"][0]["witness"]["witness_digest"] =
                    JsonValue::String(new_witness_digest);
                let mut head_digest = domain_digest_hex(
                    DOMAIN_HEAD_DOMAIN,
                    &json!({
                        "domainId": target_domain,
                        "sequence": 0,
                        "kind": "genesis",
                    }),
                )
                .expect("genesis head");
                for exp in partition["exposures"].as_array().expect("exposures") {
                    let exp_payload = json!({
                        "exposureId": exp["exposureId"],
                        "domainId": exp["domainId"],
                        "sequence": exp["sequence"],
                        "decisionId": exp["decisionId"],
                        "audienceId": exp["audienceId"],
                        "policyId": exp["policyId"],
                        "policyRevision": exp["policyRevision"],
                        "mode": exp["mode"],
                        "kind": exp["kind"],
                        "artifactName": exp["artifactName"],
                        "byteDigest": exp["byteDigest"],
                        "witness": exp["witness"],
                    });
                    let exp_digest = domain_digest_hex(EXPOSURE_RECORD_DOMAIN, &exp_payload)
                        .expect("exposure digest");
                    head_digest = domain_digest_hex(
                        DOMAIN_HEAD_DOMAIN,
                        &json!({
                            "domainId": target_domain,
                            "prevHeadDigest": head_digest,
                            "sequence": exp["sequence"],
                            "exposureDigest": exp_digest,
                        }),
                    )
                    .expect("chained head");
                }
                partition["claimedHeadDigest"] = JsonValue::String(head_digest.clone());
                if let Some(wm) = payload["ledger"]["watermarks"].get_mut(&target_domain)
                    && wm.get("expectedHeadDigest").is_some()
                {
                    wm["expectedHeadDigest"] = JsonValue::String(head_digest);
                }
            });

            let err = PublisherStore::open(tmp.path()).expect_err(
                "stored witness cell below min_distinct_units must fail closed on open",
            );
            assert!(
                matches!(
                    err,
                    StoreError::UnitResolution(UnitResolutionError::InvalidIdentifier {
                        field: "contributions",
                        ..
                    })
                ),
                "expected StoreError::UnitResolution(InvalidIdentifier {{ field: \"contributions\" }}), got: {err:?}"
            );
        }

        #[test]
        fn multi_component_allow_candidate_repeating_identical_cell_across_roles_commits_and_colliding_digest_fails()
         {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("s1f3-multi-role-cell");

            let policy = build_policy(
                &pair,
                "policy.u09.s1f3",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a", "aud.partner-b", "aud.partner-c"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.s1f3",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.s1f3")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "multi-role.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged_a = stage_candidate(&pair, &policy, &auth_req, &queries[0], "s1f3-a");

            let cell_a = build_checked_cell(&fx.worked_trace, "A");
            let spec = ProtectionUnitSpec::new(
                fx.worked_trace.unit_domain.clone(),
                fx.worked_trace.unit_key_fields.clone(),
            )
            .expect("unit spec");
            let multi_role_restricted = RestrictedCompositionInput {
                cut_digest: fx.worked_trace.cut_digest.clone(),
                measure_name: fx.worked_trace.measure_name.clone(),
                time_basis: fx.worked_trace.time_basis.clone(),
                unit_spec: spec.clone(),
                candidate_cells: vec![
                    CandidateCellComponent::from_checked(
                        "comp.baseline.A",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_a.clone(),
                    ),
                    CandidateCellComponent::from_checked(
                        "comp.left.A",
                        CandidateCellRole::ComparisonLeft,
                        BranchValueBasis::FrozenContributions,
                        cell_a.clone(),
                    ),
                ],
                additional_known_units: Vec::new(),
            };
            let input_a = build_commit_input(
                "req.s1f3.multi-role",
                "multi-role.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_a,
                Some(&multi_role_restricted),
                &fx.worked_trace.cut_digest,
            );

            let outcome = store
                .evaluate_and_commit(&input_a)
                .expect("valid multi-role candidate repeating identical cell must commit");
            assert!(
                matches!(outcome, CommitOutcome::CommittedAllow { .. }),
                "expected CommittedAllow for multi-role identical cell, got: {outcome:?}"
            );

            // Reopen and verify integrity plus deduplicated witness cell storage.
            let reopened =
                PublisherStore::open(tmp.path()).expect("reopen after multi-role commit");
            let report = reopened.verify_integrity().expect("verify integrity");
            assert_eq!(report.verified_decision_count, 1);
            assert_eq!(report.verified_exposure_count, 3);
            let snap = reopened.read_snapshot().expect("snapshot");
            for wit in snap.witness_store().witnesses().values() {
                let PriorExposureModeling::RestrictedCells { cells, .. } = wit.modeling() else {
                    panic!("expected RestrictedCells witness");
                };
                assert_eq!(
                    cells.len(),
                    1,
                    "identical cell repeated across roles must be deduplicated once in witness"
                );
                assert_eq!(cells[0].cell_id(), cell_a.cell_id());
                assert_eq!(cells[0].map_digest(), cell_a.map_digest());
            }

            // Negative boundary: two distinct CheckedCellContributions sharing the same cell_id
            // with different map_digest MUST still fail closed with DuplicateCandidateCell.
            let mut trace_colliding = load_u09_fixture().worked_trace;
            let cell_a_id = trace_colliding.candidates["A"].cell_id.clone();
            trace_colliding
                .candidates
                .get_mut("B")
                .expect("candidate B")
                .cell_id = cell_a_id;
            let cell_b_same_id = build_checked_cell(&trace_colliding, "B");
            assert_eq!(cell_b_same_id.cell_id(), cell_a.cell_id());
            assert_ne!(cell_b_same_id.map_digest(), cell_a.map_digest());

            let staged_collide = stage_candidate_for_store(
                &reopened,
                &pair,
                &policy,
                &auth_req,
                &history_req,
                &queries[0],
                "s1f3-collide",
            );
            let colliding_restricted = RestrictedCompositionInput {
                cut_digest: fx.worked_trace.cut_digest.clone(),
                measure_name: fx.worked_trace.measure_name.clone(),
                time_basis: fx.worked_trace.time_basis.clone(),
                unit_spec: spec,
                candidate_cells: vec![
                    CandidateCellComponent::from_checked(
                        "comp.collide.1",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_a,
                    ),
                    CandidateCellComponent::from_checked(
                        "comp.collide.2",
                        CandidateCellRole::ComparisonRight,
                        BranchValueBasis::FrozenContributions,
                        cell_b_same_id,
                    ),
                ],
                additional_known_units: Vec::new(),
            };
            let input_collide = build_commit_input(
                "req.s1f3.collide",
                "collide.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged_collide,
                Some(&colliding_restricted),
                &fx.worked_trace.cut_digest,
            );
            let collide_err = reopened
                .evaluate_and_commit(&input_collide)
                .expect_err("colliding cell_id with distinct map_digest must fail closed");
            assert!(
                matches!(
                    collide_err,
                    StoreError::Evaluation(ReleaseEvaluationError::DuplicateCandidateCell { .. })
                ),
                "expected StoreError::Evaluation(DuplicateCandidateCell), got: {collide_err:?}"
            );
        }

        #[test]
        fn commit_preflight_rejects_tampered_at_least_snapshot_descriptor_with_same_snapshot_digest()
         {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("cr1-at-least-snapshot-binding");

            let policy = build_policy(
                &pair,
                "policy.u09.cr1",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a", "aud.partner-b", "aud.partner-c"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.cr1",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.cr1")];
            let empty_labels = BTreeMap::new();
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cr1-a");
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );

            // Capture a real ProtectedSnapshotDescriptor from the live store snapshot.
            let snap = store.read_snapshot().expect("read snapshot");
            let base_hreq = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let HistoryResolutionOutcome::Resolved(hist_snap) =
                resolve_history_snapshot(snap.overlap_index(), snap.ledger(), &base_hreq)
                    .expect("resolve history")
            else {
                panic!("expected resolved history snapshot");
            };
            let orig_desc = hist_snap.descriptor().clone();
            let hreq_with_desc = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::AtLeastSnapshot(Box::new(orig_desc.clone())),
            );
            let input_orig = build_commit_input(
                "req.cr1.1",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &hreq_with_desc,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let preflight = store
                .preflight_evaluate(&snap, &input_orig)
                .expect("preflight with AtLeastSnapshot");
            assert_eq!(preflight.outcome().verdict(), ReleaseVerdict::Allow);

            // Tamper watermark-enforcing fields inside a deserialized ProtectedSnapshotDescriptor
            // while keeping snapshotDigest byte-for-byte identical.
            let orig_json = serde_json::to_value(&orig_desc).expect("serialize descriptor");
            let mut tampered_gen_json = orig_json.clone();
            tampered_gen_json["overlapIndexGeneration"] = json!(99);
            let tampered_gen_desc: ProtectedSnapshotDescriptor =
                serde_json::from_value(tampered_gen_json).expect("deserialize tampered gen desc");
            assert_eq!(
                tampered_gen_desc.snapshot_digest(),
                orig_desc.snapshot_digest()
            );

            let hreq_tampered_gen = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::AtLeastSnapshot(Box::new(tampered_gen_desc)),
            );
            let input_tampered_gen = build_commit_input(
                "req.cr1.1",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &hreq_tampered_gen,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let res_gen = store.commit_preflight(
                &preflight,
                &input_tampered_gen,
                CommitConflictPolicy::FailOnConflict,
            );
            assert!(
                matches!(res_gen, Err(StoreError::PreflightBindingMismatch { .. })),
                "mutating ProtectedSnapshotDescriptor.overlapIndexGeneration with unchanged snapshotDigest must fail with PreflightBindingMismatch, got: {res_gen:?}"
            );

            let mut tampered_head_json = orig_json;
            tampered_head_json["applicableDomainHeads"][&fx.domains.partner_a_domain]["headSequence"] =
                json!(42);
            let tampered_head_desc: ProtectedSnapshotDescriptor =
                serde_json::from_value(tampered_head_json).expect("deserialize tampered head desc");
            assert_eq!(
                tampered_head_desc.snapshot_digest(),
                orig_desc.snapshot_digest()
            );

            let hreq_tampered_head = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::AtLeastSnapshot(Box::new(tampered_head_desc)),
            );
            let input_tampered_head = build_commit_input(
                "req.cr1.1",
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &hreq_tampered_head,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let res_head = store.commit_preflight(
                &preflight,
                &input_tampered_head,
                CommitConflictPolicy::FailOnConflict,
            );
            assert!(
                matches!(res_head, Err(StoreError::PreflightBindingMismatch { .. })),
                "mutating ProtectedSnapshotDescriptor.applicableDomainHeads with unchanged snapshotDigest must fail with PreflightBindingMismatch, got: {res_head:?}"
            );
        }

        #[test]
        fn envelope_writers_enforce_max_record_bytes_and_preserve_prior_head() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                "policy.u09.cr2",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);

            // (a) initialize must refuse when initial state exceeds max_record_bytes without writing HEAD.
            {
                let tmp_tiny = TempStoreDir::new("cr2-init-limit");
                let mut cfg = StoreInitConfig::new(
                    "store.u09.cr2.tiny",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index.clone(),
                );
                cfg.limits = StoreLimits {
                    max_record_bytes: 512,
                    ..StoreLimits::default()
                };
                let init_err = PublisherStore::initialize(tmp_tiny.path(), cfg)
                    .expect_err("initialize must enforce max_record_bytes");
                assert!(
                    matches!(init_err, StoreError::SizeLimitExceeded { .. }),
                    "expected SizeLimitExceeded from initialize, got: {init_err:?}"
                );
                assert!(
                    !tmp_tiny.path().join("HEAD").exists(),
                    "failed initialize must not publish HEAD"
                );
            }

            // (b) Admin transaction (add_trusted_issuer with 16 KiB issuer under 8 KiB limit)
            //     must return SizeLimitExceeded and keep the prior generation cleanly openable.
            let tmp = TempStoreDir::new("cr2-admin-limit");
            let tight_limits = StoreLimits {
                max_record_bytes: 8 * 1024,
                ..StoreLimits::default()
            };
            let mut cfg = StoreInitConfig::new(
                "store.u09.cr2",
                BTreeSet::from([ISSUER_ID.to_owned()]),
                vec![policy.clone()],
                index,
            );
            cfg.limits = tight_limits;
            let store = PublisherStore::initialize(tmp.path(), cfg).expect("init under 8 KiB");
            let oversized_issuer = format!("ken.policy-owner.{}/v1", "x".repeat(16 * 1024));
            let admin_err = store
                .add_trusted_issuer(oversized_issuer)
                .expect_err("oversized admin state must fail with SizeLimitExceeded");
            assert!(
                matches!(admin_err, StoreError::SizeLimitExceeded { .. }),
                "expected SizeLimitExceeded from add_trusted_issuer, got: {admin_err:?}"
            );

            // Reopen with the same tight limits: prior generation 0 must remain intact and valid.
            let reopened = PublisherStore::open_with_limits(tmp.path(), tight_limits)
                .expect("store must remain openable at prior generation after SizeLimitExceeded");
            let report = reopened.verify_integrity().expect("integrity check");
            assert_eq!(report.committed_generation, 0);
            assert!(
                report.uncommitted_trailing_files_detected.is_empty(),
                "oversized write must not leave trailing uncommitted tx/state files"
            );

            // (c) Commit transaction exceeding max_record_bytes must also return SizeLimitExceeded
            //     and preserve the prior generation untouched.
            let gen_enabled = reopened
                .enable_publication()
                .expect("enable publication fits in 8 KiB");
            assert_eq!(gen_enabled, 1);

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.cr2")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "a.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cr2-a");
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let big_req_id = format!("req.cr2.{}", "r".repeat(10 * 1024));
            let input = build_commit_input(
                &big_req_id,
                "a.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let commit_err = reopened
                .evaluate_and_commit(&input)
                .expect_err("oversized commit envelope must fail with SizeLimitExceeded");
            assert!(
                matches!(commit_err, StoreError::SizeLimitExceeded { .. }),
                "expected SizeLimitExceeded from evaluate_and_commit, got: {commit_err:?}"
            );

            let reopened_after = PublisherStore::open_with_limits(tmp.path(), tight_limits)
                .expect("reopen after rejected oversized commit");
            let report_after = reopened_after.verify_integrity().expect("integrity check");
            assert_eq!(report_after.committed_generation, 1);
            assert!(
                report_after.uncommitted_trailing_files_detected.is_empty(),
                "oversized commit must not leave trailing tx/state files"
            );
        }

        #[test]
        fn delivery_intent_transitions_enforce_attempt_and_byte_count_invariants() {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("cr3-intent-payload-invariants");

            let policy = build_policy(
                &pair,
                "policy.u09.cr3",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a", "aud.partner-b", "aud.partner-c"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                tmp.path(),
                StoreInitConfig::new(
                    "store.u09.cr3",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy.clone()],
                    index,
                ),
            )
            .expect("init store");
            store.enable_publication().expect("enable publication");

            let auth_req = build_auth_request(
                &pair,
                &policy,
                "aud.partner-a",
                ReleaseMode::RestrictedAggregate,
                "dest.partner-sftp",
            );
            let queries = [public_projection_query("ds.cr3")];
            let empty_labels = BTreeMap::new();
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "aud.partner-a",
                "cr3.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let staged = stage_candidate(&pair, &policy, &auth_req, &queries[0], "cr3-a");
            let restricted = build_restricted_input(
                &fx.worked_trace,
                "A",
                BranchValueBasis::FrozenContributions,
            );
            let input = build_commit_input(
                "req.cr3.1",
                "cr3.ken",
                &auth_req,
                &pair,
                &queries,
                &empty_labels,
                &history_req,
                &staged,
                Some(&restricted),
                &fx.worked_trace.cut_digest,
            );
            let CommitOutcome::CommittedAllow {
                delivery_intent, ..
            } = store.evaluate_and_commit(&input).expect("commit")
            else {
                panic!("expected CommittedAllow");
            };
            let intent_id = delivery_intent.intent_id();
            let exact_len = u64::try_from(delivery_intent.final_byte_len()).expect("len fits u64");
            assert!(exact_len > 64, "test requires non-empty committed bytes");

            // Invalid payloads from Pending must fail closed.
            for invalid in [
                DeliveryIntentState::InProgress {
                    attempt_count: 0,
                    bytes_written: 0,
                },
                DeliveryIntentState::InProgress {
                    attempt_count: 1,
                    bytes_written: exact_len + 1,
                },
                DeliveryIntentState::Delivered {
                    attempt_count: 0,
                    bytes_delivered: 0,
                },
                DeliveryIntentState::Delivered {
                    attempt_count: 0,
                    bytes_delivered: exact_len,
                },
                DeliveryIntentState::Delivered {
                    attempt_count: 1,
                    bytes_delivered: 0,
                },
                DeliveryIntentState::Delivered {
                    attempt_count: 1,
                    bytes_delivered: exact_len - 1,
                },
            ] {
                let err = store
                    .transition_delivery_intent(intent_id, invalid.clone())
                    .expect_err(&format!("invalid state {invalid:?} must be rejected"));
                assert!(
                    matches!(err, StoreError::InvalidIntentTransition { .. }),
                    "expected InvalidIntentTransition for {invalid:?}, got: {err:?}"
                );
            }

            // Valid transition into InProgress (attempt 2, 64 bytes).
            let _ = store
                .transition_delivery_intent(
                    intent_id,
                    DeliveryIntentState::InProgress {
                        attempt_count: 2,
                        bytes_written: 64,
                    },
                )
                .expect("valid Pending -> InProgress");

            // Regressed attempt_count, regressed bytes_written within same attempt, or
            // Delivered with regressed attempt_count / wrong bytes_delivered must fail closed.
            for invalid in [
                DeliveryIntentState::InProgress {
                    attempt_count: 1,
                    bytes_written: 64,
                },
                DeliveryIntentState::InProgress {
                    attempt_count: 2,
                    bytes_written: 32,
                },
                DeliveryIntentState::InProgress {
                    attempt_count: 2,
                    bytes_written: exact_len + 1,
                },
                DeliveryIntentState::Delivered {
                    attempt_count: 1,
                    bytes_delivered: exact_len,
                },
                DeliveryIntentState::Delivered {
                    attempt_count: 2,
                    bytes_delivered: 64,
                },
            ] {
                let err = store
                    .transition_delivery_intent(intent_id, invalid.clone())
                    .expect_err(&format!(
                        "regressed/invalid transition {invalid:?} must be rejected"
                    ));
                assert!(
                    matches!(err, StoreError::InvalidIntentTransition { .. }),
                    "expected InvalidIntentTransition for {invalid:?}, got: {err:?}"
                );
            }

            // Advancing to a new attempt (attempt 3, bytes_written reset to 0) and then
            // delivering the exact final_byte_len must succeed.
            let _ = store
                .transition_delivery_intent(
                    intent_id,
                    DeliveryIntentState::InProgress {
                        attempt_count: 3,
                        bytes_written: 0,
                    },
                )
                .expect("valid new attempt resets bytes_written to 0");
            let delivered = store
                .transition_delivery_intent(
                    intent_id,
                    DeliveryIntentState::Delivered {
                        attempt_count: 3,
                        bytes_delivered: exact_len,
                    },
                )
                .expect("valid InProgress -> Delivered");
            assert_eq!(
                delivered.state(),
                &DeliveryIntentState::Delivered {
                    attempt_count: 3,
                    bytes_delivered: exact_len,
                }
            );

            // Integrity verification must also fail closed if stored state on disk violates
            // attempt_count or bytes_delivered invariants.
            let current_gen = store.read_snapshot().expect("snapshot").generation();
            resign_store_state_and_head(tmp.path(), current_gen, |payload| {
                payload["deliveryIntents"][intent_id]["state"] = json!({
                    "state": "delivered",
                    "attempt_count": 0,
                    "bytes_delivered": 0,
                });
            });
            let open_err = PublisherStore::open(tmp.path())
                .expect_err("tampered delivery intent state must fail integrity check");
            assert!(
                matches!(
                    open_err,
                    StoreError::IntegrityCheckFailed { ref violations }
                        if violations.iter().any(|v| matches!(
                            v,
                            IntegrityViolation::DeliveryIntentInvalidState { intent_id: id, .. }
                                if id == intent_id
                        ))
                ),
                "expected DeliveryIntentInvalidState violation, got: {open_err:?}"
            );
        }

        #[test]
        fn initialize_creates_missing_nested_root_with_restricted_permissions_and_preserves_existing_parent()
         {
            let fx = load_u09_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempStoreDir::new("cr6-nested-root");
            let existing_outer = tmp.path().join("existing-outer");
            fs::create_dir_all(&existing_outer).expect("create existing outer");

            #[cfg(unix)]
            let outer_mode_before = {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&existing_outer, fs::Permissions::from_mode(0o755))
                    .expect("set outer 0o755");
                fs::metadata(&existing_outer)
                    .expect("stat outer")
                    .permissions()
                    .mode()
                    & 0o777
            };

            let nested_root = existing_outer
                .join("missing-parent-1")
                .join("missing-parent-2")
                .join("store-root");
            let policy = build_policy(
                &pair,
                "policy.u09.cr6",
                1,
                &fx.domains.partner_a_domain,
                &["aud.partner-a"],
                None,
            );
            let index = build_multi_domain_overlap_index(&fx.domains, 1);
            let store = PublisherStore::initialize(
                &nested_root,
                StoreInitConfig::new(
                    "store.u09.cr6",
                    BTreeSet::from([ISSUER_ID.to_owned()]),
                    vec![policy],
                    index,
                ),
            )
            .expect("initialize nested missing root");
            store.verify_integrity().expect("verify nested store");

            let reopened = PublisherStore::open(&nested_root).expect("reopen nested store");
            reopened.verify_integrity().expect("reopened integrity");

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let outer_mode_after = fs::metadata(&existing_outer)
                    .expect("stat outer after")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(
                    outer_mode_after, outer_mode_before,
                    "already-existing ancestor directory permissions must remain untouched"
                );
                for created in [
                    existing_outer.join("missing-parent-1"),
                    existing_outer
                        .join("missing-parent-1")
                        .join("missing-parent-2"),
                    nested_root.clone(),
                    nested_root.join("blobs"),
                    nested_root.join("tx"),
                    nested_root.join("state"),
                    nested_root.join("tmp"),
                ] {
                    let mode = fs::metadata(&created)
                        .expect("stat created dir")
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(
                        mode,
                        0o700,
                        "newly created directory {} must have 0o700 permissions",
                        created.display()
                    );
                }
            }
        }
    }
}
