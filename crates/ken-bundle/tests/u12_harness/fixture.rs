//! Fixture loader and deterministic candidate/store builders for `U12` (`DC07`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ken_bundle::publisher::{
    AnalysisLimits, AudienceRecord, BranchValueBasis, CandidateCellComponent, CandidateCellRole,
    CandidateQuerySpec, CatalogPairBinding, CellResolutionRequest, CheckedCellContributions,
    CommitCandidateInput, ContributionBounds, ContributionRecord, DisclosureClassifier,
    DisclosureContext, EffectiveInterval, ExactContributionBounds, FieldClassification,
    GrantEffect, HistoryAvailability, HistoryQueryRequest, HistoryResolutionOutcome,
    HistoryWatermarkCheck, OverlapEdge, OverlapIndex, OverlapIndexSpec, OverlapResolution,
    PreaggregationMode, PriorExposureModeling, ProtectionUnitSpec, PublisherStore,
    QueryAccessState, ReleaseAuthRequest, ReleaseAuthorizer, ReleaseCoverageBinding, ReleaseGrant,
    ReleaseMode, ReleasePolicy, ReleasePolicySpec, ReleaseVerdict, RendererApproval,
    RestrictedAggregateRules, RestrictedCompositionInput, SeparationEvidence, SessionExportState,
    SourceFanout, StagedCandidateInput, StagedCarrierKind, StagedPublicationCandidate,
    StagingLimits, StagingOutcome, StagingRequest, StagingTarget, StoreInitConfig,
    TrustedPolicyRegistry, UnitKeyValue, UnitMapping, UnitResolutionOutcome,
    resolve_cell_contributions, resolve_history_snapshot, stage_publication,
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

pub const ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
pub const EVAL_EPOCH_SECS: i64 = 1_775_000_000;
pub const INTERVAL_START: i64 = 1_770_000_000;
pub const INTERVAL_END: i64 = 1_790_000_000;
pub const POLICY_SOLO_ID: &str = "policy.u12.solo";
pub const POLICY_MULTI_ID: &str = "policy.u12.multi";

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Isolated per-test temporary scratch directory cleaned on drop.
pub struct TempExamDir {
    path: PathBuf,
}

impl TempExamDir {
    pub fn new(label: &str) -> Self {
        let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("ken-u12-{label}-{pid}-{seq}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path).expect("create per-test scratch directory");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn store_dir(&self) -> PathBuf {
        self.path.join("store")
    }

    pub fn sink_log_path(&self) -> PathBuf {
        self.path.join("private_recording_sink.jsonl")
    }

    pub fn jobs_dir(&self) -> PathBuf {
        let dir = self.path.join("jobs");
        fs::create_dir_all(&dir).expect("create jobs dir");
        dir
    }
}

impl Drop for TempExamDir {
    fn drop(&mut self) {
        if self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitPairFixture {
    pub unit: String,
    pub contribution: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateFixture {
    pub cell_id: String,
    pub expected_sum: String,
    pub unit_indices: Vec<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkedTraceFixture {
    pub cut_digest: String,
    pub measure_name: String,
    pub time_basis: String,
    pub unit_domain: String,
    pub unit_key_fields: Vec<String>,
    pub min_distinct_units: u64,
    pub min_minor_units: String,
    pub max_minor_units: String,
    pub units: Vec<UnitPairFixture>,
    pub candidates: BTreeMap<String, CandidateFixture>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_field_names,
    reason = "field names match camelCase keys in fixtures/publisher/dc07_crash_recovery_cases.json"
)]
pub struct DomainsFixture {
    pub solo_domain: String,
    pub public_domain: String,
    pub partner_a_domain: String,
    pub partner_b_domain: String,
    pub partner_c_domain: String,
    pub disjoint_domain: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DestinationsFixture {
    pub primary: String,
    pub alternate: String,
    pub public_sink: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestartMatrixCaseFixture {
    pub scenario_id: String,
    pub interruption_kind: String,
    #[serde(default)]
    pub interrupt_after_bytes: Option<usize>,
    pub expected_committed_before_recovery: bool,
    pub expected_exposures_after_interrupt: usize,
    pub expected_exposures_after_recovery: usize,
    pub expected_exposures_after_retry: usize,
    pub expected_sink_bytes_after_interrupt: u64,
    pub expected_uncommitted_trailing_commits: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StressConfigFixture {
    pub seed: u64,
    pub replay_cycles: usize,
    pub partial_write_offsets: Vec<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Dc07CrashRecoveryFixture {
    pub fixture_version: String,
    pub probe: String,
    pub card: String,
    pub worked_trace: WorkedTraceFixture,
    pub domains: DomainsFixture,
    pub destinations: DestinationsFixture,
    pub disallowed_real_recipient_endpoints: Vec<String>,
    pub restart_matrix_cases: Vec<RestartMatrixCaseFixture>,
    pub stress_config: StressConfigFixture,
}

/// Which store topology to initialize for a crash-recovery scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreProfile {
    /// Single composition domain (`comp.u12.solo`) so 1 committed release = 1 exposure total.
    SingleDomainSolo,
    /// Overlapping multi-domain (`partner-a`/`b`/`c` + `public`) for combined pending/completed + composition accounting.
    MultiDomainOverlap,
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

pub fn load_u12_fixture() -> Dc07CrashRecoveryFixture {
    let path = repo_root().join("fixtures/publisher/dc07_crash_recovery_cases.json");
    let raw = fs::read_to_string(&path).expect("read dc07_crash_recovery_cases.json");
    serde_json::from_str(&raw).expect("parse dc07_crash_recovery_cases.json")
}

pub fn load_dc03_catalog_pair() -> CheckedCatalogPair {
    let base = fs::read_to_string(repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json"))
        .expect("read dc03 base catalog");
    let comp =
        fs::read_to_string(repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json"))
            .expect("read dc03 companion catalog");
    load_checked_catalog_pair_json(&base, &comp).expect("load checked catalog pair")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn default_limits() -> AnalysisLimits {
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

pub fn build_policy(
    pair: &CheckedCatalogPair,
    destinations: &DestinationsFixture,
    policy_id: &str,
    revision: u64,
    composition_domain: &str,
    audiences: &[&str],
) -> ReleasePolicy {
    let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
        .expect("catalog pair binding");
    let effective_interval =
        EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
    let bounds = ContributionBounds::new(0, 50).expect("contribution bounds");
    let restricted = RestrictedAggregateRules::new(5, bounds).expect("restricted rules");

    let mut grants = Vec::new();
    for audience in audiences {
        for (suffix, dest) in [
            ("primary", destinations.primary.as_str()),
            ("alt", destinations.alternate.as_str()),
        ] {
            grants.push(ReleaseGrant {
                grant_id: format!("grant.restricted.{suffix}.{audience}"),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::RestrictedAggregate,
                principals: BTreeSet::from(["analyst.alice".to_owned()]),
                audience: (*audience).to_owned(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: dest.to_owned(),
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
        grants.push(ReleaseGrant {
            grant_id: format!("grant.public.{audience}"),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::PublicMaterial,
            principals: BTreeSet::from(["analyst.alice".to_owned()]),
            audience: (*audience).to_owned(),
            purpose: "purpose.public-report".to_owned(),
            destination: destinations.public_sink.clone(),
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
            destinations.primary.clone(),
            destinations.alternate.clone(),
            destinations.public_sink.clone(),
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

pub fn build_solo_overlap_index(domains: &DomainsFixture, generation: u64) -> OverlapIndex {
    OverlapIndex::from_spec(OverlapIndexSpec {
        generation,
        public_domains: BTreeSet::new(),
        audiences: vec![
            make_audience("audience.solo", &[&domains.solo_domain], &[]),
            make_audience("audience.other", &[&domains.disjoint_domain], &[]),
        ],
        edges: Vec::new(),
    })
    .expect("valid solo overlap index")
}

pub fn build_multi_domain_overlap_index(domains: &DomainsFixture, generation: u64) -> OverlapIndex {
    OverlapIndex::from_spec(OverlapIndexSpec {
        generation,
        public_domains: BTreeSet::from([domains.public_domain.clone()]),
        audiences: vec![
            make_audience(
                "audience.partner-a",
                &[&domains.partner_a_domain],
                &["grp.partners"],
            ),
            make_audience(
                "audience.partner-b",
                &[&domains.partner_b_domain],
                &["grp.partners"],
            ),
            make_audience("audience.partner-c", &[&domains.partner_c_domain], &[]),
            make_audience("audience.disjoint", &[&domains.disjoint_domain], &[]),
        ],
        edges: vec![OverlapEdge::Forwarding {
            from_audience: "audience.partner-a".to_owned(),
            to_audience: "audience.partner-c".to_owned(),
        }],
    })
    .expect("valid multi-domain overlap index")
}

pub fn policy_for_profile(
    profile: StoreProfile,
    pair: &CheckedCatalogPair,
    fixture: &Dc07CrashRecoveryFixture,
) -> ReleasePolicy {
    match profile {
        StoreProfile::SingleDomainSolo => build_policy(
            pair,
            &fixture.destinations,
            POLICY_SOLO_ID,
            1,
            &fixture.domains.solo_domain,
            &["audience.solo", "audience.other"],
        ),
        StoreProfile::MultiDomainOverlap => build_policy(
            pair,
            &fixture.destinations,
            POLICY_MULTI_ID,
            1,
            &fixture.domains.partner_a_domain,
            &[
                "audience.partner-a",
                "audience.partner-b",
                "audience.partner-c",
                "audience.disjoint",
            ],
        ),
    }
}

pub fn init_enabled_store(
    store_dir: &Path,
    store_id: &str,
    profile: StoreProfile,
) -> (PublisherStore, Dc07CrashRecoveryFixture, CheckedCatalogPair) {
    let fixture = load_u12_fixture();
    let pair = load_dc03_catalog_pair();
    let policy = policy_for_profile(profile, &pair, &fixture);
    let index = match profile {
        StoreProfile::SingleDomainSolo => build_solo_overlap_index(&fixture.domains, 1),
        StoreProfile::MultiDomainOverlap => build_multi_domain_overlap_index(&fixture.domains, 1),
    };
    let config = StoreInitConfig::new(
        store_id,
        BTreeSet::from([ISSUER_ID.to_owned()]),
        vec![policy],
        index,
    );
    let store = PublisherStore::initialize(store_dir, config).expect("initialize store");
    store.enable_publication().expect("enable publication");
    (store, fixture, pair)
}

pub fn public_projection_query(dataset_id: &str) -> CandidateQuerySpec {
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

pub fn build_auth_request(
    pair: &CheckedCatalogPair,
    policy_id: &str,
    policy_revision: u64,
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
        policy_id: policy_id.to_owned(),
        policy_revision,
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

pub fn build_bundle(tag: &str) -> PortableBundleV2 {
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
    .expect("export synthetic v2 bundle")
}

#[expect(
    clippy::too_many_arguments,
    reason = "stages a verified candidate bundle using pre-request history so cross-process retries reproduce the exact immutable staged candidate"
)]
pub fn stage_candidate_for_store(
    store: &PublisherStore,
    pair: &CheckedCatalogPair,
    policy: &ReleasePolicy,
    auth_req: &ReleaseAuthRequest,
    history_req: &HistoryQueryRequest,
    query: &CandidateQuerySpec,
    bundle_tag: &str,
    exclude_request_id: Option<&str>,
) -> StagedPublicationCandidate {
    let prior_releases = match store.read_snapshot() {
        Ok(snap) => {
            let cutoff_generation = exclude_request_id
                .and_then(|req_id| snap.request_binding(req_id))
                .and_then(|b| snap.decision(&b.decision_id))
                .map(ken_bundle::publisher::CommittedDecisionEntry::committed_generation);
            match resolve_history_snapshot(snap.overlap_index(), snap.ledger(), history_req) {
                Ok(HistoryResolutionOutcome::Resolved(hist)) => hist
                    .exposures()
                    .iter()
                    .filter(|e| {
                        cutoff_generation.is_none_or(|cutoff| {
                            snap.decision(&e.decision_id)
                                .is_some_and(|d| d.committed_generation() < cutoff)
                        })
                    })
                    .filter_map(|e| e.release_summary.clone())
                    .collect(),
                _ => Vec::new(),
            }
        }
        Err(_) => Vec::new(),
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

pub fn build_checked_cell(trace: &WorkedTraceFixture, key: &str) -> CheckedCellContributions {
    let cand = trace
        .candidates
        .get(key)
        .unwrap_or_else(|| panic!("unknown candidate key {key}"));
    let spec = ProtectionUnitSpec::new(trace.unit_domain.clone(), trace.unit_key_fields.clone())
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

pub fn build_restricted_input(trace: &WorkedTraceFixture, key: &str) -> RestrictedCompositionInput {
    let cell = build_checked_cell(trace, key);
    let spec = ProtectionUnitSpec::new(trace.unit_domain.clone(), trace.unit_key_fields.clone())
        .expect("unit spec");
    RestrictedCompositionInput {
        cut_digest: trace.cut_digest.clone(),
        measure_name: trace.measure_name.clone(),
        time_basis: trace.time_basis.clone(),
        unit_spec: spec,
        candidate_cells: vec![CandidateCellComponent::from_checked(
            format!("comp.{key}"),
            CandidateCellRole::Baseline,
            BranchValueBasis::FrozenContributions,
            cell,
        )],
        additional_known_units: Vec::new(),
    }
}

pub fn coverage_established() -> ReleaseCoverageBinding {
    ReleaseCoverageBinding {
        query_access: QueryAccessState::Established,
        coverage_decision_digest: Some("c".repeat(64)),
        footprint_digest: Some("d".repeat(64)),
        operation_kind: Some("aggregate_exact_sum".to_owned()),
    }
}

pub fn unrelated_public_witness(trace: &WorkedTraceFixture) -> PriorExposureModeling {
    let spec = ProtectionUnitSpec::new(trace.unit_domain.clone(), trace.unit_key_fields.clone())
        .expect("unit spec");
    PriorExposureModeling::UnrelatedToMeasure {
        attestation_id: "att.public.unrelated.u12".to_owned(),
        attested_by: ISSUER_ID.to_owned(),
        measure_name: trace.measure_name.clone(),
        unit_spec: spec,
        time_basis: trace.time_basis.clone(),
        cut_digest: trace.cut_digest.clone(),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "constructs a complete CommitCandidateInput referencing borrowed test fixtures"
)]
pub fn build_commit_input<'a>(
    request_id: &str,
    artifact_name: &str,
    auth_request: &'a ReleaseAuthRequest,
    catalog_pair: &'a CheckedCatalogPair,
    candidate_queries: &'a [CandidateQuerySpec],
    trusted_labels: &'a BTreeMap<String, String>,
    history_request: &'a HistoryQueryRequest,
    staged: &'a StagedPublicationCandidate,
    restricted: Option<&'a RestrictedCompositionInput>,
    non_restricted_witness: Option<PriorExposureModeling>,
    cut_digest: &str,
    recorded_at_epoch_secs: i64,
) -> CommitCandidateInput<'a> {
    CommitCandidateInput {
        request_id: request_id.to_owned(),
        package_id: None,
        artifact_name: artifact_name.to_owned(),
        auth_request,
        catalog_pair,
        candidate_queries,
        auxiliary_associations: &[],
        trusted_association_labels: trusted_labels,
        coverage: coverage_established(),
        source_cut_digests: BTreeSet::from([cut_digest.to_owned()]),
        parent_artifact_digest: None,
        scenario_digest: None,
        overlay_digest: None,
        branch_receipt_digest: None,
        staged_projection: None,
        history_request,
        staged_candidate: StagedCandidateInput::Staged(staged),
        restricted_composition: restricted,
        cross_policy_comparison: None,
        non_restricted_witness,
        recorded_at_epoch_secs,
    }
}

pub fn make_history_request(
    policy_id: &str,
    policy_revision: u64,
    audience: &str,
    composition_domain: &str,
    artifact_name: &str,
    watermark_check: HistoryWatermarkCheck,
) -> HistoryQueryRequest {
    HistoryQueryRequest {
        target_audience: audience.to_owned(),
        policy_id: policy_id.to_owned(),
        policy_revision,
        candidate_composition_domain: composition_domain.to_owned(),
        candidate_artifact_name: artifact_name.to_owned(),
        limits: default_limits(),
        watermark_check,
    }
}

pub fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}
