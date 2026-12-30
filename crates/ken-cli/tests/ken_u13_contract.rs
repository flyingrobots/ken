//! Contract tests for `U13` — Route managed CLI and workbench publication through one gate
//! (`RFC 12` §6, `ADR 0003`, `DC08`, `EF10`, `flyingrobots/ken#118`).
//!
//! Structured into `ken_u13_contract::golden` and `ken_u13_contract::boundary` so:
//! - `cargo test -p ken-cli --test ken_u13_contract`
//! - `cargo test -p ken-cli --test ken_u13_contract ken_u13_contract::golden`
//! - `cargo test -p ken-cli --test ken_u13_contract ken_u13_contract::boundary`
//!
//! execute the exact acceptance probes for `flyingrobots/ken#118`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_u13_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ken_bundle::publisher::{
        AdapterInterface, AnalysisLimits, AtomicFileDeliverySink, AudienceRecord, AuditEntryMeta,
        BranchValueBasis, CandidateCellComponent, CandidateCellRole, CandidateQuerySpec,
        CatalogPairBinding, CellResolutionRequest, CheckedCellContributions, CommitCandidateInput,
        CommitStatement, ContributionBounds, ContributionRecord, DeliveryIntentState,
        DisclosureClassifier, DisclosureContext, EffectiveInterval, ExactContributionBounds,
        FaultPlan, FieldClassification, GateOperatorError, GrantEffect, HistoryAvailability,
        HistoryQueryRequest, HistoryResolutionOutcome, HistoryWatermarkCheck, InstrumentedSink,
        ManagedGateConfig, ManagedPublicResponse, ManagedPublicationGate, ManagedSubmission,
        OverlapIndex, OverlapIndexSpec, OverlapResolution, PreaggregationMode, PrivilegedAuditLog,
        PrivilegedAuditReason, ProtectionUnitSpec, PublisherDeliveryWorker, PublisherStore,
        QueryAccessState, RELEASE_BLOCKED_CODE, ReleaseAuthRequest, ReleaseAuthorizer,
        ReleaseCoverageBinding, ReleaseGrant, ReleaseMode, ReleasePolicy, ReleasePolicySpec,
        RendererApproval, RestrictedAggregateRules, RestrictedCompositionInput, SeparationEvidence,
        SessionExportState, SinkFaultAction, SourceFanout, StagedCandidateInput, StagedCarrierKind,
        StagingLimits, StagingOutcome, StagingRequest, StagingTarget, StoreInitConfig,
        SubmitterSecret, TracingDeliverySink, TrustedPolicyRegistry, UnitKeyValue, UnitMapping,
        UnitResolutionOutcome, resolve_cell_contributions, resolve_history_snapshot,
        stage_publication,
    };
    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, HtmlCarrierProfile,
        HtmlShellSpec, PortableBundleV2, decode_carrier_v2, export_bundle_v2,
    };
    use ken_canon::canonicalize_value_jcs;
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_cli::publish::{
        CliManagedPublishRequest, MANAGED_PUBLISH_CONFIG_VERSION, MANAGED_PUBLISH_REQUEST_VERSION,
        ManagedCliPublisher, ManagedPublishCliError, ManagedPublishLimits,
        append_privileged_audit_records_path, load_managed_publish_config_path,
        load_secret_credential_path, parse_managed_publish_config_json,
        read_privileged_audit_records_path, run_cli_submission_from_path,
        run_cli_submission_from_path_at,
    };
    use ken_compiler::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, FieldMeta, Layer, MeasureLaw,
        ProjectedField, QueryIr, QueryNode, RelationMeta, RelationRef, SemanticType,
        query_ir_digest_hex,
    };
    use ken_exec::{ExecContext, InMemoryCutProvider, Row, Value};
    use ken_numeric::{EXACT_PROFILE_ID, ExactBudget};
    use ken_workbench::{
        ManagedWorkbenchPublisher, SqlTabOutcome, SqlTabRequest, SqlTabSession,
        WorkbenchExportAction, WorkbenchIdentities, WorkbenchManagedPublishRequest,
    };
    use serde::Deserialize;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    const SUBMITTER_SECRET_RAW: &str = "secret-submitter-token-dc08-never-leak";
    const AUDIT_SECRET_RAW: &str = "secret-audit-token-dc08-never-leak";
    const OPERATOR_SECRET_RAW: &str = "secret-operator-token-dc08-never-leak";
    const WRONG_SECRET_RAW: &str = "wrong-probe-secret-dc08-never-leak";

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("ken-u13-{label}-{pid}-{seq}"));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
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

    fn ken_bin() -> &'static str {
        env!("CARGO_BIN_EXE_ken")
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PolicyFixture {
        policy_id: String,
        policy_revision: u64,
        issuer_id: String,
        provider_namespace: String,
        scope: String,
        evaluated_at_epoch_secs: i64,
        interval_start_epoch_secs: i64,
        interval_end_epoch_secs: i64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[expect(
        clippy::struct_field_names,
        reason = "matches camelCase keys in fixtures/publisher/dc08_managed_publication_cases.json"
    )]
    struct DomainsFixture {
        public_domain: String,
        partner_a_domain: String,
        partner_b_domain: String,
        unentitled_domain: String,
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
    struct RestrictedWorkedTraceFixture {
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
    struct Dc08Fixture {
        policy: PolicyFixture,
        domains: DomainsFixture,
        destinations: Vec<String>,
        entitled_audience: String,
        unentitled_audience: String,
        authorized_principal: String,
        unauthorized_principal: String,
        authorized_submitter_id: String,
        unauthorized_submitter_id: String,
        public_refusal_code: String,
        restricted_worked_trace: RestrictedWorkedTraceFixture,
        synthetic_markers: Vec<String>,
        stress_seed: u64,
    }

    fn load_dc08_fixture() -> Dc08Fixture {
        let path = repo_root().join("fixtures/publisher/dc08_managed_publication_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc08_managed_publication_cases.json");
        serde_json::from_str(&raw).expect("parse dc08_managed_publication_cases.json")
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

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn default_limits() -> AnalysisLimits {
        AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        }
    }

    fn verified_separation(issuer: &str, id: &str) -> SeparationEvidence {
        SeparationEvidence::VerifiedDisjoint {
            attestation_id: format!("att.{id}"),
            attested_by: issuer.to_owned(),
        }
    }

    fn make_audience(
        issuer: &str,
        id: &str,
        domains: &[&str],
        collusion_groups: &[&str],
    ) -> AudienceRecord {
        AudienceRecord {
            audience_id: id.to_owned(),
            aliases: BTreeSet::new(),
            composition_domains: domains.iter().map(|s| (*s).to_owned()).collect(),
            collusion_groups: collusion_groups.iter().map(|s| (*s).to_owned()).collect(),
            policy_namespaces: BTreeSet::from([format!("ns.{id}")]),
            separation: verified_separation(issuer, id),
        }
    }

    fn build_overlap_index(fix: &Dc08Fixture) -> OverlapIndex {
        let issuer = fix.policy.issuer_id.as_str();
        let spec = OverlapIndexSpec {
            generation: 1,
            public_domains: BTreeSet::from([fix.domains.public_domain.clone()]),
            audiences: vec![
                make_audience(
                    issuer,
                    &fix.entitled_audience,
                    &[&fix.domains.partner_a_domain, &fix.domains.partner_b_domain],
                    &["cg.partners"],
                ),
                make_audience(
                    issuer,
                    &fix.unentitled_audience,
                    &[&fix.domains.unentitled_domain],
                    &["cg.unentitled"],
                ),
            ],
            edges: Vec::new(),
        };
        OverlapIndex::from_spec(spec).expect("valid overlap index")
    }

    fn build_policy_spec(
        fix: &Dc08Fixture,
        pair: &CheckedCatalogPair,
        review_triggers: BTreeSet<String>,
    ) -> ReleasePolicySpec {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair binding");
        let effective_interval = EffectiveInterval::new(
            fix.policy.interval_start_epoch_secs,
            fix.policy.interval_end_epoch_secs,
        )
        .expect("effective interval");
        let min_v: i64 = fix
            .restricted_worked_trace
            .min_minor_units
            .parse()
            .expect("min minor units");
        let max_v: i64 = fix
            .restricted_worked_trace
            .max_minor_units
            .parse()
            .expect("max minor units");
        let restricted = RestrictedAggregateRules::new(
            fix.restricted_worked_trace.min_distinct_units,
            ContributionBounds::new(min_v, max_v).expect("bounds"),
        )
        .expect("restricted rules");

        let mut grants = Vec::new();
        for dest in &fix.destinations {
            grants.push(ReleaseGrant {
                grant_id: format!("grant.public.{dest}"),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::PublicMaterial,
                principals: BTreeSet::from([fix.authorized_principal.clone()]),
                audience: fix.entitled_audience.clone(),
                purpose: "purpose.public-report".to_owned(),
                destination: dest.clone(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair: catalog_pair.clone(),
                scopes: BTreeSet::from([fix.policy.scope.clone()]),
                allowed_fields: BTreeSet::from([
                    "display_name".to_owned(),
                    "public_ward".to_owned(),
                ]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from([
                    "bundle.portable/v2".to_owned(),
                    "html.inert/v1".to_owned(),
                ]),
                allowed_templates: BTreeSet::from([
                    "template.ken-v2/v1".to_owned(),
                    "template.html-inert/v1".to_owned(),
                ]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            });
            grants.push(ReleaseGrant {
                grant_id: format!("grant.restricted.{dest}"),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::RestrictedAggregate,
                principals: BTreeSet::from([fix.authorized_principal.clone()]),
                audience: fix.entitled_audience.clone(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: dest.clone(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair: catalog_pair.clone(),
                scopes: BTreeSet::from([fix.policy.scope.clone()]),
                allowed_fields: BTreeSet::from(["display_name".to_owned()]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            });
        }

        ReleasePolicySpec {
            version: ken_bundle::publisher::RELEASE_POLICY_VERSION.to_owned(),
            policy_id: fix.policy.policy_id.clone(),
            revision: fix.policy.policy_revision,
            issuer: fix.policy.issuer_id.clone(),
            effective_interval,
            permitted_principals: BTreeSet::from([
                fix.authorized_principal.clone(),
                fix.unauthorized_principal.clone(),
            ]),
            permitted_audiences: BTreeSet::from([
                fix.entitled_audience.clone(),
                fix.unentitled_audience.clone(),
            ]),
            permitted_purposes: BTreeSet::from([
                "purpose.public-report".to_owned(),
                "purpose.partner-aggregate".to_owned(),
            ]),
            permitted_destinations: fix.destinations.iter().cloned().collect(),
            permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            catalog_pair,
            provider_namespaces: BTreeSet::from([fix.policy.provider_namespace.clone()]),
            permitted_cut_scopes: BTreeSet::from([fix.policy.scope.clone()]),
            unit_of_protection: Some("employee_id".to_owned()),
            identity_domains: BTreeSet::from([
                "clinic.record/v1".to_owned(),
                fix.restricted_worked_trace.unit_domain.clone(),
            ]),
            exportable_fields: BTreeSet::from([
                "display_name".to_owned(),
                "public_ward".to_owned(),
                "diagnosis_code".to_owned(),
                "mystery_flag".to_owned(),
            ]),
            exportable_relationships: BTreeSet::new(),
            permitted_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            permitted_output_shapes: BTreeSet::from([
                "bundle.portable/v2".to_owned(),
                "html.inert/v1".to_owned(),
            ]),
            permitted_templates: BTreeSet::from([
                "template.ken-v2/v1".to_owned(),
                "template.html-inert/v1".to_owned(),
            ]),
            auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
            composition_domain: fix.domains.partner_a_domain.clone(),
            protected_facts: BTreeSet::from(["individual_bonus".to_owned()]),
            review_triggers,
            analysis_limits: default_limits(),
            field_classifications: BTreeMap::from([
                ("display_name".to_owned(), FieldClassification::Public),
                ("public_ward".to_owned(), FieldClassification::Public),
                ("diagnosis_code".to_owned(), FieldClassification::Forbidden),
                ("mystery_flag".to_owned(), FieldClassification::Unknown),
            ]),
            restricted_aggregate: Some(restricted),
            grants,
        }
    }

    fn build_policy(
        fix: &Dc08Fixture,
        pair: &CheckedCatalogPair,
        review_triggers: BTreeSet<String>,
    ) -> ReleasePolicy {
        ReleasePolicy::from_spec(build_policy_spec(fix, pair, review_triggers))
            .expect("valid policy")
    }

    fn init_store_with_policy(
        root: &Path,
        fix: &Dc08Fixture,
        policy: ReleasePolicy,
        publication_enabled: bool,
    ) -> (PublisherStore, ReleasePolicy) {
        let overlap = build_overlap_index(fix);
        let mut config = StoreInitConfig::new(
            "store.dc08.managed",
            BTreeSet::from([fix.policy.issuer_id.clone()]),
            vec![policy.clone()],
            overlap,
        );
        config.initial_domains = BTreeSet::from([
            fix.domains.public_domain.clone(),
            fix.domains.partner_a_domain.clone(),
            fix.domains.partner_b_domain.clone(),
            fix.domains.unentitled_domain.clone(),
        ]);
        config.publication_enabled = publication_enabled;
        let store = PublisherStore::initialize(root, config).expect("initialize store");
        (store, policy)
    }

    fn init_store(
        root: &Path,
        fix: &Dc08Fixture,
        pair: &CheckedCatalogPair,
        publication_enabled: bool,
        review_triggers: BTreeSet<String>,
    ) -> (PublisherStore, ReleasePolicy) {
        let policy = build_policy(fix, pair, review_triggers);
        init_store_with_policy(root, fix, policy, publication_enabled)
    }

    fn live_now_epoch_secs() -> i64 {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_secs();
        i64::try_from(secs).expect("epoch fits i64")
    }

    fn init_store_live_window(
        root: &Path,
        fix: &Dc08Fixture,
        pair: &CheckedCatalogPair,
        publication_enabled: bool,
        review_triggers: BTreeSet<String>,
    ) -> (PublisherStore, ReleasePolicy) {
        let mut spec = build_policy_spec(fix, pair, review_triggers);
        let end = fix
            .policy
            .interval_end_epoch_secs
            .max(live_now_epoch_secs() + 86_400);
        let interval = EffectiveInterval::new(fix.policy.interval_start_epoch_secs, end)
            .expect("live effective interval");
        spec.effective_interval = interval;
        for grant in &mut spec.grants {
            grant.effective_interval = interval;
        }
        let policy = ReleasePolicy::from_spec(spec).expect("valid live policy");
        init_store_with_policy(root, fix, policy, publication_enabled)
    }

    fn verified_admission_json(cut_seed: &str, op_kind: &str) -> serde_json::Value {
        let cut_digest = sha256_hex(format!("cut:{cut_seed}").as_bytes());
        let cov_digest = sha256_hex(format!("coverage:{cut_seed}:{op_kind}").as_bytes());
        let fp_digest = sha256_hex(format!("footprint:{cut_seed}:{op_kind}").as_bytes());
        json!({
            "coverageEstablished": true,
            "coverageDecisionDigest": cov_digest,
            "footprintDigest": fp_digest,
            "operationKind": op_kind,
            "sourceCutDigests": [cut_digest]
        })
    }

    fn verified_admission_for_cut(cut_digest: &str, op_kind: &str) -> serde_json::Value {
        let cov_digest = sha256_hex(format!("coverage:{cut_digest}:{op_kind}").as_bytes());
        let fp_digest = sha256_hex(format!("footprint:{cut_digest}:{op_kind}").as_bytes());
        json!({
            "coverageEstablished": true,
            "coverageDecisionDigest": cov_digest,
            "footprintDigest": fp_digest,
            "operationKind": op_kind,
            "sourceCutDigests": [cut_digest]
        })
    }

    fn build_classified_cli_bundle(
        pair: &CheckedCatalogPair,
        query_spec: &CandidateQuerySpec,
        scope: &str,
        requested_fields: &BTreeSet<String>,
        admission_json: &serde_json::Value,
        result_rows: &[BTreeMap<String, serde_json::Value>],
        label: &str,
        note: Option<&str>,
    ) -> PortableBundleV2 {
        let query_val = serde_json::to_value(&query_spec.query).expect("query json");
        let query_json = canonicalize_value_jcs(&query_val).expect("canon query");
        let query_ir_digest = query_ir_digest_hex(&query_spec.query).expect("query digest");
        let base_catalog_val = serde_json::to_value(pair.base()).expect("base catalog");
        let base_catalog_bytes = canonicalize_value_jcs(&base_catalog_val).expect("canon base");
        let companion_catalog_bytes = pair.companion_canonical_bytes().expect("canon companion");
        let source_cuts = admission_json["sourceCutDigests"].clone();
        let coverage_manifest_bytes = canonicalize_value_jcs(&json!({
            "queryAccess": "established",
            "coverageDecisionDigest": admission_json["coverageDecisionDigest"],
            "footprintDigest": admission_json["footprintDigest"],
            "operationKind": admission_json["operationKind"],
            "sourceCutDigests": source_cuts,
            "queryIrDigest": query_ir_digest,
        }))
        .expect("canon coverage");
        let pinned_json = canonicalize_value_jcs(&json!({
            "label": label,
            "scope": scope,
            "sourceCutDigests": source_cuts,
        }))
        .expect("canon pinned");
        let result_json = canonicalize_value_jcs(&json!({
            "label": label,
            "scope": scope,
            "requestedFields": requested_fields,
            "rows": result_rows,
            "note": note,
        }))
        .expect("canon result");
        let lineage_json = canonicalize_value_jcs(&json!({
            "lineage": [],
            "queryIrDigest": query_ir_digest,
            "sourceCutDigests": source_cuts,
        }))
        .expect("canon lineage");
        let entries = vec![
            BundleEntryInputV2::Embedded {
                path: "query/public.json".to_owned(),
                role: BundleRoleV2::Query,
                bytes: query_json,
            },
            BundleEntryInputV2::Embedded {
                path: "catalog/base.json".to_owned(),
                role: BundleRoleV2::BaseCatalog,
                bytes: base_catalog_bytes,
            },
            BundleEntryInputV2::Embedded {
                path: "catalog/evidence.json".to_owned(),
                role: BundleRoleV2::EvidenceCatalog,
                bytes: companion_catalog_bytes,
            },
            BundleEntryInputV2::Embedded {
                path: "profiles/numeric.json".to_owned(),
                role: BundleRoleV2::NumericProfile,
                bytes: canonicalize_value_jcs(&json!({
                    "numericProfile": query_spec.query.numeric_profile,
                }))
                .expect("canon numeric"),
            },
            BundleEntryInputV2::Embedded {
                path: "profiles/execution.json".to_owned(),
                role: BundleRoleV2::ExecutionProfile,
                bytes: canonicalize_value_jcs(&json!({
                    "executionProfile": query_spec.query.execution_profile,
                }))
                .expect("canon exec"),
            },
            BundleEntryInputV2::Embedded {
                path: "coverage/manifest.json".to_owned(),
                role: BundleRoleV2::CoverageManifest,
                bytes: coverage_manifest_bytes,
            },
            BundleEntryInputV2::Embedded {
                path: "inputs/pinned.json".to_owned(),
                role: BundleRoleV2::PinnedInput,
                bytes: pinned_json,
            },
            BundleEntryInputV2::Embedded {
                path: "expected/result.json".to_owned(),
                role: BundleRoleV2::ExpectedResult,
                bytes: result_json,
            },
            BundleEntryInputV2::Embedded {
                path: "expected/lineage.json".to_owned(),
                role: BundleRoleV2::ExpectedLineage,
                bytes: lineage_json,
            },
        ];
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries,
            BundleLimitsV2::default(),
        )
        .expect("export classified bundle")
    }

    fn build_gate_config(
        fix: &Dc08Fixture,
        enabled: bool,
        allow_restricted_aggregate: bool,
    ) -> ManagedGateConfig {
        let cfg = if enabled {
            ManagedGateConfig::opt_in()
        } else {
            ManagedGateConfig::disabled()
        };
        cfg.with_submitter(
            &fix.authorized_submitter_id,
            SubmitterSecret::new(SUBMITTER_SECRET_RAW),
        )
        .with_audit_access_secret(SubmitterSecret::new(AUDIT_SECRET_RAW))
        .with_operator_secret(SubmitterSecret::new(OPERATOR_SECRET_RAW))
        .with_restricted_aggregate_approved(allow_restricted_aggregate)
    }

    fn build_workbench_session(
        pair: &CheckedCatalogPair,
        export_authorized: bool,
    ) -> (SqlTabSession, InMemoryCutProvider) {
        let mut fields = BTreeMap::new();
        fields.insert(
            "display_name".to_owned(),
            FieldMeta {
                field_id: "display_name".to_owned(),
                quantity_kind: "DisplayName".to_owned(),
                unit: "label".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        );
        fields.insert(
            "public_ward".to_owned(),
            FieldMeta {
                field_id: "public_ward".to_owned(),
                quantity_kind: "WardCode".to_owned(),
                unit: "code".to_owned(),
                currency: None,
                temporal_role: None,
                law: MeasureLaw::NonAdditive,
                additive_across: BTreeSet::new(),
            },
        );
        let relations_meta = BTreeMap::from([(
            "ClinicRoster".to_owned(),
            RelationMeta {
                name: "ClinicRoster".to_owned(),
                grain: vec!["display_name".to_owned()],
                fields,
            },
        )]);
        let session = SqlTabSession {
            identities: WorkbenchIdentities {
                cut_digest: "d".repeat(64),
                catalog_digest: pair.base_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                query_ir_digest: None,
            },
            relations_meta,
            lineage_authorized_scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            export_authorized,
        };
        let row = Row::with_evidence(
            BTreeMap::from([
                (
                    "display_name".to_owned(),
                    Value::String("Ward Alpha".to_owned()),
                ),
                ("public_ward".to_owned(), Value::String("W-01".to_owned())),
            ]),
            vec!["ev:clinic:public-1".to_owned()],
        );
        let mut provider = InMemoryCutProvider::new();
        provider.insert(&"d".repeat(64), "ClinicRoster", vec![row]);
        (session, provider)
    }

    fn build_public_query_ir(field: &str) -> QueryIr {
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Project {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        name: "ClinicRoster".to_owned(),
                        layer: Layer::Silver,
                        schema_digest: None,
                    },
                }),
                fields: vec![ProjectedField {
                    alias: "label".to_owned(),
                    expr: Expr::Field {
                        field_id: field.to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        }
    }

    fn build_candidate_query(dataset_id: &str, field: &str) -> CandidateQuerySpec {
        CandidateQuerySpec {
            dataset_id: dataset_id.to_owned(),
            query: build_public_query_ir(field),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        }
    }

    fn build_auth_request(
        fix: &Dc08Fixture,
        pair: &CheckedCatalogPair,
        mode: ReleaseMode,
        principal: &str,
        audience: &str,
        destination: &str,
        field: &str,
        is_html: bool,
        session_export: SessionExportState,
        overlap_resolution: OverlapResolution,
        history_availability: HistoryAvailability,
        active_review_triggers: BTreeSet<String>,
    ) -> ReleaseAuthRequest {
        let purpose = match mode {
            ReleaseMode::RestrictedAggregate => "purpose.partner-aggregate",
            ReleaseMode::PublicMaterial | ReleaseMode::FullDisclosure => "purpose.public-report",
        };
        let (output_shape, template) = if is_html {
            ("html.inert/v1", "template.html-inert/v1")
        } else {
            ("bundle.portable/v2", "template.ken-v2/v1")
        };
        ReleaseAuthRequest {
            policy_id: fix.policy.policy_id.clone(),
            policy_revision: fix.policy.policy_revision,
            principal: principal.to_owned(),
            audience: audience.to_owned(),
            purpose: purpose.to_owned(),
            destination: destination.to_owned(),
            operation: "export_bundle".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair"),
            provider_namespace: fix.policy.provider_namespace.clone(),
            scope: fix.policy.scope.clone(),
            mode,
            requested_fields: BTreeSet::from([field.to_owned()]),
            requested_relationships: BTreeSet::new(),
            requested_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            output_shape: output_shape.to_owned(),
            template: template.to_owned(),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs: fix.policy.evaluated_at_epoch_secs,
            query_access: QueryAccessState::Established,
            session_export,
            overlap_resolution,
            history_availability,
            active_review_triggers,
        }
    }

    fn build_public_bundle(label: &str, extra_text: Option<&str>) -> PortableBundleV2 {
        let result_json = canonicalize_value_jcs(&json!({
            "label": label,
            "ward": "W-01",
            "note": extra_text.unwrap_or("approved-public-summary"),
        }))
        .expect("canonical json");
        let entries = vec![
            BundleEntryInputV2::Embedded {
                path: "query/public.json".to_owned(),
                role: BundleRoleV2::Query,
                bytes: format!("{{\"label\":\"{label}\"}}").into_bytes(),
            },
            BundleEntryInputV2::Embedded {
                path: "catalog/base.json".to_owned(),
                role: BundleRoleV2::BaseCatalog,
                bytes: b"{\"format\":\"wesley-data-catalog/v2\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                path: "catalog/evidence.json".to_owned(),
                role: BundleRoleV2::EvidenceCatalog,
                bytes: b"{\"format\":\"ken.evidence-catalog/v1\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                path: "profiles/numeric.json".to_owned(),
                role: BundleRoleV2::NumericProfile,
                bytes: b"{\"numericProfile\":\"bunny.exact/v1\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                path: "profiles/execution.json".to_owned(),
                role: BundleRoleV2::ExecutionProfile,
                bytes: b"{\"executionProfile\":\"ken.exec/v1\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                path: "coverage/manifest.json".to_owned(),
                role: BundleRoleV2::CoverageManifest,
                bytes: b"{\"coverage\":\"established\"}".to_vec(),
            },
            BundleEntryInputV2::Embedded {
                path: "inputs/pinned.json".to_owned(),
                role: BundleRoleV2::PinnedInput,
                bytes: format!("{{\"pinned\":\"{label}\"}}").into_bytes(),
            },
            BundleEntryInputV2::Embedded {
                path: "expected/result.json".to_owned(),
                role: BundleRoleV2::ExpectedResult,
                bytes: result_json,
            },
            BundleEntryInputV2::Embedded {
                path: "expected/lineage.json".to_owned(),
                role: BundleRoleV2::ExpectedLineage,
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
        store: Option<&PublisherStore>,
        fix: &Dc08Fixture,
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        history_req: Option<&HistoryQueryRequest>,
        query_spec: &CandidateQuerySpec,
        label: &str,
        is_html: bool,
        planted_marker: Option<&str>,
        protected_markers: BTreeSet<String>,
    ) -> StagingOutcome {
        let mut registry = TrustedPolicyRegistry::new([fix.policy.issuer_id.clone()]);
        registry.register_policy(policy.clone()).expect("register");
        let authorizer = ReleaseAuthorizer::new(registry);
        let prior_releases = match (store, history_req) {
            (Some(s), Some(hreq)) => {
                let snap = s.read_snapshot().expect("snapshot for staging");
                match resolve_history_snapshot(snap.overlap_index(), snap.ledger(), hreq)
                    .expect("resolve history")
                {
                    HistoryResolutionOutcome::Resolved(h) => h.prior_release_summaries(),
                    HistoryResolutionOutcome::Blocked { .. } => Vec::new(),
                }
            }
            _ => Vec::new(),
        };
        let context = DisclosureContext {
            prior_releases,
            auxiliary_associations: Vec::new(),
            trusted_association_labels: BTreeMap::new(),
        };
        let disclosure = DisclosureClassifier::new()
            .evaluate(pair, &authorizer, auth_req, query_spec, &context)
            .expect("disclosure eval");
        let bundle = build_public_bundle(label, planted_marker);
        let (target, renderer) = if is_html {
            let shell = HtmlShellSpec {
                title: format!("KEN Managed Report {label}"),
                shell_version: "ken.shell-inert/v1".to_owned(),
                static_summary: planted_marker
                    .unwrap_or("Approved managed summary")
                    .to_owned(),
            };
            let renderer = RendererApproval {
                template_id: "template.html-inert/v1".to_owned(),
                output_shape: "html.inert/v1".to_owned(),
                carrier_kind: StagedCarrierKind::HtmlInertV1,
                approved_shell_version: Some("ken.shell-inert/v1".to_owned()),
                approved_wasm_sha256: None,
                approved_script_sha256_integrity: None,
                approved_style_sha256_integrity: None,
                approved_worker_sha256: None,
                allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
                allow_nested_carriers: false,
                allow_external_entries: false,
            };
            (
                StagingTarget::HtmlInertV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell,
                },
                renderer,
            )
        } else {
            let renderer = RendererApproval {
                template_id: "template.ken-v2/v1".to_owned(),
                output_shape: "bundle.portable/v2".to_owned(),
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
            (StagingTarget::KenBinaryV2, renderer)
        };
        stage_publication(&StagingRequest {
            policy,
            disclosure_decision: &disclosure,
            staged_projection: None,
            bundle: &bundle,
            renderer: &renderer,
            target: &target,
            protected_markers,
            limits: StagingLimits::default(),
        })
        .expect("staging pipeline runs")
    }

    fn stage_candidate_for(
        fix: &Dc08Fixture,
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        query_spec: &CandidateQuerySpec,
        label: &str,
        is_html: bool,
        planted_marker: Option<&str>,
        protected_markers: BTreeSet<String>,
    ) -> StagingOutcome {
        stage_candidate_for_store(
            None,
            fix,
            pair,
            policy,
            auth_req,
            None,
            query_spec,
            label,
            is_html,
            planted_marker,
            protected_markers,
        )
    }

    fn build_restricted_input(fix: &Dc08Fixture, cand_key: &str) -> RestrictedCompositionInput {
        let wt = &fix.restricted_worked_trace;
        let cand = &wt.candidates[cand_key];
        let spec = ProtectionUnitSpec::new(wt.unit_domain.clone(), wt.unit_key_fields.clone())
            .expect("unit spec");
        let min_v: i128 = wt.min_minor_units.parse().unwrap();
        let max_v: i128 = wt.max_minor_units.parse().unwrap();
        let bounds = ExactContributionBounds::new(min_v, max_v).unwrap();
        let records: Vec<ContributionRecord> = cand
            .unit_indices
            .iter()
            .enumerate()
            .map(|(i, &idx)| {
                let u = &wt.units[idx];
                let val: i128 = u.contribution.parse().unwrap();
                ContributionRecord {
                    grain_id: format!("{}.g.{i}", cand.cell_id),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        wt.unit_key_fields[0].clone(),
                        Some(UnitKeyValue::String(u.unit.clone())),
                    )])),
                    contribution_minor_units: val,
                    source_fanout: SourceFanout::None,
                }
            })
            .collect();
        let outcome = resolve_cell_contributions(&CellResolutionRequest {
            cell_id: cand.cell_id.clone(),
            cut_digest: wt.cut_digest.clone(),
            measure_name: wt.measure_name.clone(),
            time_basis: wt.time_basis.clone(),
            unit_spec: spec.clone(),
            min_distinct_units: wt.min_distinct_units,
            bounds,
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            limits: default_limits(),
            records,
        })
        .expect("resolve cell contributions");
        let checked: CheckedCellContributions = match outcome {
            UnitResolutionOutcome::Checked(c) => {
                let expected_sum: i128 = cand.expected_sum.parse().unwrap();
                assert_eq!(c.cell_total_minor_units(), expected_sum);
                *c
            }
            UnitResolutionOutcome::Blocked { reasons, .. } => {
                panic!("expected resolved cell {cand_key}, got blocked: {reasons:?}")
            }
        };
        RestrictedCompositionInput {
            cut_digest: wt.cut_digest.clone(),
            measure_name: wt.measure_name.clone(),
            time_basis: wt.time_basis.clone(),
            unit_spec: spec,
            candidate_cells: vec![CandidateCellComponent::from_checked(
                format!("comp.{cand_key}"),
                CandidateCellRole::Baseline,
                BranchValueBasis::FrozenContributions,
                checked,
            )],
            additional_known_units: Vec::new(),
        }
    }

    fn build_history_request(
        fix: &Dc08Fixture,
        target_audience: &str,
        artifact_name: &str,
    ) -> HistoryQueryRequest {
        HistoryQueryRequest {
            target_audience: target_audience.to_owned(),
            policy_id: fix.policy.policy_id.clone(),
            policy_revision: fix.policy.policy_revision,
            candidate_composition_domain: fix.domains.partner_a_domain.clone(),
            candidate_artifact_name: artifact_name.to_owned(),
            limits: default_limits(),
            watermark_check: HistoryWatermarkCheck::LedgerOnly,
        }
    }

    static EMPTY_LABELS: std::sync::LazyLock<BTreeMap<String, String>> =
        std::sync::LazyLock::new(BTreeMap::new);

    fn build_candidate_input<'a>(
        request_id: &str,
        artifact_name: &str,
        auth_request: &'a ReleaseAuthRequest,
        catalog_pair: &'a CheckedCatalogPair,
        candidate_queries: &'a [CandidateQuerySpec],
        history_request: &'a HistoryQueryRequest,
        staged_candidate: StagedCandidateInput<'a>,
        restricted_composition: Option<&'a RestrictedCompositionInput>,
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
            trusted_association_labels: &EMPTY_LABELS,
            coverage: ReleaseCoverageBinding {
                query_access: QueryAccessState::Established,
                coverage_decision_digest: Some("e".repeat(64)),
                footprint_digest: Some("f".repeat(64)),
                operation_kind: Some("aggregate_query".to_owned()),
            },
            source_cut_digests: BTreeSet::from(["d".repeat(64)]),
            parent_artifact_digest: None,
            scenario_digest: None,
            overlay_digest: None,
            branch_receipt_digest: None,
            staged_projection: None,
            history_request,
            staged_candidate,
            restricted_composition,
            cross_policy_comparison: None,
            non_restricted_witness: None,
            recorded_at_epoch_secs,
        }
    }

    fn assert_no_marker_or_secret_in_text(
        surface_name: &str,
        text: &str,
        markers: &[String],
        secrets: &[&str],
    ) {
        for marker in markers {
            assert!(
                !text.contains(marker.as_str()),
                "redaction violation on {surface_name}: leaked synthetic marker {marker:?} in {text:?}"
            );
        }
        for secret in secrets {
            assert!(
                !text.contains(secret),
                "secret violation on {surface_name}: leaked secret credential in {text:?}"
            );
        }
    }

    fn scan_dir_for_markers_and_secrets(dir: &Path, markers: &[String], secrets: &[&str]) {
        if !dir.exists() {
            return;
        }
        for entry in fs::read_dir(dir).expect("read dir for redaction scan") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            assert_no_marker_or_secret_in_text("temp_filename", &name, markers, secrets);
            if path.is_dir() {
                scan_dir_for_markers_and_secrets(&path, markers, secrets);
            } else if path.is_file() {
                let raw = fs::read(&path).expect("read file for redaction scan");
                let text = String::from_utf8_lossy(&raw);
                assert_no_marker_or_secret_in_text(
                    &format!("file:{}", path.display()),
                    &text,
                    markers,
                    secrets,
                );
            }
        }
    }

    mod golden {
        use super::*;

        #[test]
        fn both_adapters_deliver_identical_approved_ken_bytes_through_single_gate_with_no_earlier_recipient_file()
         {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("golden-ken");

            let cli_store_dir = tmp.path().join("store-cli");
            let wb_store_dir = tmp.path().join("store-wb");
            let bin_store_dir = tmp.path().join("store-bin");

            let live_ts = live_now_epoch_secs();
            let mut live_spec = build_policy_spec(&fix, &pair, BTreeSet::new());
            let live_interval = EffectiveInterval::new(
                fix.policy.interval_start_epoch_secs,
                fix.policy.interval_end_epoch_secs.max(live_ts + 86_400),
            )
            .expect("live effective interval");
            live_spec.effective_interval = live_interval;
            for grant in &mut live_spec.grants {
                grant.effective_interval = live_interval;
            }
            let policy = ReleasePolicy::from_spec(live_spec).expect("valid live policy");

            let (cli_store, _) = init_store_with_policy(&cli_store_dir, &fix, policy.clone(), true);
            let (wb_store, _) = init_store_with_policy(&wb_store_dir, &fix, policy.clone(), true);
            let (_bin_store, _) =
                init_store_with_policy(&bin_store_dir, &fix, policy.clone(), true);

            let dest = &fix.destinations[0];
            let mut auth_req = build_auth_request(
                &fix,
                &pair,
                ReleaseMode::PublicMaterial,
                &fix.authorized_principal,
                &fix.entitled_audience,
                dest,
                "display_name",
                false,
                SessionExportState::Authorized,
                OverlapResolution::Resolved,
                HistoryAvailability::Available,
                BTreeSet::new(),
            );
            auth_req.evaluated_at_epoch_secs = live_ts;
            let query_spec = CandidateQuerySpec {
                dataset_id: "cli.req.golden.ken.001".to_owned(),
                query: QueryIr {
                    version: DATA_QUERY_IR_VERSION.to_owned(),
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    parameters: BTreeMap::new(),
                    root: QueryNode::Project {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                name: "ClinicRoster".to_owned(),
                                layer: Layer::Silver,
                                schema_digest: None,
                            },
                        }),
                        fields: vec![ProjectedField {
                            alias: "display_name".to_owned(),
                            expr: Expr::Field {
                                field_id: "display_name".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        }],
                    },
                },
                hidden_joins: Vec::new(),
                extra_surfaces: vec![
                    ken_bundle::publisher::SurfaceAttachment {
                        logical_location: "artifact.bundle_label".to_owned(),
                        surface_kind: ken_bundle::publisher::SurfaceKind::Metadata,
                        source_fields: BTreeSet::new(),
                        stable_references: BTreeSet::new(),
                        explicit_roles: BTreeSet::from([ken_catalog::EvidenceRole::Public]),
                        association_label: None,
                        unclassified: false,
                    },
                    ken_bundle::publisher::SurfaceAttachment {
                        logical_location: "artifact.bundle_note".to_owned(),
                        surface_kind: ken_bundle::publisher::SurfaceKind::BranchNote,
                        source_fields: BTreeSet::new(),
                        stable_references: BTreeSet::new(),
                        explicit_roles: BTreeSet::from([ken_catalog::EvidenceRole::Public]),
                        association_label: None,
                        unclassified: false,
                    },
                ],
                stable_references: Vec::new(),
            };
            let admission_json = verified_admission_json("golden-ken", "public_projection");
            let golden_rows = vec![BTreeMap::from([(
                "display_name".to_owned(),
                json!("North Clinic"),
            )])];
            let bundle = build_classified_cli_bundle(
                &pair,
                &query_spec,
                &fix.policy.scope,
                &BTreeSet::from(["display_name".to_owned()]),
                &admission_json,
                &golden_rows,
                "golden-ken",
                Some("approved-public-summary"),
            );
            let mut registry = TrustedPolicyRegistry::new([fix.policy.issuer_id.clone()]);
            registry.register_policy(policy.clone()).expect("register");
            let authorizer = ReleaseAuthorizer::new(registry);
            let disclosure = DisclosureClassifier::new()
                .evaluate(
                    &pair,
                    &authorizer,
                    &auth_req,
                    &query_spec,
                    &DisclosureContext::default(),
                )
                .expect("disclosure eval");
            let renderer = RendererApproval {
                template_id: "template.ken-v2/v1".to_owned(),
                output_shape: "bundle.portable/v2".to_owned(),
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
            let staged = match stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &disclosure,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage golden ken")
            {
                StagingOutcome::Staged(c) => *c,
                other @ StagingOutcome::Blocked { .. } => {
                    panic!("expected staged golden ken candidate, got {other:?}")
                }
            };
            let expected_bytes = staged.staged_bytes().to_vec();
            let expected_sha = sha256_hex(&expected_bytes);

            let history_req =
                build_history_request(&fix, &fix.entitled_audience, "golden-report.ken");
            let queries = [query_spec];
            let candidate = build_candidate_input(
                "req.golden.ken.001",
                "golden-report.ken",
                &auth_req,
                &pair,
                &queries,
                &history_req,
                StagedCandidateInput::Staged(&staged),
                None,
                live_ts,
            );

            // 1. Pre-commit abort proves zero recipient-visible file exists before commit.
            let aborted_out = tmp.path().join("recipient-aborted.ken");
            let mut aborted_sink = TracingDeliverySink::with_watched_path(
                AdapterInterface::Cli,
                AtomicFileDeliverySink::new(dest, &aborted_out),
                &aborted_out,
            );
            let mut audit_log = PrivilegedAuditLog::new(SubmitterSecret::new(AUDIT_SECRET_RAW));
            let cli_gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(cli_store.clone()),
                build_gate_config(&fix, true, false),
            );
            let cli_adapter = ManagedCliPublisher::enabled(cli_gate);
            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let aborted = cli_adapter.publish_with_faults(
                &CliManagedPublishRequest {
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: candidate.clone(),
                },
                &FaultPlan::abort_before(CommitStatement::PublishHead),
                &mut aborted_sink,
                &mut audit_log,
            );
            assert_eq!(
                aborted.public_response,
                ManagedPublicResponse::blocked(),
                "pre-commit abort must emit uniform RELEASE_BLOCKED"
            );
            assert!(!aborted_out.exists(), "no earlier recipient-visible file");
            assert_eq!(aborted_sink.trace().total_bytes_written, 0);

            // 2. CLI programmatic adapter delivery.
            let cli_out = tmp.path().join("recipient-cli.ken");
            let mut cli_sink = TracingDeliverySink::with_watched_path(
                AdapterInterface::Cli,
                AtomicFileDeliverySink::new(dest, &cli_out),
                &cli_out,
            );
            let cli_outcome = cli_adapter.publish(
                &CliManagedPublishRequest {
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: candidate.clone(),
                },
                &mut cli_sink,
                &mut audit_log,
            );
            assert!(
                cli_outcome.public_response.is_allowed(),
                "CLI adapter must deliver approved bytes: {:?}",
                cli_outcome.public_response
            );
            assert_eq!(cli_outcome.exit_code, 0);
            assert_eq!(
                cli_sink.trace().recipient_file_existed_before_write,
                Some(false)
            );
            assert_eq!(cli_sink.trace().call_count, 1);

            // 3. Workbench adapter delivery for exact same request subject.
            let (wb_session, _provider) = build_workbench_session(&pair, true);
            let exec_ctx = ExecContext::with_scopes(["ClinicRoster"]);
            let wb_gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(wb_store.clone()),
                build_gate_config(&fix, true, false),
            );
            let wb_adapter = ManagedWorkbenchPublisher::enabled(wb_gate);
            let wb_out = tmp.path().join("recipient-wb.ken");
            let mut wb_sink = TracingDeliverySink::with_watched_path(
                AdapterInterface::WorkbenchPrimaryBundle,
                AtomicFileDeliverySink::new(dest, &wb_out),
                &wb_out,
            );
            let wb_outcome = wb_adapter.publish_export(
                &wb_session,
                &exec_ctx,
                &WorkbenchManagedPublishRequest {
                    action: WorkbenchExportAction::PrimaryBundleExport,
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    candidate,
                },
                &mut wb_sink,
                &mut audit_log,
            );
            assert!(
                wb_outcome.public_response.is_allowed(),
                "Workbench adapter must deliver approved bytes: {:?}",
                wb_outcome.public_response
            );
            assert!(wb_outcome.download_bytes_exposed);
            assert_eq!(
                wb_sink.trace().recipient_file_existed_before_write,
                Some(false)
            );
            assert_eq!(wb_sink.trace().call_count, 1);

            // 4. Both adapters delivered byte-for-byte identical approved payloads.
            let cli_bytes = fs::read(&cli_out).expect("read cli delivered bytes");
            let wb_bytes = fs::read(&wb_out).expect("read workbench delivered bytes");
            assert_eq!(cli_bytes, expected_bytes);
            assert_eq!(wb_bytes, expected_bytes);
            assert_eq!(cli_bytes, wb_bytes);
            assert_eq!(sha256_hex(&cli_bytes), expected_sha);

            // 5. Every successful export has a matching committed DeliveryIntentRecord.
            let cli_snap = cli_store.read_snapshot().expect("cli snapshot");
            let cli_intent_id = cli_outcome
                .committed_intent_id
                .as_deref()
                .expect("committed intent id");
            let cli_intent = cli_snap
                .delivery_intents()
                .get(cli_intent_id)
                .expect("matching committed intent in cli store");
            assert_eq!(cli_intent.final_byte_digest(), expected_sha);
            assert!(matches!(
                cli_intent.state(),
                DeliveryIntentState::Delivered { .. }
            ));

            let wb_snap = wb_store.read_snapshot().expect("wb snapshot");
            let wb_intent_id = wb_outcome
                .committed_intent_id
                .as_deref()
                .expect("wb committed intent id");
            let wb_intent = wb_snap
                .delivery_intents()
                .get(wb_intent_id)
                .expect("matching committed intent in wb store");
            assert_eq!(wb_intent.final_byte_digest(), expected_sha);
            assert!(matches!(
                wb_intent.state(),
                DeliveryIntentState::Delivered { .. }
            ));

            // 6. Real `ken publish submit` CLI binary delivers identical bytes!
            let cfg_path = tmp.path().join("managed-publish-config.json");
            let cred_path = tmp.path().join("submitter.cred");
            let req_path = tmp.path().join("publish-request.json");
            let bin_out = tmp.path().join("recipient-bin.ken");
            let audit_file = tmp.path().join("privileged-audit.jsonl");

            fs::write(&cred_path, format!("{SUBMITTER_SECRET_RAW}\n")).expect("write cred");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": bin_store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json).unwrap())
                .expect("write config");

            let req_json = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.golden.ken.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "golden-report.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": dest,
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json").display().to_string(),
                "companionCatalogPath": repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json").display().to_string(),
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": "golden-ken",
                "bundleNote": "approved-public-summary",
                "protectedMarkers": [],
                "admission": admission_json,
                "resultRows": golden_rows
            });
            fs::write(&req_path, serde_json::to_string_pretty(&req_json).unwrap())
                .expect("write req");

            let output = Command::new(ken_bin())
                .args([
                    "publish",
                    "submit",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--request",
                    req_path.to_str().unwrap(),
                    "--out",
                    bin_out.to_str().unwrap(),
                    "--submitter-credential-file",
                    cred_path.to_str().unwrap(),
                    "--audit-log",
                    audit_file.to_str().unwrap(),
                ])
                .output()
                .expect("run ken publish submit");
            assert!(
                output.status.success(),
                "ken publish submit failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let bin_bytes = fs::read(&bin_out).expect("read binary delivered bytes");
            assert_eq!(bin_bytes, expected_bytes);
            assert_eq!(bin_bytes, wb_bytes);

            // Privileged audit log is unreadable without the separate audit credential.
            let wrong_secret = SubmitterSecret::new(WRONG_SECRET_RAW);
            assert!(matches!(
                audit_log.read_authorized(&wrong_secret),
                Err(GateOperatorError::UnauthorizedAuditAccess)
            ));
            let audit_secret = SubmitterSecret::new(AUDIT_SECRET_RAW);
            let records = audit_log
                .read_authorized(&audit_secret)
                .expect("authorized auditor reads audit log");
            assert!(
                records
                    .iter()
                    .any(|r| matches!(r.reason, PrivilegedAuditReason::Delivered { .. }))
            );

            // File-backed audit log enforces separate audit credential too.
            let loaded_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load config");
            assert!(matches!(
                read_privileged_audit_records_path(
                    &loaded_cfg,
                    &audit_file,
                    &wrong_secret,
                    ManagedPublishLimits::default(),
                ),
                Err(ManagedPublishCliError::Unauthorized)
            ));
            let file_audit_records = read_privileged_audit_records_path(
                &loaded_cfg,
                &audit_file,
                &audit_secret,
                ManagedPublishLimits::default(),
            )
            .expect("authorized audit file read");
            assert_eq!(file_audit_records.len(), 1);
            assert!(matches!(
                file_audit_records[0].reason,
                PrivilegedAuditReason::Delivered { .. }
            ));
        }

        #[test]
        fn both_adapters_deliver_identical_approved_html_bytes_and_preserve_local_inspection() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("golden-html");

            let (cli_store, policy) = init_store(
                &tmp.path().join("store-cli"),
                &fix,
                &pair,
                true,
                BTreeSet::new(),
            );
            let (wb_store, _) = init_store(
                &tmp.path().join("store-wb"),
                &fix,
                &pair,
                true,
                BTreeSet::new(),
            );

            // Verify existing local inspection stays distinct and works cleanly.
            let (wb_session, provider) = build_workbench_session(&pair, true);
            let exec_ctx = ExecContext::with_scopes(["ClinicRoster"]);
            let tab_outcome = wb_session
                .execute_sql_tab(
                    &SqlTabRequest {
                        ir: build_public_query_ir("display_name"),
                        preview_cap: 10,
                        offset: None,
                        budget: ExactBudget::default(),
                        evidence: Vec::new(),
                        required_disjointness_fields: BTreeSet::new(),
                    },
                    &provider,
                    &exec_ctx,
                )
                .expect("local sql tab executes");
            assert!(matches!(
                tab_outcome,
                SqlTabOutcome::Completed {
                    is_complete_derivation: true,
                    ..
                }
            ));
            wb_session
                .authorize_export(&exec_ctx)
                .expect("existing session export contract intact");

            let dest = &fix.destinations[0];
            let auth_req = build_auth_request(
                &fix,
                &pair,
                ReleaseMode::PublicMaterial,
                &fix.authorized_principal,
                &fix.entitled_audience,
                dest,
                "display_name",
                true,
                SessionExportState::Authorized,
                OverlapResolution::Resolved,
                HistoryAvailability::Available,
                BTreeSet::new(),
            );
            let query_spec = build_candidate_query("cand.golden.html", "display_name");
            let staged = match stage_candidate_for(
                &fix,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                "golden-html",
                true,
                None,
                BTreeSet::new(),
            ) {
                StagingOutcome::Staged(c) => *c,
                other @ StagingOutcome::Blocked { .. } => {
                    panic!("expected staged HTML candidate, got {other:?}")
                }
            };
            let history_req =
                build_history_request(&fix, &fix.entitled_audience, "golden-report.html");
            let queries = [query_spec];
            let candidate = build_candidate_input(
                "req.golden.html.001",
                "golden-report.html",
                &auth_req,
                &pair,
                &queries,
                &history_req,
                StagedCandidateInput::Staged(&staged),
                None,
                fix.policy.evaluated_at_epoch_secs,
            );

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let mut audit_log = PrivilegedAuditLog::new(SubmitterSecret::new(AUDIT_SECRET_RAW));

            let cli_adapter = ManagedCliPublisher::enabled(ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(cli_store),
                build_gate_config(&fix, true, false),
            ));
            let wb_adapter = ManagedWorkbenchPublisher::enabled(ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(wb_store),
                build_gate_config(&fix, true, false),
            ));

            let mut cli_sink =
                TracingDeliverySink::new(AdapterInterface::Cli, InstrumentedSink::new(dest));
            let mut wb_sink = TracingDeliverySink::new(
                AdapterInterface::WorkbenchPrimaryHtml,
                InstrumentedSink::new(dest),
            );

            let cli_res = cli_adapter.publish(
                &CliManagedPublishRequest {
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: candidate.clone(),
                },
                &mut cli_sink,
                &mut audit_log,
            );
            let wb_res = wb_adapter.publish_export(
                &wb_session,
                &exec_ctx,
                &WorkbenchManagedPublishRequest {
                    action: WorkbenchExportAction::PrimaryHtmlExport,
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    candidate,
                },
                &mut wb_sink,
                &mut audit_log,
            );

            assert!(cli_res.public_response.is_allowed());
            assert!(wb_res.public_response.is_allowed());
            let cli_bytes = cli_sink
                .inner()
                .accepted_bytes_for_request("req.golden.html.001")
                .expect("cli html bytes");
            let wb_bytes = wb_sink
                .inner()
                .accepted_bytes_for_request("req.golden.html.001")
                .expect("wb html bytes");
            assert_eq!(cli_bytes, wb_bytes);
            assert_eq!(cli_bytes, staged.staged_bytes());
        }

        #[test]
        fn explicit_restricted_aggregate_opt_in_and_operator_recovery_and_rollback_preserve_ledger()
        {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("golden-restricted-rollback");
            let store_dir = tmp.path().join("store");
            let (store, policy) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let dest = &fix.destinations[1];
            let auth_req = build_auth_request(
                &fix,
                &pair,
                ReleaseMode::RestrictedAggregate,
                &fix.authorized_principal,
                &fix.entitled_audience,
                dest,
                "display_name",
                false,
                SessionExportState::Authorized,
                OverlapResolution::Resolved,
                HistoryAvailability::Available,
                BTreeSet::new(),
            );
            let query_spec = build_candidate_query("cand.restricted.a", "display_name");
            let staged = match stage_candidate_for(
                &fix,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                "restricted-a",
                false,
                None,
                BTreeSet::new(),
            ) {
                StagingOutcome::Staged(c) => *c,
                other @ StagingOutcome::Blocked { .. } => {
                    panic!("expected staged restricted candidate, got {other:?}")
                }
            };
            let restricted_input = build_restricted_input(&fix, "A");
            let history_req =
                build_history_request(&fix, &fix.entitled_audience, "restricted-a.ken");
            let queries = [query_spec];
            let candidate = build_candidate_input(
                "req.restricted.a.001",
                "restricted-a.ken",
                &auth_req,
                &pair,
                &queries,
                &history_req,
                StagedCandidateInput::Staged(&staged),
                Some(&restricted_input),
                fix.policy.evaluated_at_epoch_secs,
            );

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let operator_secret = SubmitterSecret::new(OPERATOR_SECRET_RAW);
            let wrong_secret = SubmitterSecret::new(WRONG_SECRET_RAW);
            let mut audit_log = PrivilegedAuditLog::new(SubmitterSecret::new(AUDIT_SECRET_RAW));

            // 1. Without explicit restricted-aggregate opt-in, gate MUST block with RELEASE_BLOCKED.
            let gate_no_opt_in = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                build_gate_config(&fix, true, false),
            );
            let cli_no_opt_in = ManagedCliPublisher::enabled(gate_no_opt_in);
            let mut sink_blocked = InstrumentedSink::new(dest);
            let blocked = cli_no_opt_in.publish(
                &CliManagedPublishRequest {
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: candidate.clone(),
                },
                &mut sink_blocked,
                &mut audit_log,
            );
            assert_eq!(blocked.public_response, ManagedPublicResponse::blocked());
            assert_eq!(sink_blocked.total_bytes_written(), 0);

            // 2. With explicit separate operator opt-in, delivery succeeds and records exposures.
            let gate_opted_in = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                build_gate_config(&fix, true, true),
            );
            let cli_opted_in = ManagedCliPublisher::enabled(gate_opted_in.clone());
            let mut sink_ok = InstrumentedSink::new(dest);
            let ok = cli_opted_in.publish(
                &CliManagedPublishRequest {
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate,
                },
                &mut sink_ok,
                &mut audit_log,
            );
            assert!(ok.public_response.is_allowed());
            let exposures_before_rollback = store.read_snapshot().unwrap().total_exposure_count();
            assert!(exposures_before_rollback >= 1);

            // 3. Unauthorized operator cannot recover or rollback.
            assert!(matches!(
                gate_opted_in.reconcile_as_operator(&wrong_secret),
                Err(GateOperatorError::UnauthorizedOperator)
            ));
            assert!(matches!(
                gate_opted_in.rollback_as_operator(&wrong_secret),
                Err(GateOperatorError::UnauthorizedOperator)
            ));

            // 4. Authorized operator reconciles and rolls back -> future handoff disabled, ledger preserved!
            let rec = gate_opted_in
                .reconcile_as_operator(&operator_secret)
                .expect("authorized recovery succeeds");
            assert_eq!(rec.total_exposure_count, exposures_before_rollback);
            assert_eq!(rec.delivered_intents().len(), 1);

            gate_opted_in
                .rollback_as_operator(&operator_secret)
                .expect("authorized rollback succeeds");
            let post_rollback_snap = store.read_snapshot().unwrap();
            assert!(!post_rollback_snap.publication_enabled());
            assert_eq!(
                post_rollback_snap.total_exposure_count(),
                exposures_before_rollback,
                "rollback must preserve entire exposure ledger"
            );

            // New candidate after rollback is blocked with RELEASE_BLOCKED and 0 bytes.
            let candidate_after_rollback = build_candidate_input(
                "req.restricted.after-rollback",
                "restricted-after-rollback.ken",
                &auth_req,
                &pair,
                &queries,
                &history_req,
                StagedCandidateInput::Staged(&staged),
                Some(&restricted_input),
                fix.policy.evaluated_at_epoch_secs,
            );
            let mut sink_after = InstrumentedSink::new(dest);
            let blocked_after = cli_opted_in.publish(
                &CliManagedPublishRequest {
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate: candidate_after_rollback,
                },
                &mut sink_after,
                &mut audit_log,
            );
            assert_eq!(
                blocked_after.public_response,
                ManagedPublicResponse::blocked()
            );
            assert_eq!(sink_after.total_bytes_written(), 0);
        }
    }

    mod boundary {
        use super::*;

        type RefusalScenario<'a> = (
            &'a str,
            ReleaseAuthRequest,
            &'a str,
            bool,
            bool,
            bool,
            Option<String>,
        );

        #[test]
        fn denial_and_review_emit_uniform_release_blocked_across_both_adapters_with_zero_marker_leakage()
         {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-uniform-refusal");

            let (store, policy) = init_store(
                &tmp.path().join("store"),
                &fix,
                &pair,
                true,
                BTreeSet::from([
                    "trigger.manual-audit".to_owned(),
                    format!("trigger.{}", fix.synthetic_markers[5]),
                ]),
            );
            let gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store),
                build_gate_config(&fix, true, false),
            );
            let cli_adapter = ManagedCliPublisher::enabled(gate.clone());
            let wb_adapter = ManagedWorkbenchPublisher::enabled(gate);

            let (wb_session_ok, _) = build_workbench_session(&pair, true);
            let (wb_session_denied, _) = build_workbench_session(&pair, false);
            let exec_ctx = ExecContext::with_scopes(["ClinicRoster"]);

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let wrong_secret = SubmitterSecret::new(WRONG_SECRET_RAW);
            let audit_secret = SubmitterSecret::new(AUDIT_SECRET_RAW);
            let secrets = [
                SUBMITTER_SECRET_RAW,
                AUDIT_SECRET_RAW,
                OPERATOR_SECRET_RAW,
                WRONG_SECRET_RAW,
            ];
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            let dest = &fix.destinations[0];

            let scenarios: Vec<RefusalScenario<'_>> = vec![
                (
                    "deny_missing_export_grant_unentitled_audience",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.unentitled_audience,
                        dest,
                        "display_name",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    true,
                    true,
                    Some(fix.synthetic_markers[0].clone()),
                ),
                (
                    "deny_forbidden_field",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "diagnosis_code",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    true,
                    true,
                    Some(fix.synthetic_markers[1].clone()),
                ),
                (
                    "review_unknown_classification",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "mystery_flag",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    true,
                    true,
                    None,
                ),
                (
                    "review_missing_history",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "display_name",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Missing,
                        BTreeSet::new(),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    true,
                    true,
                    None,
                ),
                (
                    "review_unresolved_overlap",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "display_name",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Unresolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    true,
                    true,
                    None,
                ),
                (
                    "review_active_trigger",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "display_name",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::from([format!("trigger.{}", fix.synthetic_markers[5])]),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    true,
                    true,
                    None,
                ),
                (
                    "deny_planted_marker_in_html_fallback",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "display_name",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    true,
                    true,
                    Some(fix.synthetic_markers[6].clone()),
                ),
                (
                    "deny_session_export_refused",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "display_name",
                        true,
                        SessionExportState::Denied,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    false,
                    true,
                    Some(fix.synthetic_markers[7].clone()),
                ),
                (
                    "deny_unauthorized_submitter",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "display_name",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                    ),
                    &fix.unauthorized_submitter_id,
                    false,
                    true,
                    true,
                    Some(fix.synthetic_markers[9].clone()),
                ),
                (
                    "deny_disabled_opt_in_gate",
                    build_auth_request(
                        &fix,
                        &pair,
                        ReleaseMode::PublicMaterial,
                        &fix.authorized_principal,
                        &fix.entitled_audience,
                        dest,
                        "display_name",
                        true,
                        SessionExportState::Authorized,
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                    ),
                    &fix.authorized_submitter_id,
                    true,
                    true,
                    false,
                    Some(fix.synthetic_markers[10].clone()),
                ),
            ];

            let expected_cli_json = format!(
                "{{\"code\":\"{}\",\"status\":\"blocked\"}}",
                fix.public_refusal_code
            );
            let mut witness_count = 0usize;

            for (
                idx,
                (
                    case_id,
                    auth_req,
                    submitter_id,
                    use_valid_secret,
                    session_ok,
                    gate_enabled,
                    marker,
                ),
            ) in scenarios.into_iter().enumerate()
            {
                let field = auth_req
                    .requested_fields
                    .iter()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| "display_name".to_owned());
                let query_spec = build_candidate_query(&format!("cand.{case_id}"), &field);
                let marker_set = marker.iter().cloned().collect::<BTreeSet<_>>();
                let staging_outcome = marker.as_ref().map(|_| {
                    stage_candidate_for(
                        &fix,
                        &pair,
                        &policy,
                        &auth_req,
                        &query_spec,
                        case_id,
                        true,
                        marker.as_deref(),
                        marker_set,
                    )
                });
                let staged_input = match &staging_outcome {
                    Some(StagingOutcome::Staged(c)) => StagedCandidateInput::Staged(c),
                    Some(blocked @ StagingOutcome::Blocked { .. }) => {
                        StagedCandidateInput::Blocked(blocked)
                    }
                    None => StagedCandidateInput::NotReached,
                };

                let history_req =
                    build_history_request(&fix, &auth_req.audience, &format!("{case_id}.html"));
                let queries = [query_spec];
                let candidate = build_candidate_input(
                    &format!("req.boundary.{idx}.{case_id}"),
                    &format!("{case_id}.html"),
                    &auth_req,
                    &pair,
                    &queries,
                    &history_req,
                    staged_input,
                    None,
                    fix.policy.evaluated_at_epoch_secs,
                );

                let cred = if use_valid_secret {
                    &submitter_secret
                } else {
                    &wrong_secret
                };

                let recipient_dir = tmp.path().join("recipient");
                fs::create_dir_all(&recipient_dir).expect("create recipient dir");
                let cli_out_path = recipient_dir.join(format!("cli-blocked-{idx}.html"));
                let wb_out_path = recipient_dir.join(format!("wb-blocked-{idx}.html"));
                let mut cli_sink = AtomicFileDeliverySink::new(dest, &cli_out_path);
                let mut wb_sink = AtomicFileDeliverySink::new(dest, &wb_out_path);

                let cli_disabled = ManagedCliPublisher::disabled();
                let wb_disabled = ManagedWorkbenchPublisher::disabled();

                let cli_res = if gate_enabled {
                    cli_adapter.publish(
                        &CliManagedPublishRequest {
                            submitter_id: submitter_id.to_owned(),
                            submitter_credential: cred,
                            session_export: if session_ok {
                                SessionExportState::Authorized
                            } else {
                                SessionExportState::Denied
                            },
                            candidate: candidate.clone(),
                        },
                        &mut cli_sink,
                        &mut audit_log,
                    )
                } else {
                    cli_disabled.publish(
                        &CliManagedPublishRequest {
                            submitter_id: submitter_id.to_owned(),
                            submitter_credential: cred,
                            session_export: SessionExportState::Authorized,
                            candidate: candidate.clone(),
                        },
                        &mut cli_sink,
                        &mut audit_log,
                    )
                };

                let wb_session = if session_ok {
                    &wb_session_ok
                } else {
                    &wb_session_denied
                };
                let wb_res = if gate_enabled {
                    wb_adapter.publish_export(
                        wb_session,
                        &exec_ctx,
                        &WorkbenchManagedPublishRequest {
                            action: WorkbenchExportAction::PrimaryHtmlExport,
                            submitter_id: submitter_id.to_owned(),
                            submitter_credential: cred,
                            candidate,
                        },
                        &mut wb_sink,
                        &mut audit_log,
                    )
                } else {
                    wb_disabled.publish_export(
                        wb_session,
                        &exec_ctx,
                        &WorkbenchManagedPublishRequest {
                            action: WorkbenchExportAction::PrimaryHtmlExport,
                            submitter_id: submitter_id.to_owned(),
                            submitter_credential: cred,
                            candidate,
                        },
                        &mut wb_sink,
                        &mut audit_log,
                    )
                };

                assert_eq!(
                    cli_res.public_response,
                    ManagedPublicResponse::blocked(),
                    "CLI refusal must be uniform RELEASE_BLOCKED for {case_id}"
                );
                assert_eq!(
                    cli_res.stdout_json, expected_cli_json,
                    "CLI stdout JSON must be byte-identical across all refusals ({case_id})"
                );
                assert_eq!(cli_res.exit_code, 1);
                assert_eq!(
                    wb_res.public_response,
                    ManagedPublicResponse::blocked(),
                    "Workbench refusal must be uniform RELEASE_BLOCKED for {case_id}"
                );
                assert!(!wb_res.download_bytes_exposed);
                assert_eq!(wb_res.html_fallback_notice, RELEASE_BLOCKED_CODE);

                assert_eq!(cli_sink.bytes_written_total(), 0);
                assert_eq!(wb_sink.bytes_written_total(), 0);
                assert!(!cli_out_path.exists());
                assert!(!wb_out_path.exists());

                let cli_log_json = serde_json::to_string(&cli_res.public_log).unwrap();
                let wb_log_json = serde_json::to_string(&wb_res.public_log).unwrap();
                let wb_resp_json = serde_json::to_string(&wb_res.public_response).unwrap();
                for (surface, text) in [
                    ("cli_stdout", cli_res.stdout_json.as_str()),
                    ("cli_public_log", cli_log_json.as_str()),
                    ("wb_public_resp", wb_resp_json.as_str()),
                    ("wb_public_log", wb_log_json.as_str()),
                    ("wb_html_fallback", wb_res.html_fallback_notice.as_str()),
                ] {
                    assert_no_marker_or_secret_in_text(
                        surface,
                        text,
                        &fix.synthetic_markers,
                        &secrets,
                    );
                    assert!(
                        !text.contains("diagnosis_code")
                            && !text.contains("mystery_flag")
                            && !text.contains("trigger.manual-audit")
                            && !text.contains("deny")
                            && !text.contains("review"),
                        "public surface {surface} leaked protected cause/verdict in {case_id}: {text}"
                    );
                }

                witness_count += 1;
            }

            assert_eq!(witness_count, 10, "non-zero refusal witness count");

            // Scan recipient directory AND store/tmp ephemeral staging directory for any leaked marker or stray temp files.
            scan_dir_for_markers_and_secrets(
                &tmp.path().join("recipient"),
                &fix.synthetic_markers,
                &secrets,
            );
            scan_dir_for_markers_and_secrets(
                &tmp.path().join("store").join("tmp"),
                &fix.synthetic_markers,
                &secrets,
            );

            assert!(matches!(
                audit_log.read_authorized(&wrong_secret),
                Err(GateOperatorError::UnauthorizedAuditAccess)
            ));
            let audit_entries = audit_log
                .read_authorized(&audit_secret)
                .expect("authorized auditor reads full causes");
            assert_eq!(audit_entries.len(), witness_count * 2);
            let audit_json = serde_json::to_string(audit_entries).unwrap();
            for secret in &secrets {
                assert!(
                    !audit_json.contains(secret),
                    "privileged audit log must never store raw credential secrets"
                );
            }
            assert!(
                audit_entries
                    .iter()
                    .any(|e| matches!(e.reason, PrivilegedAuditReason::ReleaseDenied { .. }))
            );
            assert!(audit_entries.iter().any(|e| matches!(
                e.reason,
                PrivilegedAuditReason::ReleaseReviewRequired { .. }
            )));
            assert!(audit_entries.iter().any(|e| matches!(
                e.reason,
                PrivilegedAuditReason::UnauthorizedSubmitter { .. }
            )));
            assert!(audit_entries.iter().any(|e| matches!(
                e.reason,
                PrivilegedAuditReason::SessionExportNotAuthorized { .. }
            )));
            assert!(
                audit_entries
                    .iter()
                    .any(|e| matches!(e.reason, PrivilegedAuditReason::ManagedPublishingDisabled))
            );
        }

        #[test]
        fn secondary_workbench_export_buttons_cannot_bypass_session_auth_or_composition_accounting()
        {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-secondary-buttons");
            let (store, policy) = init_store(
                &tmp.path().join("store"),
                &fix,
                &pair,
                true,
                BTreeSet::new(),
            );
            let gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                build_gate_config(&fix, true, true),
            );
            let wb_adapter = ManagedWorkbenchPublisher::enabled(gate);

            let (session_ok, _) = build_workbench_session(&pair, true);
            let (session_denied, _) = build_workbench_session(&pair, false);
            let exec_ctx = ExecContext::with_scopes(["ClinicRoster"]);
            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let mut audit_log = PrivilegedAuditLog::new(SubmitterSecret::new(AUDIT_SECRET_RAW));
            let dest = &fix.destinations[1];

            let auth_req = build_auth_request(
                &fix,
                &pair,
                ReleaseMode::RestrictedAggregate,
                &fix.authorized_principal,
                &fix.entitled_audience,
                dest,
                "display_name",
                false,
                SessionExportState::Authorized,
                OverlapResolution::Resolved,
                HistoryAvailability::Available,
                BTreeSet::new(),
            );
            let query_spec = build_candidate_query("cand.sec.comp", "display_name");
            let history_req = build_history_request(&fix, &fix.entitled_audience, "sec-export.ken");
            let staged_a = match stage_candidate_for_store(
                Some(&store),
                &fix,
                &pair,
                &policy,
                &auth_req,
                Some(&history_req),
                &query_spec,
                "sec-a",
                false,
                None,
                BTreeSet::new(),
            ) {
                StagingOutcome::Staged(c) => *c,
                other @ StagingOutcome::Blocked { .. } => panic!("expected staged A: {other:?}"),
            };

            let comp_in_a = build_restricted_input(&fix, "A");
            let comp_in_b = build_restricted_input(&fix, "B");
            let comp_in_c = build_restricted_input(&fix, "C");

            let queries = [query_spec];

            for action in WorkbenchExportAction::ALL {
                let mut sink = InstrumentedSink::new(dest);
                let cand = build_candidate_input(
                    &format!(
                        "req.sec.denied-session.{}",
                        action.adapter_interface().as_str()
                    ),
                    "sec-denied.ken",
                    &auth_req,
                    &pair,
                    &queries,
                    &history_req,
                    StagedCandidateInput::Staged(&staged_a),
                    Some(&comp_in_a),
                    fix.policy.evaluated_at_epoch_secs,
                );
                let res = wb_adapter.publish_export(
                    &session_denied,
                    &exec_ctx,
                    &WorkbenchManagedPublishRequest {
                        action,
                        submitter_id: fix.authorized_submitter_id.clone(),
                        submitter_credential: &submitter_secret,
                        candidate: cand,
                    },
                    &mut sink,
                    &mut audit_log,
                );
                assert_eq!(res.public_response, ManagedPublicResponse::blocked());
                assert!(!res.download_bytes_exposed);
                assert_eq!(sink.total_bytes_written(), 0);
            }

            let mut sink_a = InstrumentedSink::new(dest);
            let res_a = wb_adapter.publish_export(
                &session_ok,
                &exec_ctx,
                &WorkbenchManagedPublishRequest {
                    action: WorkbenchExportAction::PrimaryBundleExport,
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    candidate: build_candidate_input(
                        "req.sec.allow.a",
                        "a.ken",
                        &auth_req,
                        &pair,
                        &queries,
                        &history_req,
                        StagedCandidateInput::Staged(&staged_a),
                        Some(&comp_in_a),
                        fix.policy.evaluated_at_epoch_secs,
                    ),
                },
                &mut sink_a,
                &mut audit_log,
            );
            assert!(res_a.public_response.is_allowed());

            // Stage B against the live store snapshot now containing A's exposure.
            let staged_b = match stage_candidate_for_store(
                Some(&store),
                &fix,
                &pair,
                &policy,
                &auth_req,
                Some(&history_req),
                &queries[0],
                "sec-b",
                false,
                None,
                BTreeSet::new(),
            ) {
                StagingOutcome::Staged(c) => *c,
                other @ StagingOutcome::Blocked { .. } => panic!("expected staged B: {other:?}"),
            };

            let mut sink_b = InstrumentedSink::new(dest);
            let res_b = wb_adapter.publish_export(
                &session_ok,
                &exec_ctx,
                &WorkbenchManagedPublishRequest {
                    action: WorkbenchExportAction::SecondaryTableDownload,
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    candidate: build_candidate_input(
                        "req.sec.allow.b",
                        "b.ken",
                        &auth_req,
                        &pair,
                        &queries,
                        &history_req,
                        StagedCandidateInput::Staged(&staged_b),
                        Some(&comp_in_b),
                        fix.policy.evaluated_at_epoch_secs,
                    ),
                },
                &mut sink_b,
                &mut audit_log,
            );
            assert!(
                res_b.public_response.is_allowed(),
                "res_b unexpectedly blocked; audit={:?}",
                audit_log
                    .read_authorized(&SubmitterSecret::new(AUDIT_SECRET_RAW))
                    .unwrap()
                    .last()
            );

            // Stage C against the live store snapshot now containing A and B.
            let staged_c = match stage_candidate_for_store(
                Some(&store),
                &fix,
                &pair,
                &policy,
                &auth_req,
                Some(&history_req),
                &queries[0],
                "sec-c",
                false,
                None,
                BTreeSet::new(),
            ) {
                StagingOutcome::Staged(c) => *c,
                other @ StagingOutcome::Blocked { .. } => panic!("expected staged C: {other:?}"),
            };

            for action in WorkbenchExportAction::ALL {
                let mut sink_c = InstrumentedSink::new(dest);
                let res_c = wb_adapter.publish_export(
                    &session_ok,
                    &exec_ctx,
                    &WorkbenchManagedPublishRequest {
                        action,
                        submitter_id: fix.authorized_submitter_id.clone(),
                        submitter_credential: &submitter_secret,
                        candidate: build_candidate_input(
                            &format!("req.sec.deny.c.{}", action.adapter_interface().as_str()),
                            "c.ken",
                            &auth_req,
                            &pair,
                            &queries,
                            &history_req,
                            StagedCandidateInput::Staged(&staged_c),
                            Some(&comp_in_c),
                            fix.policy.evaluated_at_epoch_secs,
                        ),
                    },
                    &mut sink_c,
                    &mut audit_log,
                );
                assert_eq!(
                    res_c.public_response,
                    ManagedPublicResponse::blocked(),
                    "action {action:?} must not bypass composition accounting"
                );
                assert!(!res_c.download_bytes_exposed);
                assert_eq!(sink_c.total_bytes_written(), 0);
            }
        }

        #[test]
        fn offline_reader_has_zero_authority_to_approve_publication_or_spend_budget() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-offline-reader");
            let (store, policy) = init_store(
                &tmp.path().join("store"),
                &fix,
                &pair,
                true,
                BTreeSet::new(),
            );
            let gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                build_gate_config(&fix, true, false),
            );
            let dest = &fix.destinations[0];
            let auth_req = build_auth_request(
                &fix,
                &pair,
                ReleaseMode::PublicMaterial,
                &fix.authorized_principal,
                &fix.entitled_audience,
                dest,
                "display_name",
                false,
                SessionExportState::Authorized,
                OverlapResolution::Resolved,
                HistoryAvailability::Available,
                BTreeSet::new(),
            );
            let query_spec = build_candidate_query("cand.offline", "display_name");
            let staged = match stage_candidate_for(
                &fix,
                &pair,
                &policy,
                &auth_req,
                &query_spec,
                "offline-attempt",
                false,
                None,
                BTreeSet::new(),
            ) {
                StagingOutcome::Staged(c) => *c,
                other @ StagingOutcome::Blocked { .. } => panic!("expected staged: {other:?}"),
            };
            let history_req = build_history_request(&fix, &fix.entitled_audience, "offline.ken");
            let queries = [query_spec];
            let candidate = build_candidate_input(
                "req.offline.reader.attempt",
                "offline.ken",
                &auth_req,
                &pair,
                &queries,
                &history_req,
                StagedCandidateInput::Staged(&staged),
                None,
                fix.policy.evaluated_at_epoch_secs,
            );

            let before_gen = store.read_snapshot().unwrap().generation();
            let before_exposures = store.read_snapshot().unwrap().total_exposure_count();
            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let audit_secret = SubmitterSecret::new(AUDIT_SECRET_RAW);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
            let mut sink = InstrumentedSink::new(dest);

            let outcome = gate.submit_and_deliver(
                &ManagedSubmission {
                    interface: AdapterInterface::OfflineReader,
                    submitter_id: fix.authorized_submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    candidate,
                },
                &mut sink,
                &mut audit_log,
            );

            assert_eq!(outcome.public_response, ManagedPublicResponse::blocked());
            assert_eq!(sink.total_bytes_written(), 0);
            assert_eq!(store.read_snapshot().unwrap().generation(), before_gen);
            assert_eq!(
                store.read_snapshot().unwrap().total_exposure_count(),
                before_exposures
            );
            let audits = audit_log.read_authorized(&audit_secret).unwrap();
            assert!(matches!(
                audits.last().map(|r| &r.reason),
                Some(PrivilegedAuditReason::OfflineReaderAuthorityRefused)
            ));
        }

        #[test]
        fn cli_file_io_rejects_symlinks_fifos_overwrites_and_oversized_files_without_leaking_markers()
         {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-file-io");
            let store_dir = tmp.path().join("store");
            let (_store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let real_cfg = tmp.path().join("real-config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&real_cfg, serde_json::to_string(&cfg_json).unwrap()).unwrap();

            let tiny_limits = ManagedPublishLimits {
                max_config_bytes: 16,
                max_credential_bytes: 8,
                ..ManagedPublishLimits::default()
            };
            assert!(matches!(
                load_managed_publish_config_path(&real_cfg, tiny_limits),
                Err(ManagedPublishCliError::LimitExceeded { .. })
            ));

            let cred_path = tmp.path().join("cred.txt");
            fs::write(&cred_path, SUBMITTER_SECRET_RAW).unwrap();
            assert!(matches!(
                load_secret_credential_path(&cred_path, tiny_limits),
                Err(ManagedPublishCliError::LimitExceeded { .. })
            ));

            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;

                let sym_cfg = tmp.path().join("symlink-config.json");
                symlink(&real_cfg, &sym_cfg).unwrap();
                assert!(matches!(
                    load_managed_publish_config_path(&sym_cfg, ManagedPublishLimits::default()),
                    Err(ManagedPublishCliError::UnsafePath { .. })
                ));

                let sym_cred = tmp.path().join("symlink-cred.txt");
                symlink(&cred_path, &sym_cred).unwrap();
                assert!(matches!(
                    load_secret_credential_path(&sym_cred, ManagedPublishLimits::default()),
                    Err(ManagedPublishCliError::UnsafePath { .. })
                ));

                let fifo_path = tmp.path().join("config.fifo");
                let mkfifo_status = Command::new("mkfifo")
                    .arg(&fifo_path)
                    .status()
                    .expect("run mkfifo");
                assert!(mkfifo_status.success());
                assert!(matches!(
                    load_managed_publish_config_path(&fifo_path, ManagedPublishLimits::default()),
                    Err(ManagedPublishCliError::UnsafePath { .. })
                ));

                let sentinel = tmp.path().join("existing-recipient.ken");
                fs::write(&sentinel, b"DO-NOT-OVERWRITE").unwrap();
                let mut existing_sink =
                    AtomicFileDeliverySink::new(&fix.destinations[0], &sentinel);
                let payload = b"committed-payload";
                let digest = sha256_hex(payload);
                let req = ken_bundle::publisher::SinkDeliveryRequest {
                    intent_id: "intent.test",
                    request_id: "req.test",
                    destination: &fix.destinations[0],
                    attempt_number: 1,
                    final_byte_digest: &digest,
                    bytes: payload,
                };
                let existing_res = ken_bundle::publisher::DeliverySink::write_committed_bytes(
                    &mut existing_sink,
                    &req,
                );
                assert!(!matches!(
                    existing_res,
                    ken_bundle::publisher::SinkWriteOutcome::Accepted { .. }
                ));
                assert_eq!(fs::read(&sentinel).unwrap(), b"DO-NOT-OVERWRITE");

                let sym_out = tmp.path().join("symlink-out.ken");
                symlink(&sentinel, &sym_out).unwrap();
                let mut sym_sink = AtomicFileDeliverySink::new(&fix.destinations[0], &sym_out);
                let sym_res =
                    ken_bundle::publisher::DeliverySink::write_committed_bytes(&mut sym_sink, &req);
                assert!(!matches!(
                    sym_res,
                    ken_bundle::publisher::SinkWriteOutcome::Accepted { .. }
                ));
                assert_eq!(fs::read(&sentinel).unwrap(), b"DO-NOT-OVERWRITE");
            }
        }

        #[test]
        fn stress_all_destinations_statuses_interfaces_and_synthetic_markers_redaction_scan() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-stress-matrix");
            let (store, policy) = init_store(
                &tmp.path().join("store"),
                &fix,
                &pair,
                true,
                BTreeSet::from(["trigger.stress".to_owned()]),
            );
            let gate = ManagedPublicationGate::new(
                PublisherDeliveryWorker::new(store.clone()),
                build_gate_config(&fix, true, false),
            );
            let cli_adapter = ManagedCliPublisher::enabled(gate.clone());
            let wb_adapter = ManagedWorkbenchPublisher::enabled(gate.clone());
            let (wb_session_ok, _) = build_workbench_session(&pair, true);
            let exec_ctx = ExecContext::with_scopes(["ClinicRoster"]);

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let wrong_secret = SubmitterSecret::new(WRONG_SECRET_RAW);
            let audit_secret = SubmitterSecret::new(AUDIT_SECRET_RAW);
            let secrets = [
                SUBMITTER_SECRET_RAW,
                AUDIT_SECRET_RAW,
                OPERATOR_SECRET_RAW,
                WRONG_SECRET_RAW,
            ];
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            let mut state = fix.stress_seed;
            let mut next_u64 = || {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state
            };

            let mut all_markers = fix.synthetic_markers.clone();
            let mut allowed_count = 0usize;
            let mut blocked_count = 0usize;
            let mut interrupted_count = 0usize;

            let interfaces = [
                AdapterInterface::Cli,
                AdapterInterface::WorkbenchPrimaryBundle,
                AdapterInterface::WorkbenchPrimaryHtml,
                AdapterInterface::WorkbenchSecondaryRawDownload,
                AdapterInterface::WorkbenchSecondaryTableDownload,
                AdapterInterface::WorkbenchSecondaryCopyExport,
                AdapterInterface::WorkbenchSecondaryChildExport,
                AdapterInterface::OfflineReader,
            ];

            for round in 0..32usize {
                let dest = &fix.destinations[round % fix.destinations.len()];
                let iface = interfaces[round % interfaces.len()];
                let mode_roll = next_u64() % 7;
                let marker = format!("SYNTH-STRESS-MARKER-{round:03}-{}-{dest}", iface.as_str());
                all_markers.push(marker.clone());

                let (
                    audience,
                    field,
                    overlap,
                    history,
                    triggers,
                    use_valid_sub,
                    plant_marker_in_carrier,
                    inject_interrupt,
                ) = match mode_roll {
                    0 => (
                        fix.entitled_audience.as_str(),
                        "display_name",
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                        true,
                        false,
                        false,
                    ),
                    1 => (
                        fix.unentitled_audience.as_str(),
                        "display_name",
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                        true,
                        true,
                        false,
                    ),
                    2 => (
                        fix.entitled_audience.as_str(),
                        "mystery_flag",
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                        true,
                        true,
                        false,
                    ),
                    3 => (
                        fix.entitled_audience.as_str(),
                        "display_name",
                        OverlapResolution::Unresolved,
                        HistoryAvailability::Missing,
                        BTreeSet::new(),
                        true,
                        true,
                        false,
                    ),
                    4 => (
                        fix.entitled_audience.as_str(),
                        "display_name",
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                        false,
                        true,
                        false,
                    ),
                    5 => (
                        fix.entitled_audience.as_str(),
                        "display_name",
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                        true,
                        true,
                        false,
                    ),
                    _ => (
                        fix.entitled_audience.as_str(),
                        "display_name",
                        OverlapResolution::Resolved,
                        HistoryAvailability::Available,
                        BTreeSet::new(),
                        true,
                        false,
                        true,
                    ),
                };

                let auth_req = build_auth_request(
                    &fix,
                    &pair,
                    ReleaseMode::PublicMaterial,
                    &fix.authorized_principal,
                    audience,
                    dest,
                    field,
                    true,
                    SessionExportState::Authorized,
                    overlap,
                    history,
                    triggers,
                );
                let query_spec = build_candidate_query(&format!("cand.stress.{round}"), field);
                let marker_set = if plant_marker_in_carrier {
                    BTreeSet::from([marker.clone()])
                } else {
                    BTreeSet::new()
                };
                let history_req =
                    build_history_request(&fix, audience, &format!("stress-{round}.html"));
                let staging_outcome = stage_candidate_for_store(
                    Some(&store),
                    &fix,
                    &pair,
                    &policy,
                    &auth_req,
                    Some(&history_req),
                    &query_spec,
                    &format!("stress-{round}"),
                    true,
                    if plant_marker_in_carrier {
                        Some(marker.as_str())
                    } else {
                        None
                    },
                    marker_set,
                );
                let staged_input = match &staging_outcome {
                    StagingOutcome::Staged(c) => StagedCandidateInput::Staged(c),
                    StagingOutcome::Blocked { .. } => {
                        StagedCandidateInput::Blocked(&staging_outcome)
                    }
                };
                let queries = [query_spec];
                let candidate = build_candidate_input(
                    &format!("req.stress.{round}"),
                    &format!("stress-{round}.html"),
                    &auth_req,
                    &pair,
                    &queries,
                    &history_req,
                    staged_input,
                    None,
                    fix.policy.evaluated_at_epoch_secs,
                );

                let cred = if use_valid_sub {
                    &submitter_secret
                } else {
                    &wrong_secret
                };
                let sub_id = if use_valid_sub {
                    fix.authorized_submitter_id.as_str()
                } else {
                    fix.unauthorized_submitter_id.as_str()
                };

                let mut sink = if inject_interrupt {
                    InstrumentedSink::with_actions(
                        dest,
                        [SinkFaultAction::InterruptAfterBytes {
                            bytes_to_write: 16,
                            detail: format!("interrupted:{marker}"),
                        }],
                    )
                } else {
                    InstrumentedSink::new(dest)
                };

                let (public_resp, public_log_json, intent_opt, delivered_bytes_count) = match iface
                {
                    AdapterInterface::Cli => {
                        let out = cli_adapter.publish(
                            &CliManagedPublishRequest {
                                submitter_id: sub_id.to_owned(),
                                submitter_credential: cred,
                                session_export: SessionExportState::Authorized,
                                candidate,
                            },
                            &mut sink,
                            &mut audit_log,
                        );
                        assert_no_marker_or_secret_in_text(
                            "stress_cli_stdout",
                            &out.stdout_json,
                            &all_markers,
                            &secrets,
                        );
                        (
                            out.public_response,
                            serde_json::to_string(&out.public_log).unwrap(),
                            out.committed_intent_id,
                            out.delivered_bytes_count,
                        )
                    }
                    AdapterInterface::OfflineReader => {
                        let out = gate.submit_and_deliver(
                            &ManagedSubmission {
                                interface: AdapterInterface::OfflineReader,
                                submitter_id: sub_id.to_owned(),
                                submitter_credential: cred,
                                session_export: SessionExportState::Authorized,
                                candidate,
                            },
                            &mut sink,
                            &mut audit_log,
                        );
                        (
                            out.public_response,
                            serde_json::to_string(&out.public_log).unwrap(),
                            out.committed_intent_id,
                            out.delivered_bytes_count,
                        )
                    }
                    wb_iface => {
                        let action = match wb_iface {
                            AdapterInterface::WorkbenchPrimaryBundle => {
                                WorkbenchExportAction::PrimaryBundleExport
                            }
                            AdapterInterface::WorkbenchPrimaryHtml => {
                                WorkbenchExportAction::PrimaryHtmlExport
                            }
                            AdapterInterface::WorkbenchSecondaryRawDownload => {
                                WorkbenchExportAction::SecondaryRawDownload
                            }
                            AdapterInterface::WorkbenchSecondaryTableDownload => {
                                WorkbenchExportAction::SecondaryTableDownload
                            }
                            AdapterInterface::WorkbenchSecondaryCopyExport => {
                                WorkbenchExportAction::SecondaryCopyExport
                            }
                            AdapterInterface::WorkbenchSecondaryChildExport => {
                                WorkbenchExportAction::SecondaryChildExport
                            }
                            _ => unreachable!(),
                        };
                        let out = wb_adapter.publish_export(
                            &wb_session_ok,
                            &exec_ctx,
                            &WorkbenchManagedPublishRequest {
                                action,
                                submitter_id: sub_id.to_owned(),
                                submitter_credential: cred,
                                candidate,
                            },
                            &mut sink,
                            &mut audit_log,
                        );
                        assert_no_marker_or_secret_in_text(
                            "stress_wb_html_fallback",
                            &out.html_fallback_notice,
                            &all_markers,
                            &secrets,
                        );
                        (
                            out.public_response,
                            serde_json::to_string(&out.public_log).unwrap(),
                            out.committed_intent_id,
                            out.delivered_bytes_count,
                        )
                    }
                };

                let resp_json = serde_json::to_string(&public_resp).unwrap();
                assert_no_marker_or_secret_in_text(
                    "stress_public_resp",
                    &resp_json,
                    &all_markers,
                    &secrets,
                );
                assert_no_marker_or_secret_in_text(
                    "stress_public_log",
                    &public_log_json,
                    &all_markers,
                    &secrets,
                );

                if public_resp.is_allowed() {
                    let intent_id = intent_opt.expect("Allowed must carry committed_intent_id");
                    let snap = store.read_snapshot().unwrap();
                    let intent = snap
                        .delivery_intents()
                        .get(&intent_id)
                        .expect("matching committed intent must exist");
                    assert!(matches!(
                        intent.state(),
                        DeliveryIntentState::Delivered { .. }
                    ));
                    assert!(!iface.is_offline_reader());
                    assert!(!inject_interrupt);
                    allowed_count += 1;
                } else {
                    assert_eq!(public_resp, ManagedPublicResponse::blocked());
                    let observed_interrupted = sink.attempts().len() == 1
                        && delivered_bytes_count == 16
                        && matches!(
                            sink.attempts()[0].outcome,
                            ken_bundle::publisher::SinkWriteOutcome::PartialTransferInterrupted {
                                bytes_written: 16,
                                ..
                            }
                        );
                    if inject_interrupt && !iface.is_offline_reader() && observed_interrupted {
                        interrupted_count += 1;
                    } else {
                        assert_eq!(
                            sink.attempts().len(),
                            0,
                            "pre-sink refusal round {round} ({iface:?}) must not invoke sink"
                        );
                        assert_eq!(
                            delivered_bytes_count, 0,
                            "non-interrupt refusal round {round} ({iface:?}) must report 0 delivered bytes"
                        );
                        assert_eq!(
                            sink.total_bytes_written(),
                            0,
                            "non-interrupt refusal round {round} ({iface:?}) must write 0 bytes"
                        );
                    }
                    blocked_count += 1;
                }
            }

            assert!(allowed_count >= 1, "stress must exercise real approvals");
            assert!(blocked_count >= 10, "stress must exercise real refusals");
            assert!(
                interrupted_count >= 1,
                "stress must exercise interrupted transfers"
            );
            assert_eq!(audit_log.read_authorized(&audit_secret).unwrap().len(), 32);
            scan_dir_for_markers_and_secrets(
                &tmp.path().join("store").join("tmp"),
                &all_markers,
                &secrets,
            );
        }

        #[test]
        fn cli_binary_subcommands_enforce_uniform_refusal_and_operator_audit_boundaries() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-cli-bin");
            let store_dir = tmp.path().join("store");
            let recipient_dir = tmp.path().join("recipient");
            fs::create_dir_all(&recipient_dir).unwrap();
            let (_store, _) =
                init_store_live_window(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let sub_cred_path = tmp.path().join("submitter.cred");
            let op_cred_path = tmp.path().join("operator.cred");
            let audit_cred_path = tmp.path().join("audit.cred");
            let wrong_cred_path = tmp.path().join("wrong.cred");
            let audit_file = tmp.path().join("privileged-audit.jsonl");

            fs::write(&sub_cred_path, format!("{SUBMITTER_SECRET_RAW}\n")).unwrap();
            fs::write(&op_cred_path, format!("{OPERATOR_SECRET_RAW}\n")).unwrap();
            fs::write(&audit_cred_path, format!("{AUDIT_SECRET_RAW}\n")).unwrap();
            fs::write(&wrong_cred_path, format!("{WRONG_SECRET_RAW}\n")).unwrap();

            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json).unwrap()).unwrap();

            // 1. Deny request vs Review request through real `ken publish submit` binary -> byte-identical stdout!
            let deny_req_path = tmp.path().join("deny-req.json");
            let review_req_path = tmp.path().join("review-req.json");
            let deny_out = recipient_dir.join("deny.html");
            let review_out = recipient_dir.join("review.html");

            let base_cat = repo_root()
                .join("fixtures/publisher/dc03_catalog_base_v2.json")
                .display()
                .to_string();
            let comp_cat = repo_root()
                .join("fixtures/publisher/dc03_evidence_companion_v1.json")
                .display()
                .to_string();

            let deny_req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.bin.deny.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "deny.html",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.unentitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name"],
                "outputShape": "html.inert/v1",
                "template": "template.html-inert/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": base_cat,
                "companionCatalogPath": comp_cat,
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "html_inert_v1",
                "bundleLabel": "bin-deny",
                "bundleNote": fix.synthetic_markers[0],
                "protectedMarkers": [fix.synthetic_markers[0]],
                "admission": verified_admission_json("bin-deny", "public_projection")
            });
            fs::write(
                &deny_req_path,
                serde_json::to_string_pretty(&deny_req).unwrap(),
            )
            .unwrap();

            let review_req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.bin.review.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "review.html",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name"],
                "outputShape": "html.inert/v1",
                "template": "template.html-inert/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "historyAvailability": "missing",
                "baseCatalogPath": base_cat,
                "companionCatalogPath": comp_cat,
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "html_inert_v1",
                "bundleLabel": "bin-review",
                "bundleNote": "clean-note",
                "protectedMarkers": [],
                "admission": verified_admission_json("bin-review", "public_projection")
            });
            fs::write(
                &review_req_path,
                serde_json::to_string_pretty(&review_req).unwrap(),
            )
            .unwrap();

            let deny_proc = Command::new(ken_bin())
                .args([
                    "publish",
                    "submit",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--request",
                    deny_req_path.to_str().unwrap(),
                    "--out",
                    deny_out.to_str().unwrap(),
                    "--submitter-credential-file",
                    sub_cred_path.to_str().unwrap(),
                    "--audit-log",
                    audit_file.to_str().unwrap(),
                ])
                .output()
                .expect("run deny submit");
            let review_proc = Command::new(ken_bin())
                .args([
                    "publish",
                    "submit",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--request",
                    review_req_path.to_str().unwrap(),
                    "--out",
                    review_out.to_str().unwrap(),
                    "--submitter-credential-file",
                    sub_cred_path.to_str().unwrap(),
                    "--audit-log",
                    audit_file.to_str().unwrap(),
                ])
                .output()
                .expect("run review submit");

            assert!(!deny_proc.status.success());
            assert!(!review_proc.status.success());
            assert_eq!(deny_proc.stdout, review_proc.stdout);
            assert_eq!(
                String::from_utf8_lossy(&deny_proc.stdout).trim(),
                "{\"code\":\"RELEASE_BLOCKED\",\"status\":\"blocked\"}"
            );
            assert_eq!(deny_proc.stderr, Vec::<u8>::new());
            assert_eq!(review_proc.stderr, Vec::<u8>::new());
            assert!(!deny_out.exists());
            assert!(!review_out.exists());

            // 2. Unprivileged `ken publish audit` fails; privileged `ken publish audit` succeeds.
            let unauth_audit = Command::new(ken_bin())
                .args([
                    "publish",
                    "audit",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--audit-credential-file",
                    wrong_cred_path.to_str().unwrap(),
                    "--audit-log",
                    audit_file.to_str().unwrap(),
                ])
                .output()
                .expect("run unauth audit");
            assert!(!unauth_audit.status.success());
            assert_eq!(unauth_audit.stdout, Vec::<u8>::new());

            let auth_audit = Command::new(ken_bin())
                .args([
                    "publish",
                    "audit",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--audit-credential-file",
                    audit_cred_path.to_str().unwrap(),
                    "--audit-log",
                    audit_file.to_str().unwrap(),
                ])
                .output()
                .expect("run auth audit");
            assert!(auth_audit.status.success());
            let audit_stdout = String::from_utf8_lossy(&auth_audit.stdout);
            assert!(audit_stdout.contains("\"recordCount\":2"));
            assert!(audit_stdout.contains("release_denied"));
            assert!(audit_stdout.contains("release_review_required"));

            // 3. Operator recover & rollback CLI subcommands work and reject wrong credential.
            let bad_rollback = Command::new(ken_bin())
                .args([
                    "publish",
                    "rollback",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--operator-credential-file",
                    wrong_cred_path.to_str().unwrap(),
                ])
                .output()
                .expect("run bad rollback");
            assert!(!bad_rollback.status.success());

            let ok_recover = Command::new(ken_bin())
                .args([
                    "publish",
                    "recover",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--operator-credential-file",
                    op_cred_path.to_str().unwrap(),
                ])
                .output()
                .expect("run ok recover");
            assert!(ok_recover.status.success());

            let ok_rollback = Command::new(ken_bin())
                .args([
                    "publish",
                    "rollback",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--operator-credential-file",
                    op_cred_path.to_str().unwrap(),
                ])
                .output()
                .expect("run ok rollback");
            assert!(ok_rollback.status.success());
            let rb_stdout = String::from_utf8_lossy(&ok_rollback.stdout);
            assert!(rb_stdout.contains("\"publicationEnabled\":false"));

            // 4. `ken publish --help` succeeds with canonical JSON.
            let help_proc = Command::new(ken_bin())
                .args(["publish", "--help"])
                .output()
                .expect("run publish help");
            assert!(help_proc.status.success());
            assert!(
                String::from_utf8_lossy(&help_proc.stdout).contains(MANAGED_PUBLISH_CONFIG_VERSION)
            );
        }

        #[cfg(unix)]
        #[test]
        fn privileged_audit_append_rejects_world_or_group_readable_files_symlinks_and_fifos() {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let tmp = TempDirGuard::new("boundary-audit-perms");
            let audit_secret = SubmitterSecret::new(AUDIT_SECRET_RAW);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
            audit_log.record_entry(
                ken_bundle::publisher::AuditEntryMeta {
                    recorded_at_epoch_secs: 1_750_000_000,
                    interface: AdapterInterface::Cli,
                    submitter_id: "sub.audit.test",
                    request_id: "req.audit.perm.1",
                    destination: "dest.partner",
                },
                false,
                PrivilegedAuditReason::ManagedPublishingDisabled,
            );
            let records = audit_log
                .read_authorized(&audit_secret)
                .expect("authorized records");
            assert_eq!(records.len(), 1);

            // 1. Pre-existing 0o644 file must be rejected with zero bytes written.
            let world_readable = tmp.path().join("audit-0644.jsonl");
            fs::write(&world_readable, b"SENTINEL-0644\n").unwrap();
            fs::set_permissions(&world_readable, fs::Permissions::from_mode(0o644)).unwrap();
            let err_644 = append_privileged_audit_records_path(&world_readable, records);
            assert!(
                matches!(err_644, Err(ManagedPublishCliError::UnsafePath { .. })),
                "expected UnsafePath for 0o644 audit file, got {err_644:?}"
            );
            assert_eq!(
                fs::read(&world_readable).unwrap(),
                b"SENTINEL-0644\n",
                "zero bytes must be written to a 0o644 audit file"
            );

            // 2. Pre-existing 0o640 group-readable file must also be rejected cleanly.
            let group_readable = tmp.path().join("audit-0640.jsonl");
            fs::write(&group_readable, b"SENTINEL-0640\n").unwrap();
            fs::set_permissions(&group_readable, fs::Permissions::from_mode(0o640)).unwrap();
            let err_640 = append_privileged_audit_records_path(&group_readable, records);
            assert!(
                matches!(err_640, Err(ManagedPublishCliError::UnsafePath { .. })),
                "expected UnsafePath for 0o640 audit file, got {err_640:?}"
            );
            assert_eq!(fs::read(&group_readable).unwrap(), b"SENTINEL-0640\n");

            // 3. Symlink audit path must be rejected with zero bytes written to its target.
            let target_file = tmp.path().join("target-0600.jsonl");
            fs::write(&target_file, b"TARGET-SENTINEL\n").unwrap();
            fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600)).unwrap();
            let sym_audit = tmp.path().join("symlink-audit.jsonl");
            symlink(&target_file, &sym_audit).unwrap();
            let err_sym = append_privileged_audit_records_path(&sym_audit, records);
            assert!(
                matches!(err_sym, Err(ManagedPublishCliError::UnsafePath { .. })),
                "expected UnsafePath for symlink audit path, got {err_sym:?}"
            );
            assert_eq!(fs::read(&target_file).unwrap(), b"TARGET-SENTINEL\n");

            // 4. FIFO audit path must be rejected immediately without hanging.
            let fifo_audit = tmp.path().join("audit.fifo");
            let status = Command::new("mkfifo")
                .arg(&fifo_audit)
                .status()
                .expect("run mkfifo");
            assert!(status.success());
            let err_fifo = append_privileged_audit_records_path(&fifo_audit, records);
            assert!(
                matches!(err_fifo, Err(ManagedPublishCliError::UnsafePath { .. })),
                "expected UnsafePath for FIFO audit path, got {err_fifo:?}"
            );

            // 5. Positive control: fresh 0o600 file creation and subsequent append succeed.
            let fresh_audit = tmp.path().join("fresh-0600.jsonl");
            append_privileged_audit_records_path(&fresh_audit, records)
                .expect("create and append to fresh 0o600 audit file");
            let mode = fs::metadata(&fresh_audit).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o077,
                0,
                "new audit file must have no group/world perms"
            );
            append_privileged_audit_records_path(&fresh_audit, records)
                .expect("append again to existing 0o600 audit file");
        }

        #[test]
        fn cli_submission_projects_all_requested_fields_for_disclosure_classification() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-multifield-disclosure");
            let store_dir = tmp.path().join("store");

            // Build a policy that grants `severity_rank` as Public so ReleaseAuthorizer passes
            // and only DisclosureClassifier (inspecting the evidence catalog where `severity_rank`
            // has role `sensitive`, sorting AFTER `display_name`) can catch the second field.
            let mut spec = build_policy_spec(&fix, &pair, BTreeSet::new());
            spec.exportable_fields.insert("severity_rank".to_owned());
            spec.field_classifications
                .insert("severity_rank".to_owned(), FieldClassification::Public);
            for grant in &mut spec.grants {
                if grant.mode == ReleaseMode::PublicMaterial {
                    grant.allowed_fields.insert("severity_rank".to_owned());
                }
            }
            let policy = ReleasePolicy::from_spec(spec).expect("valid policy with severity_rank");
            let overlap = build_overlap_index(&fix);
            let mut init_cfg = StoreInitConfig::new(
                "store.dc08.multifield",
                BTreeSet::from([fix.policy.issuer_id.clone()]),
                vec![policy],
                overlap,
            );
            init_cfg.initial_domains = BTreeSet::from([
                fix.domains.public_domain.clone(),
                fix.domains.partner_a_domain.clone(),
                fix.domains.partner_b_domain.clone(),
                fix.domains.unentitled_domain.clone(),
            ]);
            init_cfg.publication_enabled = true;
            let _store = PublisherStore::initialize(&store_dir, init_cfg).expect("init store");

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            let base_cat = repo_root()
                .join("fixtures/publisher/dc03_catalog_base_v2.json")
                .display()
                .to_string();
            let comp_cat = repo_root()
                .join("fixtures/publisher/dc03_evidence_companion_v1.json")
                .display()
                .to_string();

            let multi_req_path = tmp.path().join("multi-sensitive-req.json");
            let multi_req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.multifield.sensitive.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "multi-sensitive.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name", "severity_rank"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": base_cat,
                "companionCatalogPath": comp_cat,
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": "multi-sensitive",
                "bundleNote": "clean-note",
                "protectedMarkers": [],
                "admission": verified_admission_json("multi-sensitive", "public_projection")
            });
            fs::write(&multi_req_path, serde_json::to_string(&multi_req).unwrap()).unwrap();

            let blocked_out = tmp.path().join("multi-sensitive.ken");
            let audit_file = tmp.path().join("multi-audit.jsonl");
            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &multi_req_path,
                &blocked_out,
                Some(&submitter_secret),
                Some(&audit_file),
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("submission runs");
            assert!(
                !outcome.success,
                "second field `severity_rank` (sensitive in catalog) must trigger disclosure refusal"
            );
            assert_eq!(outcome.public_response, ManagedPublicResponse::blocked());
            assert!(
                !blocked_out.exists(),
                "refused multi-field request must not write recipient output"
            );
            let audit_records = read_privileged_audit_records_path(
                &cli_cfg,
                &audit_file,
                &SubmitterSecret::new(AUDIT_SECRET_RAW),
                ManagedPublishLimits::default(),
            )
            .expect("read audit records");
            assert_eq!(audit_records.len(), 1);
            assert!(
                !matches!(
                    audit_records[0].reason,
                    PrivilegedAuditReason::Delivered { .. }
                ),
                "audit must record refusal, not delivery"
            );

            // Positive control: two public fields (`display_name`, `public_ward`) succeed.
            let ok_req_path = tmp.path().join("multi-public-req.json");
            let ok_req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.multifield.public.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "multi-public.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name", "public_ward"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": base_cat,
                "companionCatalogPath": comp_cat,
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": "multi-public",
                "bundleNote": "clean-note",
                "protectedMarkers": [],
                "admission": verified_admission_json("multi-public", "public_projection"),
                "resultRows": [{"display_name": "East Clinic", "public_ward": "W-02"}]
            });
            fs::write(&ok_req_path, serde_json::to_string(&ok_req).unwrap()).unwrap();
            let ok_out = tmp.path().join("multi-public.ken");
            let ok_outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &ok_req_path,
                &ok_out,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("public multi-field submission runs");
            assert!(
                ok_outcome.success,
                "all-public multi-field request must succeed"
            );
            assert!(ok_out.exists());
        }

        #[test]
        fn cli_submission_rejects_empty_or_blank_requested_fields() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-empty-fields");
            let store_dir = tmp.path().join("store");
            let (_store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            let base_cat = repo_root()
                .join("fixtures/publisher/dc03_catalog_base_v2.json")
                .display()
                .to_string();
            let comp_cat = repo_root()
                .join("fixtures/publisher/dc03_evidence_companion_v1.json")
                .display()
                .to_string();

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);

            for (case_name, fields_json) in [
                ("empty", json!([])),
                ("blank", json!(["display_name", "   "])),
            ] {
                let req_path = tmp.path().join(format!("req-{case_name}.json"));
                let out_path = tmp.path().join(format!("out-{case_name}.ken"));
                let req = json!({
                    "version": MANAGED_PUBLISH_REQUEST_VERSION,
                    "requestId": format!("req.{case_name}.001"),
                    "submitterId": fix.authorized_submitter_id,
                    "artifactName": "empty.ken",
                    "sessionExportAuthorized": true,
                    "policyId": fix.policy.policy_id,
                    "policyRevision": fix.policy.policy_revision,
                    "principal": fix.authorized_principal,
                    "audience": fix.entitled_audience,
                    "purpose": "purpose.public-report",
                    "destination": fix.destinations[0],
                    "operation": "export_bundle",
                    "providerNamespace": fix.policy.provider_namespace,
                    "scope": fix.policy.scope,
                    "mode": "public_material",
                    "requestedFields": fields_json,
                    "outputShape": "bundle.portable/v2",
                    "template": "template.ken-v2/v1",
                    "distributionConditions": ["cond.no-redistribution"],
                    "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                    "baseCatalogPath": base_cat,
                    "companionCatalogPath": comp_cat,
                    "declaredCompositionDomain": fix.domains.partner_a_domain,
                    "carrierKind": "ken_binary_v2",
                    "bundleLabel": "empty-check",
                    "bundleNote": "clean-note",
                    "protectedMarkers": []
                });
                fs::write(&req_path, serde_json::to_string(&req).unwrap()).unwrap();
                let res = run_cli_submission_from_path(
                    &cli_cfg,
                    &req_path,
                    &out_path,
                    Some(&submitter_secret),
                    None,
                    ManagedPublishLimits::default(),
                );
                assert!(
                    matches!(res, Err(ManagedPublishCliError::InvalidRequest { .. })),
                    "case {case_name}: expected InvalidRequest, got {res:?}"
                );
                assert!(!out_path.exists());
            }
        }

        #[test]
        fn cli_submission_escapes_bundle_label_json_without_field_injection() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-bundle-label-escape");
            let store_dir = tmp.path().join("store");
            let (_store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            let evil_label = r#"q1","injected":true,"tail":"a\b"#;
            let req_path = tmp.path().join("inject-label-req.json");
            let out_path = tmp.path().join("inject-label.ken");
            let req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.label.escape.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "escape.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json").display().to_string(),
                "companionCatalogPath": repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json").display().to_string(),
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": evil_label,
                "bundleNote": "approved-public-summary",
                "protectedMarkers": [],
                "admission": verified_admission_json("label-escape", "public_projection"),
                "resultRows": [{"display_name": "Clinic Escaped"}]
            });
            fs::write(&req_path, serde_json::to_string(&req).unwrap()).unwrap();

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &req_path,
                &out_path,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("submission runs");
            assert!(outcome.success, "escaped bundleLabel must succeed");

            let bytes = fs::read(&out_path).expect("read delivered carrier");
            let bundle = decode_carrier_v2(&bytes, BundleLimitsV2::default())
                .expect("decode delivered v2 carrier");

            let pinned_bytes = bundle
                .files
                .iter()
                .find(|(p, _)| p == "inputs/pinned.json")
                .map(|(_, b)| b.as_slice())
                .expect("inputs/pinned.json entry present");
            let pinned_val: serde_json::Value = serde_json::from_slice(pinned_bytes)
                .expect("inputs/pinned.json must be valid canonical JSON");
            let pinned_obj = pinned_val
                .as_object()
                .expect("inputs/pinned.json must be a JSON object");
            assert_eq!(pinned_obj.get("injected"), None);
            assert_eq!(
                pinned_obj.get("label").and_then(serde_json::Value::as_str),
                Some(evil_label)
            );

            let result_bytes = bundle
                .files
                .iter()
                .find(|(p, _)| p == "expected/result.json")
                .map(|(_, b)| b.as_slice())
                .expect("expected/result.json entry present");
            let result_val: serde_json::Value = serde_json::from_slice(result_bytes)
                .expect("expected/result.json must be valid canonical JSON");
            let result_obj = result_val
                .as_object()
                .expect("expected/result.json must be a JSON object");
            assert_eq!(result_obj.get("injected"), None);
            assert_eq!(
                result_obj.get("ward"),
                None,
                "hardcoded ward stub must not exist"
            );
            assert_eq!(
                result_obj.get("label").and_then(serde_json::Value::as_str),
                Some(evil_label)
            );
        }

        #[test]
        fn cli_rollback_verifies_operator_credential_before_opening_missing_store() {
            let fix = load_dc08_fixture();
            let tmp = TempDirGuard::new("boundary-rollback-auth-order");
            let missing_store = tmp.path().join("nonexistent-store");
            let cfg_path = tmp.path().join("config.json");
            let wrong_cred_path = tmp.path().join("wrong.cred");

            fs::write(&wrong_cred_path, format!("{WRONG_SECRET_RAW}\n")).unwrap();
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": missing_store.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();

            let proc = Command::new(ken_bin())
                .args([
                    "publish",
                    "rollback",
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--operator-credential-file",
                    wrong_cred_path.to_str().unwrap(),
                ])
                .output()
                .expect("run rollback with wrong operator credential");
            assert!(!proc.status.success());
            assert_eq!(proc.stdout, Vec::<u8>::new());
            let stderr_val: serde_json::Value =
                serde_json::from_slice(&proc.stderr).expect("parse stderr json");
            assert_eq!(
                stderr_val.get("error").and_then(serde_json::Value::as_str),
                Some("UNAUTHORIZED"),
                "invalid operator credential must fail with UNAUTHORIZED before opening store, got stderr={}",
                String::from_utf8_lossy(&proc.stderr)
            );
        }

        #[test]
        fn cli_recover_and_rollback_help_flags_succeed_with_canonical_help_json() {
            for args in [
                ["publish", "recover", "--help"],
                ["publish", "recover", "-h"],
                ["publish", "rollback", "--help"],
                ["publish", "rollback", "-h"],
            ] {
                let proc = Command::new(ken_bin())
                    .args(args)
                    .output()
                    .expect("run publish subcommand help");
                assert!(
                    proc.status.success(),
                    "expected exit 0 for {:?}, got stderr={}",
                    args,
                    String::from_utf8_lossy(&proc.stderr)
                );
                assert_eq!(proc.stderr, Vec::<u8>::new());
                let stdout_val: serde_json::Value =
                    serde_json::from_slice(&proc.stdout).expect("parse help stdout json");
                assert_eq!(
                    stdout_val
                        .get("command")
                        .and_then(serde_json::Value::as_str),
                    Some("publish")
                );
                assert_eq!(
                    stdout_val
                        .get("configVersion")
                        .and_then(serde_json::Value::as_str),
                    Some(MANAGED_PUBLISH_CONFIG_VERSION)
                );
            }
        }

        #[test]
        fn cli_submission_rejects_unsafe_audit_log_before_committing_or_delivering() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("boundary-unsafe-audit-precheck");
            let store_dir = tmp.path().join("store");
            let (store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            let req_path = tmp.path().join("allow-req.json");
            let req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.audit.precheck.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "allow-precheck.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json").display().to_string(),
                "companionCatalogPath": repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json").display().to_string(),
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": "audit-precheck",
                "bundleNote": "approved-public-summary",
                "protectedMarkers": [],
                "admission": verified_admission_json("audit-precheck", "public_projection"),
                "resultRows": [{"display_name": "South Clinic"}]
            });
            fs::write(&req_path, serde_json::to_string(&req).unwrap()).unwrap();

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let before_gen = store.read_snapshot().unwrap().generation();
            let before_exposures = store.read_snapshot().unwrap().total_exposure_count();

            // 1. Empty and directory --audit-log paths must fail before commit or delivery.
            let empty_out = tmp.path().join("out-empty-audit.ken");
            let err_empty = run_cli_submission_from_path(
                &cli_cfg,
                &req_path,
                &empty_out,
                Some(&submitter_secret),
                Some(Path::new("")),
                ManagedPublishLimits::default(),
            );
            assert!(
                matches!(err_empty, Err(ManagedPublishCliError::UnsafePath { .. })),
                "expected UnsafePath for empty audit log path, got {err_empty:?}"
            );
            assert!(!empty_out.exists());
            assert_eq!(store.read_snapshot().unwrap().generation(), before_gen);
            assert_eq!(
                store.read_snapshot().unwrap().total_exposure_count(),
                before_exposures
            );

            let audit_dir = tmp.path().join("audit-dir");
            fs::create_dir_all(&audit_dir).unwrap();
            let dir_out = tmp.path().join("out-dir.ken");
            let err_dir = run_cli_submission_from_path(
                &cli_cfg,
                &req_path,
                &dir_out,
                Some(&submitter_secret),
                Some(&audit_dir),
                ManagedPublishLimits::default(),
            );
            assert!(
                matches!(err_dir, Err(ManagedPublishCliError::UnsafePath { .. })),
                "expected UnsafePath for directory audit log, got {err_dir:?}"
            );
            assert!(
                !dir_out.exists(),
                "directory audit log must reject before delivering recipient output"
            );
            assert_eq!(store.read_snapshot().unwrap().generation(), before_gen);
            assert_eq!(
                store.read_snapshot().unwrap().total_exposure_count(),
                before_exposures
            );

            // 2. Missing parent directory and non-directory parent must fail before commit/delivery.
            let missing_parent_audit = tmp.path().join("no-such-dir").join("audit.jsonl");
            let missing_out = tmp.path().join("out-missing-parent.ken");
            let err_missing = run_cli_submission_from_path(
                &cli_cfg,
                &req_path,
                &missing_out,
                Some(&submitter_secret),
                Some(&missing_parent_audit),
                ManagedPublishLimits::default(),
            );
            assert!(
                matches!(err_missing, Err(ManagedPublishCliError::UnsafePath { .. })),
                "expected UnsafePath for missing parent dir, got {err_missing:?}"
            );
            assert!(!missing_out.exists());
            assert_eq!(store.read_snapshot().unwrap().generation(), before_gen);
            assert_eq!(
                store.read_snapshot().unwrap().total_exposure_count(),
                before_exposures
            );

            let file_parent = tmp.path().join("not-a-dir");
            fs::write(&file_parent, b"regular-file").unwrap();
            let non_dir_parent_audit = file_parent.join("audit.jsonl");
            let non_dir_out = tmp.path().join("out-non-dir-parent.ken");
            let err_non_dir = run_cli_submission_from_path(
                &cli_cfg,
                &req_path,
                &non_dir_out,
                Some(&submitter_secret),
                Some(&non_dir_parent_audit),
                ManagedPublishLimits::default(),
            );
            assert!(
                matches!(err_non_dir, Err(ManagedPublishCliError::UnsafePath { .. })),
                "expected UnsafePath for non-directory parent, got {err_non_dir:?}"
            );
            assert!(!non_dir_out.exists());
            assert_eq!(store.read_snapshot().unwrap().generation(), before_gen);
            assert_eq!(
                store.read_snapshot().unwrap().total_exposure_count(),
                before_exposures
            );

            // 3. Unix: 0o644 pre-existing file, symlink, and FIFO --audit-log must fail before commit/delivery.
            #[cfg(unix)]
            {
                use std::os::unix::fs::{PermissionsExt, symlink};

                let audit_644 = tmp.path().join("audit-0644.jsonl");
                fs::write(&audit_644, b"SENTINEL-0644\n").unwrap();
                fs::set_permissions(&audit_644, fs::Permissions::from_mode(0o644)).unwrap();
                let out_644 = tmp.path().join("out-0644.ken");
                let err_644 = run_cli_submission_from_path(
                    &cli_cfg,
                    &req_path,
                    &out_644,
                    Some(&submitter_secret),
                    Some(&audit_644),
                    ManagedPublishLimits::default(),
                );
                assert!(
                    matches!(err_644, Err(ManagedPublishCliError::UnsafePath { .. })),
                    "expected UnsafePath for 0o644 audit log, got {err_644:?}"
                );
                assert!(
                    !out_644.exists(),
                    "0o644 audit log must reject before delivering recipient output"
                );
                assert_eq!(fs::read(&audit_644).unwrap(), b"SENTINEL-0644\n");
                assert_eq!(store.read_snapshot().unwrap().generation(), before_gen);
                assert_eq!(
                    store.read_snapshot().unwrap().total_exposure_count(),
                    before_exposures
                );

                let target_file = tmp.path().join("target-0600.jsonl");
                fs::write(&target_file, b"TARGET-SENTINEL\n").unwrap();
                fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600)).unwrap();
                let sym_audit = tmp.path().join("symlink-audit.jsonl");
                symlink(&target_file, &sym_audit).unwrap();
                let out_sym = tmp.path().join("out-sym.ken");
                let err_sym = run_cli_submission_from_path(
                    &cli_cfg,
                    &req_path,
                    &out_sym,
                    Some(&submitter_secret),
                    Some(&sym_audit),
                    ManagedPublishLimits::default(),
                );
                assert!(
                    matches!(err_sym, Err(ManagedPublishCliError::UnsafePath { .. })),
                    "expected UnsafePath for symlink audit log, got {err_sym:?}"
                );
                assert!(
                    !out_sym.exists(),
                    "symlink audit log must reject before delivering recipient output"
                );
                assert_eq!(fs::read(&target_file).unwrap(), b"TARGET-SENTINEL\n");
                assert_eq!(store.read_snapshot().unwrap().generation(), before_gen);
                assert_eq!(
                    store.read_snapshot().unwrap().total_exposure_count(),
                    before_exposures
                );

                let fifo_audit = tmp.path().join("submit-audit.fifo");
                let fifo_status = Command::new("mkfifo")
                    .arg(&fifo_audit)
                    .status()
                    .expect("run mkfifo");
                assert!(fifo_status.success());
                let out_fifo = tmp.path().join("out-fifo.ken");
                let err_fifo = run_cli_submission_from_path(
                    &cli_cfg,
                    &req_path,
                    &out_fifo,
                    Some(&submitter_secret),
                    Some(&fifo_audit),
                    ManagedPublishLimits::default(),
                );
                assert!(
                    matches!(err_fifo, Err(ManagedPublishCliError::UnsafePath { .. })),
                    "expected UnsafePath for FIFO audit log, got {err_fifo:?}"
                );
                assert!(
                    !out_fifo.exists(),
                    "FIFO audit log must reject before delivering recipient output"
                );
                assert_eq!(store.read_snapshot().unwrap().generation(), before_gen);
                assert_eq!(
                    store.read_snapshot().unwrap().total_exposure_count(),
                    before_exposures
                );
            }

            // 4. Malformed request with fresh audit path must not leave a stray empty audit file.
            let bad_req_path = tmp.path().join("malformed-req.json");
            fs::write(&bad_req_path, b"{not valid json").unwrap();
            let stray_audit = tmp.path().join("no-stray-audit.jsonl");
            let bad_req_out = tmp.path().join("out-bad-req.ken");
            let err_bad_req = run_cli_submission_from_path(
                &cli_cfg,
                &bad_req_path,
                &bad_req_out,
                Some(&submitter_secret),
                Some(&stray_audit),
                ManagedPublishLimits::default(),
            );
            assert!(
                matches!(
                    err_bad_req,
                    Err(ManagedPublishCliError::InvalidRequest { .. })
                ),
                "expected InvalidRequest for malformed request, got {err_bad_req:?}"
            );
            assert!(!bad_req_out.exists());
            assert!(
                !stray_audit.exists(),
                "request parse failure must not create a stray empty audit file"
            );

            // 5. Positive control: the exact same Allow request succeeds with a fresh safe audit log.
            let ok_audit = tmp.path().join("audit-ok.jsonl");
            let ok_out = tmp.path().join("out-ok.ken");
            let ok_outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &req_path,
                &ok_out,
                Some(&submitter_secret),
                Some(&ok_audit),
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("valid Allow request with safe audit log succeeds");
            assert!(ok_outcome.success);
            assert!(ok_outcome.audit_log_persisted);
            assert!(ok_outcome.audit_export_error.is_none());
            assert!(ok_out.exists());
            assert!(store.read_snapshot().unwrap().generation() > before_gen);
            assert!(store.read_snapshot().unwrap().total_exposure_count() > before_exposures);
            let records = read_privileged_audit_records_path(
                &cli_cfg,
                &ok_audit,
                &SubmitterSecret::new(AUDIT_SECRET_RAW),
                ManagedPublishLimits::default(),
            )
            .expect("read persisted privileged audit records");
            assert_eq!(records.len(), 1);
            assert!(matches!(
                records[0].reason,
                PrivilegedAuditReason::Delivered { .. }
            ));
        }

        #[test]
        fn cli_config_rejects_surrounding_whitespace_on_secrets_without_echoing_values() {
            let padded_secret = "  padded-secret-never-echo\n";
            for (label, cfg_json) in [
                (
                    "submitter_secret_spaces",
                    json!({
                        "version": MANAGED_PUBLISH_CONFIG_VERSION,
                        "enabled": true,
                        "storeRoot": "/tmp/nonexistent-store",
                        "authorizedSubmitters": { "sub": padded_secret }
                    }),
                ),
                (
                    "audit_access_secret_spaces",
                    json!({
                        "version": MANAGED_PUBLISH_CONFIG_VERSION,
                        "enabled": true,
                        "storeRoot": "/tmp/nonexistent-store",
                        "auditAccessSecret": padded_secret
                    }),
                ),
                (
                    "operator_secret_spaces",
                    json!({
                        "version": MANAGED_PUBLISH_CONFIG_VERSION,
                        "enabled": true,
                        "storeRoot": "/tmp/nonexistent-store",
                        "operatorSecret": padded_secret
                    }),
                ),
                (
                    "operator_secret_whitespace_only",
                    json!({
                        "version": MANAGED_PUBLISH_CONFIG_VERSION,
                        "enabled": true,
                        "storeRoot": "/tmp/nonexistent-store",
                        "operatorSecret": "   \t  "
                    }),
                ),
                (
                    "audit_access_secret_whitespace_only",
                    json!({
                        "version": MANAGED_PUBLISH_CONFIG_VERSION,
                        "enabled": true,
                        "storeRoot": "/tmp/nonexistent-store",
                        "auditAccessSecret": "\n"
                    }),
                ),
            ] {
                let raw = serde_json::to_string(&cfg_json).unwrap();
                let res = parse_managed_publish_config_json(&raw);
                assert!(
                    matches!(res, Err(ManagedPublishCliError::InvalidConfig { .. })),
                    "CR-3 {label}: expected InvalidConfig for whitespace-padded secret, got {res:?}"
                );
                let err_msg = res.unwrap_err().to_string();
                assert!(
                    !err_msg.contains("padded-secret-never-echo"),
                    "CR-3 {label}: error must never echo credential: {err_msg}"
                );
            }

            // Positive control: clean trimmed secrets parse and agree with load_secret_credential_path.
            let tmp = TempDirGuard::new("cr3-clean-secrets");
            let cred_path = tmp.path().join("submitter.cred");
            fs::write(&cred_path, format!("  {SUBMITTER_SECRET_RAW}\n")).unwrap();
            let loaded_cred =
                load_secret_credential_path(&cred_path, ManagedPublishLimits::default())
                    .expect("load trimmed cred");
            let clean_cfg_raw = serde_json::to_string(&json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": tmp.path().join("store").display().to_string(),
                "authorizedSubmitters": { "sub": SUBMITTER_SECRET_RAW },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            }))
            .unwrap();
            let parsed =
                parse_managed_publish_config_json(&clean_cfg_raw).expect("clean config parses");
            assert!(
                parsed
                    .to_gate_config()
                    .verify_submitter("sub", &loaded_cred)
            );
        }

        #[test]
        fn cli_submission_preserves_committed_delivery_when_post_publish_audit_export_fails() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("cr4-audit-export-failure");
            let store_dir = tmp.path().join("store");
            let (_store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            let req_path = tmp.path().join("allow-req.json");
            let req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.cr4.export-fail.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "cr4.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json").display().to_string(),
                "companionCatalogPath": repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json").display().to_string(),
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": "cr4-test",
                "bundleNote": "clean-note",
                "protectedMarkers": [],
                "admission": verified_admission_json("cr4-test", "public_projection"),
                "resultRows": [{"display_name": "North Clinic"}]
            });
            fs::write(&req_path, serde_json::to_string(&req).unwrap()).unwrap();

            // Hold the sidecar lock file as a regular file so post-publish JSONL export times out.
            let audit_file = tmp.path().join("audit-contended.jsonl");
            let lock_file = tmp.path().join("audit-contended.jsonl.lock");
            fs::write(&lock_file, b"held-lock").unwrap();

            let out_path = tmp.path().join("delivered.ken");
            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &req_path,
                &out_path,
                Some(&submitter_secret),
                Some(&audit_file),
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect(
                "CR-4: committed delivery must NOT be discarded as Err when audit export fails",
            );

            let _ = fs::remove_file(&lock_file);

            assert!(outcome.success, "committed delivery remains authoritative");
            assert!(outcome.public_response.is_allowed());
            assert!(outcome.committed_intent_id.is_some());
            assert!(outcome.delivered_bytes_count > 0);
            assert!(out_path.exists(), "delivered recipient file exists");
            assert!(!outcome.audit_log_persisted);
            assert!(
                outcome.audit_export_error.is_some(),
                "caller must be signaled that audit export needs operator recovery"
            );
            assert_no_marker_or_secret_in_text(
                "cr4_stdout",
                &outcome.stdout_json,
                &fix.synthetic_markers,
                &[SUBMITTER_SECRET_RAW, AUDIT_SECRET_RAW, OPERATOR_SECRET_RAW],
            );
            assert!(
                !outcome.stdout_json.contains("audit"),
                "public stdout_json must not leak audit export diagnostics: {}",
                outcome.stdout_json
            );
        }

        #[test]
        fn cli_submission_refuses_already_delivered_when_output_target_not_created() {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("cr5-already-delivered");
            let store_dir = tmp.path().join("store");
            let (_store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            let req_path = tmp.path().join("req.json");
            let req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.cr5.replay.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "cr5.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json").display().to_string(),
                "companionCatalogPath": repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json").display().to_string(),
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": "cr5-replay",
                "bundleNote": "clean-note",
                "protectedMarkers": [],
                "admission": verified_admission_json("cr5-replay", "public_projection"),
                "resultRows": [{"display_name": "West Clinic"}]
            });
            fs::write(&req_path, serde_json::to_string(&req).unwrap()).unwrap();

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let audit_file = tmp.path().join("cr5-audit.jsonl");
            let out1 = tmp.path().join("first.ken");
            let first = run_cli_submission_from_path_at(
                &cli_cfg,
                &req_path,
                &out1,
                Some(&submitter_secret),
                Some(&audit_file),
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("first delivery succeeds");
            assert!(first.success);
            assert!(out1.exists());

            // Replay exact same requestId with a new missing --out path: must NOT report Allowed!
            let out2 = tmp.path().join("second-missing.ken");
            let replay = run_cli_submission_from_path_at(
                &cli_cfg,
                &req_path,
                &out2,
                Some(&submitter_secret),
                Some(&audit_file),
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            );
            let audit_records = read_privileged_audit_records_path(
                &cli_cfg,
                &audit_file,
                &SubmitterSecret::new(AUDIT_SECRET_RAW),
                ManagedPublishLimits::default(),
            )
            .expect("read audit records");
            assert!(
                matches!(
                    replay,
                    Err(ManagedPublishCliError::AlreadyDeliveredTargetMissing)
                ),
                "CR-5: AlreadyDelivered replay with missing --out must return AlreadyDeliveredTargetMissing, got {replay:?}; audit_records={audit_records:?}"
            );
            assert!(
                !out2.exists(),
                "AlreadyDelivered replay must not create a second file"
            );
            assert_eq!(audit_records.len(), 2);
            assert!(matches!(
                audit_records[1].reason,
                PrivilegedAuditReason::AlreadyDelivered { .. }
            ));
        }

        #[test]
        fn concurrent_privileged_audit_appends_produce_zero_interleaved_jsonl_lines() {
            let tmp = TempDirGuard::new("cr6-concurrent-audit");
            let audit_file = tmp.path().join("shared-audit.jsonl");
            let audit_secret = SubmitterSecret::new(AUDIT_SECRET_RAW);

            let thread_count = 8usize;
            let per_thread = 15usize;
            let mut handles = Vec::with_capacity(thread_count);
            for tid in 0..thread_count {
                let path = audit_file.clone();
                let secret = audit_secret.clone();
                handles.push(std::thread::spawn(move || {
                    for seq in 0..per_thread {
                        let mut log = PrivilegedAuditLog::new(secret.clone());
                        let req_id = format!("req.cr6.t{tid:02}.s{seq:02}");
                        log.record_entry(
                            AuditEntryMeta {
                                recorded_at_epoch_secs: 1_775_000_000 + i64::try_from(seq).unwrap(),
                                interface: AdapterInterface::Cli,
                                submitter_id: "publisher.worker.primary",
                                request_id: &req_id,
                                destination: "dest.public-cdn",
                            },
                            false,
                            PrivilegedAuditReason::ReleaseDenied {
                                decision_id: Some("a".repeat(64)),
                                reasons: vec![format!(
                                    "thread={tid};seq={seq};payload={}",
                                    "x".repeat(120)
                                )],
                            },
                        );
                        let recs = log.read_authorized(&secret).expect("read recs");
                        append_privileged_audit_records_path(&path, recs)
                            .expect("concurrent append succeeds");
                    }
                }));
            }
            for h in handles {
                h.join().expect("thread finished cleanly");
            }

            let lock_file = tmp.path().join("shared-audit.jsonl.lock");
            assert!(
                !lock_file.exists(),
                "RAII lock guard must clean up sidecar lock file"
            );

            let raw = fs::read_to_string(&audit_file).expect("read shared audit file");
            let lines: Vec<&str> = raw.lines().collect();
            assert_eq!(
                lines.len(),
                thread_count * per_thread,
                "every concurrent append must produce one complete JSONL line"
            );
            let mut seen_ids = BTreeSet::new();
            for (idx, line) in lines.iter().enumerate() {
                let rec: ken_bundle::publisher::PrivilegedAuditRecord = serde_json::from_str(line)
                    .unwrap_or_else(|e| {
                        panic!("CR-6 line {idx} was corrupted/interleaved: {e}\nline={line}")
                    });
                assert!(
                    seen_ids.insert(rec.request_id.clone()),
                    "duplicate request_id {}",
                    rec.request_id
                );
            }
            assert_eq!(seen_ids.len(), thread_count * per_thread);

            // Symlink at sidecar lock path must be refused.
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let sym_target = tmp.path().join("lock-target");
                fs::write(&sym_target, b"sentinel").unwrap();
                symlink(&sym_target, &lock_file).unwrap();
                let mut log = PrivilegedAuditLog::new(audit_secret.clone());
                log.record_entry(
                    AuditEntryMeta {
                        recorded_at_epoch_secs: 1_775_000_000,
                        interface: AdapterInterface::Cli,
                        submitter_id: "publisher.worker.primary",
                        request_id: "req.cr6.symlink-lock",
                        destination: "dest.public-cdn",
                    },
                    false,
                    PrivilegedAuditReason::ManagedPublishingDisabled,
                );
                let recs = log.read_authorized(&audit_secret).unwrap();
                let err = append_privileged_audit_records_path(&audit_file, recs);
                assert!(
                    matches!(err, Err(ManagedPublishCliError::UnsafePath { .. })),
                    "symlink sidecar lock must be refused with UnsafePath, got {err:?}"
                );
                let _ = fs::remove_file(&lock_file);
            }
        }

        #[test]
        fn cli_submission_uses_trusted_clock_and_blocks_expired_grant_despite_stale_request_timestamp()
         {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("cr7-trusted-clock");
            let store_dir = tmp.path().join("store");
            let (_store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            // Request JSON carries a stale historical timestamp inside the expired window.
            let req_path = tmp.path().join("stale-ts-req.json");
            let req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.cr7.expired.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "cr7.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "evaluatedAtEpochSecs": fix.policy.evaluated_at_epoch_secs,
                "baseCatalogPath": repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json").display().to_string(),
                "companionCatalogPath": repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json").display().to_string(),
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": "cr7-clock",
                "bundleNote": "clean-note",
                "protectedMarkers": [],
                "admission": verified_admission_json("cr7-clock", "public_projection"),
                "resultRows": [{"display_name": "North Clinic"}]
            });
            fs::write(&req_path, serde_json::to_string(&req).unwrap()).unwrap();

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);
            let audit_file = tmp.path().join("cr7-audit.jsonl");
            let expired_out = tmp.path().join("expired.ken");
            let past_expiry = fix.policy.interval_end_epoch_secs + 1;

            let expired = run_cli_submission_from_path_at(
                &cli_cfg,
                &req_path,
                &expired_out,
                Some(&submitter_secret),
                Some(&audit_file),
                past_expiry,
                ManagedPublishLimits::default(),
            )
            .expect("expired run returns uniform block");
            assert!(
                !expired.success,
                "CR-7: expired grant must block when trusted clock is past expiry"
            );
            assert_eq!(expired.public_response, ManagedPublicResponse::blocked());
            assert!(!expired_out.exists());

            let audit_records = read_privileged_audit_records_path(
                &cli_cfg,
                &audit_file,
                &SubmitterSecret::new(AUDIT_SECRET_RAW),
                ManagedPublishLimits::default(),
            )
            .expect("read audit records");
            assert_eq!(audit_records.len(), 1);
            assert_eq!(audit_records[0].recorded_at_epoch_secs, past_expiry);
            assert!(matches!(
                audit_records[0].reason,
                PrivilegedAuditReason::ReleaseDenied { .. }
            ));

            // Positive control: trusted clock inside active interval succeeds for a fresh requestId.
            let active_req_path = tmp.path().join("active-ts-req.json");
            let mut active_req = req;
            active_req["requestId"] = json!("req.cr7.active.001");
            fs::write(
                &active_req_path,
                serde_json::to_string(&active_req).unwrap(),
            )
            .unwrap();
            let active_out = tmp.path().join("active.ken");
            let active = run_cli_submission_from_path_at(
                &cli_cfg,
                &active_req_path,
                &active_out,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("active clock run succeeds");
            assert!(active.success);
            assert!(active_out.exists());
        }

        #[test]
        fn cli_submission_fails_closed_when_admission_evidence_missing_unestablished_or_cut_mismatched()
         {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("cr8-admission");
            let store_dir = tmp.path().join("store");
            let (_store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            let base_req = |req_id: &str, admission: Option<serde_json::Value>| {
                let mut obj = json!({
                    "version": MANAGED_PUBLISH_REQUEST_VERSION,
                    "requestId": req_id,
                    "submitterId": fix.authorized_submitter_id,
                    "artifactName": format!("{req_id}.ken"),
                    "sessionExportAuthorized": true,
                    "policyId": fix.policy.policy_id,
                    "policyRevision": fix.policy.policy_revision,
                    "principal": fix.authorized_principal,
                    "audience": fix.entitled_audience,
                    "purpose": "purpose.public-report",
                    "destination": fix.destinations[0],
                    "operation": "export_bundle",
                    "providerNamespace": fix.policy.provider_namespace,
                    "scope": fix.policy.scope,
                    "mode": "public_material",
                    "requestedFields": ["display_name"],
                    "outputShape": "bundle.portable/v2",
                    "template": "template.ken-v2/v1",
                    "distributionConditions": ["cond.no-redistribution"],
                    "baseCatalogPath": repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json").display().to_string(),
                    "companionCatalogPath": repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json").display().to_string(),
                    "declaredCompositionDomain": fix.domains.partner_a_domain,
                    "carrierKind": "ken_binary_v2",
                    "bundleLabel": "cr8-admission",
                    "bundleNote": "clean-note",
                    "protectedMarkers": [],
                    "resultRows": [{"display_name": "North Clinic"}]
                });
                if let Some(adm) = admission {
                    obj["admission"] = adm;
                }
                obj
            };

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);

            for (case_name, adm_opt) in [
                ("missing_admission", None),
                (
                    "not_established",
                    Some(json!({
                        "coverageEstablished": false,
                        "coverageDecisionDigest": sha256_hex(b"cov-unest"),
                        "footprintDigest": sha256_hex(b"fp-unest"),
                        "operationKind": "public_projection",
                        "sourceCutDigests": [sha256_hex(b"cut-unest")]
                    })),
                ),
                (
                    "empty_source_cuts",
                    Some(json!({
                        "coverageEstablished": true,
                        "coverageDecisionDigest": sha256_hex(b"cov-empty"),
                        "footprintDigest": sha256_hex(b"fp-empty"),
                        "operationKind": "public_projection",
                        "sourceCutDigests": []
                    })),
                ),
                (
                    "missing_footprint_digest",
                    Some(json!({
                        "coverageEstablished": true,
                        "coverageDecisionDigest": sha256_hex(b"cov-nofp"),
                        "operationKind": "public_projection",
                        "sourceCutDigests": [sha256_hex(b"cut-nofp")]
                    })),
                ),
            ] {
                let req_path = tmp.path().join(format!("req-{case_name}.json"));
                let out_path = tmp.path().join(format!("out-{case_name}.ken"));
                let req = base_req(&format!("req.cr8.{case_name}"), adm_opt);
                fs::write(&req_path, serde_json::to_string(&req).unwrap()).unwrap();
                let outcome = run_cli_submission_from_path_at(
                    &cli_cfg,
                    &req_path,
                    &out_path,
                    Some(&submitter_secret),
                    None,
                    fix.policy.evaluated_at_epoch_secs,
                    ManagedPublishLimits::default(),
                )
                .expect("case runs");
                assert!(
                    !outcome.success,
                    "CR-8 {case_name}: must fail closed when admission evidence is missing or incomplete"
                );
                assert_eq!(outcome.public_response, ManagedPublicResponse::blocked());
                assert!(!out_path.exists());
            }

            // Malformed non-64-hex digest is rejected at schema validation.
            let bad_req_path = tmp.path().join("req-bad-hex.json");
            let bad_out = tmp.path().join("out-bad-hex.ken");
            let bad_req = base_req(
                "req.cr8.bad-hex",
                Some(json!({
                    "coverageEstablished": true,
                    "coverageDecisionDigest": "not-a-sha256",
                    "footprintDigest": sha256_hex(b"fp"),
                    "operationKind": "public_projection",
                    "sourceCutDigests": [sha256_hex(b"cut")]
                })),
            );
            fs::write(&bad_req_path, serde_json::to_string(&bad_req).unwrap()).unwrap();
            let malformed_outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &bad_req_path,
                &bad_out,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            );
            assert!(matches!(
                malformed_outcome,
                Err(ManagedPublishCliError::InvalidRequest { .. })
            ));

            // Positive control: verified admission succeeds and binds real digests into coverage/manifest.json.
            let ok_adm = verified_admission_json("cr8-verified", "public_projection");
            let ok_req_path = tmp.path().join("req-ok.json");
            let ok_out = tmp.path().join("out-ok.ken");
            fs::write(
                &ok_req_path,
                serde_json::to_string(&base_req("req.cr8.ok", Some(ok_adm.clone()))).unwrap(),
            )
            .unwrap();
            let ok_outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &ok_req_path,
                &ok_out,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("verified admission succeeds");
            assert!(ok_outcome.success);
            let bundle = decode_carrier_v2(&fs::read(&ok_out).unwrap(), BundleLimitsV2::default())
                .expect("decode carrier");
            let cov_bytes = bundle
                .files
                .iter()
                .find(|(p, _)| p == "coverage/manifest.json")
                .map(|(_, b)| b.as_slice())
                .expect("coverage manifest present");
            let cov_val: serde_json::Value = serde_json::from_slice(cov_bytes).unwrap();
            assert_eq!(
                cov_val["coverageDecisionDigest"],
                ok_adm["coverageDecisionDigest"]
            );
            assert_eq!(cov_val["footprintDigest"], ok_adm["footprintDigest"]);
            assert_eq!(cov_val["sourceCutDigests"], ok_adm["sourceCutDigests"]);
            let cov_str = String::from_utf8_lossy(cov_bytes);
            assert!(!cov_str.contains(&"d".repeat(64)));
            assert!(!cov_str.contains(&"e".repeat(64)));
            assert!(!cov_str.contains(&"f".repeat(64)));
        }

        #[test]
        fn cli_submission_completes_restricted_aggregate_with_valid_composition_and_blocks_without_opt_in_or_composition()
         {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("cr9-restricted-cli");
            let store_dir = tmp.path().join("store");

            // Build policy granting `display_name` + `visit_count` for RestrictedAggregate on ClinicRoster.
            let mut spec = build_policy_spec(&fix, &pair, BTreeSet::new());
            let end = fix
                .policy
                .interval_end_epoch_secs
                .max(live_now_epoch_secs() + 86_400);
            let interval = EffectiveInterval::new(fix.policy.interval_start_epoch_secs, end)
                .expect("live interval");
            spec.effective_interval = interval;
            spec.exportable_fields.insert("visit_count".to_owned());
            spec.field_classifications
                .insert("visit_count".to_owned(), FieldClassification::Protected);
            for grant in &mut spec.grants {
                grant.effective_interval = interval;
                if grant.mode == ReleaseMode::RestrictedAggregate {
                    grant.allowed_fields.insert("visit_count".to_owned());
                }
            }
            let policy = ReleasePolicy::from_spec(spec).expect("valid restricted policy");
            let (_store, _) = init_store_with_policy(&store_dir, &fix, policy, true);

            let cfg_disabled_path = tmp.path().join("cfg-no-restricted.json");
            let cfg_enabled_path = tmp.path().join("cfg-yes-restricted.json");
            let sub_cred_path = tmp.path().join("submitter.cred");
            fs::write(&sub_cred_path, format!("{SUBMITTER_SECRET_RAW}\n")).unwrap();

            for (path, allow_restricted) in [(&cfg_disabled_path, false), (&cfg_enabled_path, true)]
            {
                let cfg_json = json!({
                    "version": MANAGED_PUBLISH_CONFIG_VERSION,
                    "enabled": true,
                    "storeRoot": store_dir.display().to_string(),
                    "allowRestrictedAggregate": allow_restricted,
                    "authorizedSubmitters": {
                        &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                    },
                    "auditAccessSecret": AUDIT_SECRET_RAW,
                    "operatorSecret": OPERATOR_SECRET_RAW
                });
                fs::write(path, serde_json::to_string_pretty(&cfg_json).unwrap()).unwrap();
            }
            let cfg_disabled = load_managed_publish_config_path(
                &cfg_disabled_path,
                ManagedPublishLimits::default(),
            )
            .expect("load disabled cfg");
            let cfg_enabled = load_managed_publish_config_path(
                &cfg_enabled_path,
                ManagedPublishLimits::default(),
            )
            .expect("load enabled cfg");

            let wt = &fix.restricted_worked_trace;
            let cand_a = &wt.candidates["A"];
            let records_json: Vec<serde_json::Value> = cand_a
                .unit_indices
                .iter()
                .enumerate()
                .map(|(i, &idx)| {
                    let u = &wt.units[idx];
                    json!({
                        "grainId": format!("{}.g.{i}", cand_a.cell_id),
                        "unitKeys": { &wt.unit_key_fields[0]: u.unit },
                        "contributionMinorUnits": u.contribution
                    })
                })
                .collect();

            let restricted_comp_json = json!({
                "cutDigest": wt.cut_digest,
                "measureName": "visit_count",
                "timeBasis": wt.time_basis,
                "unitDomain": wt.unit_domain,
                "unitKeyFields": wt.unit_key_fields,
                "candidateCells": [{
                    "componentId": "comp.A",
                    "cellId": cand_a.cell_id,
                    "role": "baseline",
                    "publicLabels": { "clinic": "all-wards" },
                    "records": records_json
                }]
            });

            let base_cat = repo_root()
                .join("fixtures/publisher/dc03_catalog_base_v2.json")
                .display()
                .to_string();
            let comp_cat = repo_root()
                .join("fixtures/publisher/dc03_evidence_companion_v1.json")
                .display()
                .to_string();
            let admission_matching = verified_admission_for_cut(&wt.cut_digest, "aggregate_query");

            let make_restricted_req = |req_id: &str,
                                       adm: serde_json::Value,
                                       rc: Option<serde_json::Value>,
                                       total_val: i64| {
                let mut obj = json!({
                    "version": MANAGED_PUBLISH_REQUEST_VERSION,
                    "requestId": req_id,
                    "submitterId": fix.authorized_submitter_id,
                    "artifactName": format!("{req_id}.ken"),
                    "sessionExportAuthorized": true,
                    "policyId": fix.policy.policy_id,
                    "policyRevision": fix.policy.policy_revision,
                    "principal": fix.authorized_principal,
                    "audience": fix.entitled_audience,
                    "purpose": "purpose.partner-aggregate",
                    "destination": fix.destinations[1],
                    "operation": "export_bundle",
                    "providerNamespace": fix.policy.provider_namespace,
                    "scope": fix.policy.scope,
                    "mode": "restricted_aggregate",
                    "requestedFields": ["display_name", "visit_count"],
                    "outputShape": "bundle.portable/v2",
                    "template": "template.ken-v2/v1",
                    "distributionConditions": ["cond.no-redistribution"],
                    "baseCatalogPath": base_cat,
                    "companionCatalogPath": comp_cat,
                    "declaredCompositionDomain": fix.domains.partner_a_domain,
                    "carrierKind": "ken_binary_v2",
                    "bundleLabel": "cr9-restricted",
                    "bundleNote": "approved-restricted-summary",
                    "protectedMarkers": [],
                    "admission": adm,
                    "resultRows": [{
                        "display_name": "all-wards",
                        "visit_count": total_val
                    }],
                    "projection": {
                        "publicRelation": "PublicVisitSummary",
                        "approvedLabels": [{
                            "sourceField": "display_name",
                            "publicLabel": "clinic"
                        }],
                        "approvedMeasures": [{
                            "sourceField": "visit_count",
                            "publicLabel": "visit_count"
                        }]
                    }
                });
                if let Some(rc_val) = rc {
                    obj["restrictedComposition"] = rc_val;
                }
                obj
            };

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);

            // 1. Blocked when allowRestrictedAggregate == false (even with valid restrictedComposition).
            let req1_path = tmp.path().join("req-no-optin.json");
            let out1 = tmp.path().join("out-no-optin.ken");
            fs::write(
                &req1_path,
                serde_json::to_string(&make_restricted_req(
                    "req.cr9.no-optin",
                    admission_matching.clone(),
                    Some(restricted_comp_json.clone()),
                    267,
                ))
                .unwrap(),
            )
            .unwrap();
            let res1 = run_cli_submission_from_path_at(
                &cfg_disabled,
                &req1_path,
                &out1,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("no-optin runs");
            assert!(!res1.success);
            assert_eq!(res1.public_response, ManagedPublicResponse::blocked());
            assert!(!out1.exists());

            // 2. Blocked when restrictedComposition is missing (even with allowRestrictedAggregate == true).
            let req2_path = tmp.path().join("req-missing-rc.json");
            let out2 = tmp.path().join("out-missing-rc.ken");
            fs::write(
                &req2_path,
                serde_json::to_string(&make_restricted_req(
                    "req.cr9.missing-rc",
                    admission_matching.clone(),
                    None,
                    267,
                ))
                .unwrap(),
            )
            .unwrap();
            let res2 = run_cli_submission_from_path_at(
                &cfg_enabled,
                &req2_path,
                &out2,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("missing-rc runs");
            assert!(!res2.success);
            assert_eq!(res2.public_response, ManagedPublicResponse::blocked());
            assert!(!out2.exists());

            // 3. Blocked when admission.sourceCutDigests does not bind restrictedComposition.cutDigest.
            let req3_path = tmp.path().join("req-wrong-cut.json");
            let out3 = tmp.path().join("out-wrong-cut.ken");
            fs::write(
                &req3_path,
                serde_json::to_string(&make_restricted_req(
                    "req.cr9.wrong-cut",
                    verified_admission_json("unrelated-cut", "aggregate_query"),
                    Some(restricted_comp_json.clone()),
                    267,
                ))
                .unwrap(),
            )
            .unwrap();
            let res3 = run_cli_submission_from_path_at(
                &cfg_enabled,
                &req3_path,
                &out3,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("wrong-cut runs");
            assert!(!res3.success);
            assert!(!out3.exists());

            // 4. Blocked when resultRows measure total disagrees with U03 CheckedCellAnchor (268 != 267).
            let req4_path = tmp.path().join("req-tampered-sum.json");
            let out4 = tmp.path().join("out-tampered-sum.ken");
            fs::write(
                &req4_path,
                serde_json::to_string(&make_restricted_req(
                    "req.cr9.tampered-sum",
                    admission_matching.clone(),
                    Some(restricted_comp_json.clone()),
                    268,
                ))
                .unwrap(),
            )
            .unwrap();
            let res4 = run_cli_submission_from_path_at(
                &cfg_enabled,
                &req4_path,
                &out4,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("tampered-sum runs");
            assert!(
                !res4.success,
                "CheckedCellAnchor must refuse projected total 268 != verified sum 267"
            );
            assert!(!out4.exists());

            // 5. End-to-end GREEN through the real `ken publish submit` binary!
            let req_ok_path = tmp.path().join("req-ok-restricted.json");
            let out_ok = tmp.path().join("out-ok-restricted.ken");
            let audit_ok = tmp.path().join("audit-ok-restricted.jsonl");
            fs::write(
                &req_ok_path,
                serde_json::to_string_pretty(&make_restricted_req(
                    "req.cr9.allowed.001",
                    admission_matching,
                    Some(restricted_comp_json),
                    267,
                ))
                .unwrap(),
            )
            .unwrap();
            let proc = Command::new(ken_bin())
                .args([
                    "publish",
                    "submit",
                    "--config",
                    cfg_enabled_path.to_str().unwrap(),
                    "--request",
                    req_ok_path.to_str().unwrap(),
                    "--out",
                    out_ok.to_str().unwrap(),
                    "--submitter-credential-file",
                    sub_cred_path.to_str().unwrap(),
                    "--audit-log",
                    audit_ok.to_str().unwrap(),
                ])
                .output()
                .expect("run ken publish submit restricted");
            assert!(
                proc.status.success(),
                "CR-9: authorized RestrictedAggregate via CLI binary must succeed; stdout={} stderr={}",
                String::from_utf8_lossy(&proc.stdout),
                String::from_utf8_lossy(&proc.stderr)
            );
            assert!(out_ok.exists());
            let bundle = decode_carrier_v2(&fs::read(&out_ok).unwrap(), BundleLimitsV2::default())
                .expect("decode restricted carrier");
            let proj_bytes = bundle
                .files
                .iter()
                .find(|(p, _)| p == "cut/projected_claim.json")
                .map(|(_, b)| b.as_slice())
                .expect("U06 projected claim embedded in delivered restricted carrier");
            let proj_text = String::from_utf8_lossy(proj_bytes);
            assert!(proj_text.contains("267"));
            assert!(
                !proj_text.contains("emp-01"),
                "protected unit IDs must never leak"
            );
            assert!(
                !proj_text.contains("W-01"),
                "no hardcoded stub in restricted carrier"
            );
        }

        #[test]
        fn cli_submission_builds_real_classified_bundle_with_staged_projection_and_catches_note_markers_and_unprojected_fields()
         {
            let fix = load_dc08_fixture();
            let pair = load_dc03_catalog_pair();
            let tmp = TempDirGuard::new("cr10-real-bundle-and-surfaces");
            let store_dir = tmp.path().join("store");
            let (_store, _) = init_store(&store_dir, &fix, &pair, true, BTreeSet::new());

            let cfg_path = tmp.path().join("config.json");
            let cfg_json = json!({
                "version": MANAGED_PUBLISH_CONFIG_VERSION,
                "enabled": true,
                "storeRoot": store_dir.display().to_string(),
                "allowRestrictedAggregate": false,
                "authorizedSubmitters": {
                    &fix.authorized_submitter_id: SUBMITTER_SECRET_RAW
                },
                "auditAccessSecret": AUDIT_SECRET_RAW,
                "operatorSecret": OPERATOR_SECRET_RAW
            });
            fs::write(&cfg_path, serde_json::to_string(&cfg_json).unwrap()).unwrap();
            let cli_cfg =
                load_managed_publish_config_path(&cfg_path, ManagedPublishLimits::default())
                    .expect("load cli config");

            let base_cat = repo_root()
                .join("fixtures/publisher/dc03_catalog_base_v2.json")
                .display()
                .to_string();
            let comp_cat = repo_root()
                .join("fixtures/publisher/dc03_evidence_companion_v1.json")
                .display()
                .to_string();
            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET_RAW);

            // 1. Real classified bundle embeds verified QueryIr, real catalog bytes, and real request rows (no W-01 stub).
            let real_req_path = tmp.path().join("real-req.json");
            let real_out = tmp.path().join("real-out.ken");
            let real_req = json!({
                "version": MANAGED_PUBLISH_REQUEST_VERSION,
                "requestId": "req.cr10.real.001",
                "submitterId": fix.authorized_submitter_id,
                "artifactName": "real.ken",
                "sessionExportAuthorized": true,
                "policyId": fix.policy.policy_id,
                "policyRevision": fix.policy.policy_revision,
                "principal": fix.authorized_principal,
                "audience": fix.entitled_audience,
                "purpose": "purpose.public-report",
                "destination": fix.destinations[0],
                "operation": "export_bundle",
                "providerNamespace": fix.policy.provider_namespace,
                "scope": fix.policy.scope,
                "mode": "public_material",
                "requestedFields": ["display_name", "public_ward"],
                "outputShape": "bundle.portable/v2",
                "template": "template.ken-v2/v1",
                "distributionConditions": ["cond.no-redistribution"],
                "baseCatalogPath": base_cat,
                "companionCatalogPath": comp_cat,
                "declaredCompositionDomain": fix.domains.partner_a_domain,
                "carrierKind": "ken_binary_v2",
                "bundleLabel": "cr10-real",
                "bundleNote": "clean-public-summary",
                "protectedMarkers": [],
                "admission": verified_admission_json("cr10-real", "public_projection"),
                "resultRows": [
                    {"display_name": "Harbor Clinic", "public_ward": "North-7"}
                ]
            });
            fs::write(&real_req_path, serde_json::to_string(&real_req).unwrap()).unwrap();
            let real_outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &real_req_path,
                &real_out,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("real bundle submission runs");
            assert!(real_outcome.success);
            let bundle =
                decode_carrier_v2(&fs::read(&real_out).unwrap(), BundleLimitsV2::default())
                    .expect("decode real carrier");

            let query_bytes = bundle
                .files
                .iter()
                .find(|(p, _)| p == "query/public.json")
                .map(|(_, b)| b.as_slice())
                .expect("query entry present");
            let decoded_ir: QueryIr = serde_json::from_slice(query_bytes)
                .expect("query/public.json must be real QueryIr");
            assert_eq!(decoded_ir.version, DATA_QUERY_IR_VERSION);

            let base_bytes = bundle
                .files
                .iter()
                .find(|(p, _)| p == "catalog/base.json")
                .map(|(_, b)| b.as_slice())
                .expect("base catalog present");
            let expected_base =
                canonicalize_value_jcs(&serde_json::to_value(pair.base()).unwrap()).unwrap();
            assert_eq!(
                base_bytes,
                expected_base.as_slice(),
                "catalog/base.json must carry real CheckedCatalogPair base bytes"
            );

            let comp_bytes = bundle
                .files
                .iter()
                .find(|(p, _)| p == "catalog/evidence.json")
                .map(|(_, b)| b.as_slice())
                .expect("evidence catalog present");
            assert_eq!(
                comp_bytes,
                pair.companion_canonical_bytes().unwrap().as_slice(),
                "catalog/evidence.json must carry real CheckedCatalogPair companion bytes"
            );

            let result_bytes = bundle
                .files
                .iter()
                .find(|(p, _)| p == "expected/result.json")
                .map(|(_, b)| b.as_slice())
                .expect("expected/result.json present");
            let result_str = String::from_utf8_lossy(result_bytes);
            assert!(result_str.contains("Harbor Clinic"));
            assert!(result_str.contains("North-7"));
            assert!(
                !result_str.contains("W-01"),
                "hardcoded W-01 stub must be gone"
            );

            // 2. Forbidden marker in bundleNote is caught by DisclosureClassifier extra surface & staging!
            let marker = &fix.synthetic_markers[2];
            let note_req_path = tmp.path().join("note-marker-req.json");
            let note_out = tmp.path().join("note-marker.ken");
            let note_audit = tmp.path().join("note-marker-audit.jsonl");
            let mut note_req = real_req.clone();
            note_req["requestId"] = json!("req.cr10.note-marker.001");
            note_req["bundleNote"] = json!(format!("Approved summary leaking {marker}"));
            note_req["protectedMarkers"] = json!([marker]);
            fs::write(&note_req_path, serde_json::to_string(&note_req).unwrap()).unwrap();
            let note_outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &note_req_path,
                &note_out,
                Some(&submitter_secret),
                Some(&note_audit),
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("note marker submission runs");
            assert!(
                !note_outcome.success,
                "CR-10: forbidden marker in bundleNote must be blocked by disclosure/staging"
            );
            assert_eq!(
                note_outcome.public_response,
                ManagedPublicResponse::blocked()
            );
            assert!(!note_out.exists());
            assert_no_marker_or_secret_in_text(
                "cr10_note_stdout",
                &note_outcome.stdout_json,
                &fix.synthetic_markers,
                &[SUBMITTER_SECRET_RAW],
            );

            // 3. Unprojected field in resultRows is caught and blocked!
            let unproj_req_path = tmp.path().join("unprojected-field-req.json");
            let unproj_out = tmp.path().join("unprojected-field.ken");
            let mut unproj_req = real_req.clone();
            unproj_req["requestId"] = json!("req.cr10.unproj.001");
            unproj_req["requestedFields"] = json!(["display_name"]);
            unproj_req["resultRows"] = json!([
                {"display_name": "Harbor Clinic", "diagnosis_code": "FORBIDDEN-DX"}
            ]);
            fs::write(
                &unproj_req_path,
                serde_json::to_string(&unproj_req).unwrap(),
            )
            .unwrap();
            let unproj_outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &unproj_req_path,
                &unproj_out,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("unprojected field submission runs");
            assert!(
                !unproj_outcome.success,
                "CR-10: unprojected field in resultRows must be refused"
            );
            assert_eq!(
                unproj_outcome.public_response,
                ManagedPublicResponse::blocked()
            );
            assert!(!unproj_out.exists());

            // 4. StagedProjection path in PublicMaterial binds projection-to-payload checks end-to-end.
            let proj_req_path = tmp.path().join("public-proj-req.json");
            let proj_out = tmp.path().join("public-proj.ken");
            let mut proj_req = real_req;
            proj_req["requestId"] = json!("req.cr10.proj.001");
            proj_req["projection"] = json!({
                "publicRelation": "PublicClinicSummary",
                "approvedLabels": [{
                    "sourceField": "display_name",
                    "publicLabel": "clinic_name"
                }],
                "approvedMeasures": [{
                    "sourceField": "public_ward",
                    "publicLabel": "ward_code"
                }]
            });
            fs::write(&proj_req_path, serde_json::to_string(&proj_req).unwrap()).unwrap();
            let proj_outcome = run_cli_submission_from_path_at(
                &cli_cfg,
                &proj_req_path,
                &proj_out,
                Some(&submitter_secret),
                None,
                fix.policy.evaluated_at_epoch_secs,
                ManagedPublishLimits::default(),
            )
            .expect("public projection submission runs");
            assert!(
                proj_outcome.success,
                "CR-10: PublicMaterial with valid U06 StagedProjection must succeed"
            );
            let proj_bundle =
                decode_carrier_v2(&fs::read(&proj_out).unwrap(), BundleLimitsV2::default())
                    .expect("decode projected carrier");
            let claim_bytes = proj_bundle
                .files
                .iter()
                .find(|(p, _)| p == "cut/projected_claim.json")
                .map(|(_, b)| b.as_slice())
                .expect("projected claim embedded when projection is configured");
            let claim_text = String::from_utf8_lossy(claim_bytes);
            assert!(claim_text.contains("Harbor Clinic"));
            assert!(claim_text.contains("North-7"));
        }
    }
}
