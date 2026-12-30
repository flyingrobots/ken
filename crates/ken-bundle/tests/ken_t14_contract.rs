//! Contract tests for `T14` — Apply the publication gate to every child and carrier
//! (`RFC 13` §4–§5, `RFC 12` §3–§6, `PR07`, `flyingrobots/ken#119`).
//!
//! Structured into `ken_t14_contract::golden` and `ken_t14_contract::boundary` so:
//! - `cargo test -p ken-bundle --test ken_t14_contract`
//! - `cargo test -p ken-bundle --test ken_t14_contract ken_t14_contract::golden`
//! - `cargo test -p ken-bundle --test ken_t14_contract ken_t14_contract::boundary`
//!
//! execute the exact acceptance probes for `flyingrobots/ken#119` (`PR07`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_t14_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    use ken_bundle::publisher::{
        AdapterInterface, AggregateOnlyChildRequest, AggregateOnlyRebuildError,
        AggregateOnlyRebuildOutcome, AnalysisLimits, ApprovedColumnSpec, AudienceRecord,
        BranchValueBasis, CandidateCellComponent, CandidateCellRole, CandidateQuerySpec,
        CatalogPairBinding, CellResolutionRequest, CheckedCellContributions, ChildCandidateCarrier,
        ChildParentLinkPolicy, ChildPublishRequest, ChildReleaseBindingError, ChildRetryRequest,
        CommitCandidateInput, ContributionBounds, ContributionRecord, DeliveryIntentState,
        DisclosureClassifier, DisclosureContext, EffectiveInterval, ExactContributionBounds,
        FieldClassification, GrantEffect, HistoryAvailability, HistoryQueryRequest,
        HistoryWatermarkCheck, InstrumentedSink, ManagedChildPublisher, ManagedGateConfig,
        ManagedPublicResponse, ManagedPublicationGate, ManagedSubmission, OverlapEdge,
        OverlapIndex, OverlapIndexSpec, OverlapResolution, PreaggregationMode,
        PrivateBranchProvenance, PrivilegedAuditLog, PrivilegedAuditReason, ProjectedScalar,
        ProjectionSpec, ProtectionUnitSpec, PublisherDeliveryWorker, PublisherStore,
        QueryAccessState, RELEASE_BLOCKED_CODE, ReconciledIntentClassification, ReleaseAuthRequest,
        ReleaseCoverageBinding, ReleaseGrant, ReleaseMode, ReleasePolicy, ReleasePolicySpec,
        ReleaseVerdict, RendererApproval, RestrictedAggregateRules, RestrictedCompositionInput,
        SeparationEvidence, SessionExportState, SinkFaultAction, SourceFanout,
        StagedCandidateInput, StagedCarrierKind, StagingLimits, StagingOutcome, StagingRequest,
        StagingTarget, StoreInitConfig, StoreLimits, SubmitterSecret, TracingDeliverySink,
        UnitKeyValue, UnitMapping, UnitResolutionOutcome, rebuild_aggregate_only_child,
        replay_projected_claim_bytes, replayable_child_allowed_roles, resolve_cell_contributions,
        stage_publication, verify_aggregate_only_carrier_clean, verify_committed_child_release,
        verify_detached_child_decision,
    };
    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, ChildAssemblyLimits,
        ChildAssemblyPolicy, ChildPresentationSpec, ChildReleaseStatus, ChildScenarioSpec,
        HtmlCarrierLimits, HtmlCarrierProfile, HtmlShellSpec, OfflineReaderShellSpec,
        PortableBundleV2, StagedChildInvestigation, assemble_staged_child_investigation,
        build_hypothetical_html_shell, export_bundle_v2, extract_carrier_bytes_from_html,
        render_html_carrier_v2,
    };
    use ken_canon::{ExactInt, canonicalize_value_jcs};
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageManifest,
        CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind, EvidenceLimits,
        EvidenceSubject, ObservationKind, OperationKind, PopulationDomain, SegmentDescriptor,
        TypedFieldRef, WitnessCheckResult, manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintLimits;
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
        TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AggregateOp, AudienceGrant, CheckedAdmissionOutcome, CheckedAdmissionRequest,
        CheckedAuthorization, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
        DiagnosticDisclosurePolicy, Expr, FieldMeta, GroupKey, Layer, Measure, MeasureLaw,
        NullsOrder, ProjectedField, QueryIr, QueryNode, RelationMeta, RelationRef, SemanticType,
        SortDirection, SortKey, admit_checked_query,
    };
    use ken_delta::{
        BRANCH_RECEIPT_VERSION, BranchDeltaStatus, BranchLineageRecord, BranchReceipt,
        ScenarioIdentity, canonical_branch_lineage_jcs, canonical_branch_receipt_jcs,
        compute_scenario_digest, verify_branch_lineage,
    };
    use ken_exec::{
        CheckedDispatchContracts, CheckedDispatchRequest, CheckedExecutionResult,
        DERIVATION_RECEIPT_VERSION, DerivationReceipt, ExecContext, ExecutionMetadata,
        InMemoryCutProvider, Row, Value, execute_checked,
    };
    use ken_history::{
        AssertionOverlay, AssertionOverlayTarget, OverlayBinding, compute_assertion_overlay_digest,
        serialize_assertion_overlay_jcs,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, NumericProfile,
        profile_digest_hex,
    };
    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    pub(super) struct TempStoreDir {
        path: PathBuf,
    }

    impl TempStoreDir {
        pub(super) fn new(label: &str) -> Self {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("ken-t14-{label}-{}-{seq}", std::process::id()));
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

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct PolicyFixture {
        pub(super) policy_id: String,
        pub(super) policy_revision: u64,
        pub(super) issuer_id: String,
        pub(super) provider_namespace: String,
        pub(super) scope: String,
        pub(super) authorized_parent_link_relationship: String,
        pub(super) evaluated_at_epoch_secs: i64,
        pub(super) interval_start_epoch_secs: i64,
        pub(super) interval_end_epoch_secs: i64,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct IdentitiesFixture {
        pub(super) principal: String,
        pub(super) submitter_id: String,
        pub(super) public_audience: String,
        pub(super) partner_audience_a: String,
        pub(super) partner_audience_b: String,
        pub(super) public_destination: String,
        pub(super) partner_destination_a: String,
        pub(super) partner_destination_b: String,
        pub(super) public_domain: String,
        pub(super) partner_domain_a: String,
        pub(super) partner_domain_b: String,
        pub(super) public_refusal_code: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct ApprovedChildScenarioFixture {
        pub(super) scenario_id: String,
        pub(super) base_cut_digest: String,
        pub(super) scope_digest: String,
        pub(super) title: String,
        pub(super) static_summary: String,
        pub(super) substituted_shell_title: String,
        pub(super) substituted_shell_summary: String,
        pub(super) private_branch_note: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct AggregateCellFixture {
        pub(super) cohort: String,
        pub(super) total_minor_units: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct AggregateOnlyRebuildFixture {
        pub(super) public_relation: String,
        pub(super) assessment_id: String,
        pub(super) private_scenario_id: String,
        pub(super) private_branch_note: String,
        pub(super) private_cut_digest: String,
        pub(super) cells: Vec<AggregateCellFixture>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct UnitPairFixture {
        pub(super) unit: String,
        pub(super) contribution: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct SalaryIsolationFixture {
        pub(super) cut_digest: String,
        pub(super) measure_name: String,
        pub(super) time_basis: String,
        pub(super) unit_domain: String,
        pub(super) unit_key_fields: Vec<String>,
        pub(super) min_distinct_units: u64,
        pub(super) min_minor_units: String,
        pub(super) max_minor_units: String,
        pub(super) units: Vec<UnitPairFixture>,
        pub(super) parent_unit_indices: Vec<usize>,
        pub(super) child_unit_indices: Vec<usize>,
        pub(super) isolated_unit: String,
        pub(super) isolated_salary: String,
        pub(super) parent_expected_sum: String,
        pub(super) child_expected_sum: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct PendingReviewFixture {
        pub(super) scenario_id: String,
        pub(super) detail: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct ConcurrentRaceFixture {
        pub(super) cut_digest: String,
        pub(super) measure_name: String,
        pub(super) time_basis: String,
        pub(super) unit_domain: String,
        pub(super) unit_key_fields: Vec<String>,
        pub(super) min_distinct_units: u64,
        pub(super) min_minor_units: String,
        pub(super) max_minor_units: String,
        pub(super) units: Vec<UnitPairFixture>,
        pub(super) parent_indices: Vec<usize>,
        pub(super) child_b_indices: Vec<usize>,
        pub(super) child_c_indices: Vec<usize>,
        pub(super) race_rounds: usize,
        pub(super) stress_seed: u64,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct Pr07Fixture {
        pub(super) fixture_version: String,
        pub(super) probe: String,
        pub(super) card: String,
        pub(super) policy: PolicyFixture,
        pub(super) identities: IdentitiesFixture,
        pub(super) approved_child_scenario: ApprovedChildScenarioFixture,
        pub(super) aggregate_only_rebuild: AggregateOnlyRebuildFixture,
        pub(super) salary_isolation_trace: SalaryIsolationFixture,
        pub(super) pending_review_scenario: PendingReviewFixture,
        pub(super) concurrent_race_trace: ConcurrentRaceFixture,
        pub(super) mid_write_retry_cut_fractions: Vec<usize>,
    }

    pub(super) fn load_pr07_fixture() -> Pr07Fixture {
        let path = repo_root().join("fixtures/publisher/pr07_child_publication_cases.json");
        let raw = fs::read_to_string(&path).expect("read pr07_child_publication_cases.json");
        serde_json::from_str(&raw).expect("parse pr07_child_publication_cases.json")
    }

    pub(super) fn load_dc03_catalog_pair() -> CheckedCatalogPair {
        let base =
            fs::read_to_string(repo_root().join("fixtures/publisher/dc03_catalog_base_v2.json"))
                .expect("read dc03 base catalog");
        let comp = fs::read_to_string(
            repo_root().join("fixtures/publisher/dc03_evidence_companion_v1.json"),
        )
        .expect("read dc03 companion catalog");
        load_checked_catalog_pair_json(&base, &comp).expect("load dc03 catalog pair")
    }

    pub(super) fn default_analysis_limits() -> AnalysisLimits {
        AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        }
    }

    pub(super) fn concurrent_store_limits() -> StoreLimits {
        StoreLimits {
            max_record_bytes: 64 * 1024 * 1024,
            max_blob_bytes: 64 * 1024 * 1024,
            max_lock_wait_attempts: 2_000,
            lock_retry_delay_ms: 5,
        }
    }

    pub(super) fn build_public_query() -> QueryIr {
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
                    alias: "display_name".to_owned(),
                    expr: Expr::Field {
                        field_id: "display_name".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    semantic_type: SemanticType::String,
                }],
            },
        }
    }

    pub(super) fn build_candidate_query_spec() -> CandidateQuerySpec {
        CandidateQuerySpec {
            dataset_id: "ClinicPublicRoster".to_owned(),
            query: build_public_query(),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        }
    }

    pub(super) fn build_policy(
        fx: &Pr07Fixture,
        pair: &CheckedCatalogPair,
        policy_id: &str,
        composition_domain: &str,
        audience: &str,
        destination: &str,
        min_distinct_units: u64,
        min_minor_units: i64,
        max_minor_units: i64,
    ) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair");
        let effective_interval = EffectiveInterval::new(
            fx.policy.interval_start_epoch_secs,
            fx.policy.interval_end_epoch_secs,
        )
        .expect("effective interval");
        let bounds = ContributionBounds::new(min_minor_units, max_minor_units).expect("bounds");
        let restricted =
            RestrictedAggregateRules::new(min_distinct_units, bounds).expect("restricted rules");
        let rel = fx.policy.authorized_parent_link_relationship.clone();

        let public_grant = ReleaseGrant {
            grant_id: format!("grant.public.{audience}.{destination}"),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::PublicMaterial,
            principals: BTreeSet::from([fx.identities.principal.clone()]),
            audience: audience.to_owned(),
            purpose: "purpose.child-publication".to_owned(),
            destination: destination.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from([fx.policy.scope.clone()]),
            allowed_fields: BTreeSet::from(["display_name".to_owned()]),
            allowed_relationships: BTreeSet::from([rel.clone()]),
            allowed_output_shapes: BTreeSet::from([
                "bundle.portable/v2".to_owned(),
                "html.inert/v1".to_owned(),
            ]),
            allowed_templates: BTreeSet::from([
                "template.ken-v2/v1".to_owned(),
                "template.html-inert/v1".to_owned(),
            ]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        };

        let restricted_grant = ReleaseGrant {
            grant_id: format!("grant.restricted.{audience}.{destination}"),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::RestrictedAggregate,
            principals: BTreeSet::from([fx.identities.principal.clone()]),
            audience: audience.to_owned(),
            purpose: "purpose.child-publication".to_owned(),
            destination: destination.to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from([fx.policy.scope.clone()]),
            allowed_fields: BTreeSet::from(["display_name".to_owned(), "visit_count".to_owned()]),
            allowed_relationships: BTreeSet::from([rel.clone()]),
            allowed_output_shapes: BTreeSet::from([
                "bundle.portable/v2".to_owned(),
                "html.inert/v1".to_owned(),
            ]),
            allowed_templates: BTreeSet::from([
                "template.ken-v2/v1".to_owned(),
                "template.html-inert/v1".to_owned(),
            ]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
        };

        ReleasePolicy::from_spec(ReleasePolicySpec {
            version: "ken.release-policy/v1".to_owned(),
            policy_id: policy_id.to_owned(),
            revision: fx.policy.policy_revision,
            issuer: fx.policy.issuer_id.clone(),
            effective_interval,
            permitted_principals: BTreeSet::from([fx.identities.principal.clone()]),
            permitted_audiences: BTreeSet::from([audience.to_owned()]),
            permitted_purposes: BTreeSet::from(["purpose.child-publication".to_owned()]),
            permitted_destinations: BTreeSet::from([destination.to_owned()]),
            permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            catalog_pair,
            provider_namespaces: BTreeSet::from([fx.policy.provider_namespace.clone()]),
            permitted_cut_scopes: BTreeSet::from([fx.policy.scope.clone()]),
            unit_of_protection: Some("employee_id".to_owned()),
            identity_domains: BTreeSet::from(["domain.employee".to_owned()]),
            exportable_fields: BTreeSet::from([
                "display_name".to_owned(),
                "visit_count".to_owned(),
            ]),
            exportable_relationships: BTreeSet::from([rel]),
            permitted_transformations: BTreeSet::from([
                "identity".to_owned(),
                "rename".to_owned(),
                "sum".to_owned(),
                "group_key".to_owned(),
                "sum_exact".to_owned(),
            ]),
            permitted_output_shapes: BTreeSet::from([
                "bundle.portable/v2".to_owned(),
                "html.inert/v1".to_owned(),
            ]),
            permitted_templates: BTreeSet::from([
                "template.ken-v2/v1".to_owned(),
                "template.html-inert/v1".to_owned(),
            ]),
            auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
            composition_domain: composition_domain.to_owned(),
            protected_facts: BTreeSet::from(["individual_salary".to_owned()]),
            review_triggers: BTreeSet::from(["trigger.manual-hold".to_owned()]),
            analysis_limits: default_analysis_limits(),
            field_classifications: BTreeMap::from([
                ("display_name".to_owned(), FieldClassification::Public),
                ("visit_count".to_owned(), FieldClassification::Protected),
            ]),
            restricted_aggregate: Some(restricted),
            grants: vec![public_grant, restricted_grant],
        })
        .expect("valid release policy")
    }

    pub(super) fn build_overlap_index(fx: &Pr07Fixture, link_partners: bool) -> OverlapIndex {
        let verified = |id: &str| SeparationEvidence::VerifiedDisjoint {
            attestation_id: format!("att.{id}"),
            attested_by: fx.policy.issuer_id.clone(),
        };
        let edges = if link_partners {
            vec![OverlapEdge::Collusion {
                audience_a: fx.identities.partner_audience_a.clone(),
                audience_b: fx.identities.partner_audience_b.clone(),
                basis: "overlapping committee membership".to_owned(),
            }]
        } else {
            Vec::new()
        };
        OverlapIndex::from_spec(OverlapIndexSpec {
            generation: 1,
            public_domains: BTreeSet::from([fx.identities.public_domain.clone()]),
            audiences: vec![
                AudienceRecord {
                    audience_id: fx.identities.public_audience.clone(),
                    aliases: BTreeSet::new(),
                    composition_domains: BTreeSet::from([fx.identities.public_domain.clone()]),
                    collusion_groups: BTreeSet::from(["cg.public".to_owned()]),
                    policy_namespaces: BTreeSet::from(["ns.public".to_owned()]),
                    separation: verified("public"),
                },
                AudienceRecord {
                    audience_id: fx.identities.partner_audience_a.clone(),
                    aliases: BTreeSet::new(),
                    composition_domains: BTreeSet::from([fx.identities.partner_domain_a.clone()]),
                    collusion_groups: BTreeSet::from(["cg.partner.shared".to_owned()]),
                    policy_namespaces: BTreeSet::from(["ns.partner".to_owned()]),
                    separation: verified("partner-a"),
                },
                AudienceRecord {
                    audience_id: fx.identities.partner_audience_b.clone(),
                    aliases: BTreeSet::new(),
                    composition_domains: BTreeSet::from([fx.identities.partner_domain_b.clone()]),
                    collusion_groups: BTreeSet::from(["cg.partner.shared".to_owned()]),
                    policy_namespaces: BTreeSet::from(["ns.partner".to_owned()]),
                    separation: verified("partner-b"),
                },
            ],
            edges,
        })
        .expect("valid overlap index")
    }

    pub(super) fn build_auth_request(
        fx: &Pr07Fixture,
        pair: &CheckedCatalogPair,
        policy_id: &str,
        audience: &str,
        destination: &str,
        mode: ReleaseMode,
        is_html: bool,
        include_parent_relationship: bool,
    ) -> ReleaseAuthRequest {
        let mut requested_fields = BTreeSet::from(["display_name".to_owned()]);
        let mut requested_transformations =
            BTreeSet::from(["identity".to_owned(), "rename".to_owned()]);
        if mode == ReleaseMode::RestrictedAggregate {
            requested_fields.insert("visit_count".to_owned());
            requested_transformations.extend([
                "sum".to_owned(),
                "group_key".to_owned(),
                "sum_exact".to_owned(),
            ]);
        }
        let requested_relationships = if include_parent_relationship {
            BTreeSet::from([fx.policy.authorized_parent_link_relationship.clone()])
        } else {
            BTreeSet::new()
        };
        ReleaseAuthRequest {
            policy_id: policy_id.to_owned(),
            policy_revision: fx.policy.policy_revision,
            principal: fx.identities.principal.clone(),
            audience: audience.to_owned(),
            purpose: "purpose.child-publication".to_owned(),
            destination: destination.to_owned(),
            operation: "export_bundle".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair"),
            provider_namespace: fx.policy.provider_namespace.clone(),
            scope: fx.policy.scope.clone(),
            mode,
            requested_fields,
            requested_relationships,
            requested_transformations,
            output_shape: if is_html {
                "html.inert/v1".to_owned()
            } else {
                "bundle.portable/v2".to_owned()
            },
            template: if is_html {
                "template.html-inert/v1".to_owned()
            } else {
                "template.ken-v2/v1".to_owned()
            },
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
            query_access: QueryAccessState::Established,
            session_export: SessionExportState::Authorized,
            overlap_resolution: OverlapResolution::Resolved,
            history_availability: HistoryAvailability::Available,
            active_review_triggers: BTreeSet::new(),
        }
    }

    pub(super) fn build_history_request(
        fx: &Pr07Fixture,
        policy_id: &str,
        audience: &str,
        composition_domain: &str,
    ) -> HistoryQueryRequest {
        HistoryQueryRequest {
            target_audience: audience.to_owned(),
            policy_id: policy_id.to_owned(),
            policy_revision: fx.policy.policy_revision,
            candidate_composition_domain: composition_domain.to_owned(),
            candidate_artifact_name: "pr07-child.carrier".to_owned(),
            limits: default_analysis_limits(),
            watermark_check: HistoryWatermarkCheck::LedgerOnly,
        }
    }

    pub(super) fn build_parent_and_staged_child(
        fx: &Pr07Fixture,
        scenario_id: &str,
        target_fact_id: &str,
        parent_salt: &str,
    ) -> (PortableBundleV2, StagedChildInvestigation) {
        build_parent_and_staged_child_with_custom_entries(
            fx,
            scenario_id,
            target_fact_id,
            parent_salt,
            format!("{{\"display_name\":\"Clinic A ({parent_salt})\"}}\n").into_bytes(),
            br#"{"rows":[]}"#.to_vec(),
        )
    }

    pub(super) fn build_parent_and_staged_child_with_custom_entries(
        fx: &Pr07Fixture,
        scenario_id: &str,
        target_fact_id: &str,
        parent_salt: &str,
        pinned_input_bytes: Vec<u8>,
        parent_expected_result_bytes: Vec<u8>,
    ) -> (PortableBundleV2, StagedChildInvestigation) {
        build_parent_and_staged_child_with_inherited_evidence(
            fx,
            scenario_id,
            target_fact_id,
            parent_salt,
            pinned_input_bytes,
            parent_expected_result_bytes,
            br#"{"rows":[]}"#.to_vec(),
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder parameterizes custom inherited parent baseline entries"
    )]
    pub(super) fn build_parent_and_staged_child_with_inherited_evidence(
        fx: &Pr07Fixture,
        scenario_id: &str,
        target_fact_id: &str,
        parent_salt: &str,
        pinned_input_bytes: Vec<u8>,
        parent_expected_result_bytes: Vec<u8>,
        parent_expected_lineage_bytes: Vec<u8>,
        parent_expected_explanation_bytes: Option<Vec<u8>>,
    ) -> (PortableBundleV2, StagedChildInvestigation) {
        let base_cut = fx.approved_child_scenario.base_cut_digest.clone();
        let scope_digest = fx.approved_child_scenario.scope_digest.clone();
        let res_profile_bytes = br#"{"version":"ken.resolution-profile/v1"}"#.to_vec();
        let res_profile_digest = sha256_hex(&res_profile_bytes);

        let mut parent_entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/query.json".to_owned(),
                bytes: canonicalize_value_jcs(
                    &serde_json::to_value(build_public_query()).expect("query json"),
                )
                .expect("jcs query"),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.json".to_owned(),
                bytes: br#"{"catalog":"pr07-base"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.json".to_owned(),
                bytes: br#"{"catalog":"pr07-evidence"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: br#"{"profile":"bunny.exact/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/execution.json".to_owned(),
                bytes: br#"{"profile":"ken.exec/v1"}"#.to_vec(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ResolutionProfile,
                path: "profiles/resolution.json".to_owned(),
                bytes: res_profile_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "evidence/coverage-manifest.json".to_owned(),
                bytes: format!("{{\"manifest\":\"pr07\",\"salt\":\"{parent_salt}\"}}").into_bytes(),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "inputs/roster.jsonl".to_owned(),
                bytes: pinned_input_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: parent_expected_result_bytes,
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: parent_expected_lineage_bytes,
            },
        ];
        if let Some(expl_bytes) = parent_expected_explanation_bytes {
            parent_entries.push(BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedExplanation,
                path: "expected/explanation.json".to_owned(),
                bytes: expl_bytes,
            });
        }

        let parent = export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            parent_entries,
            BundleLimitsV2::default(),
        )
        .expect("export parent baseline");

        let overlay = AssertionOverlay::new(
            scenario_id.to_owned(),
            OverlayBinding {
                base_cut_digest: base_cut.clone(),
                provider: "parley".to_owned(),
                namespace: fx.policy.provider_namespace.clone(),
                relation: fx.policy.scope.clone(),
                scope_digest: scope_digest.clone(),
            },
            vec![
                AssertionOverlayTarget::new(target_fact_id.to_owned(), "run-1".to_owned(), 2)
                    .expect("overlay target"),
            ],
        )
        .expect("overlay");
        let overlay_digest = compute_assertion_overlay_digest(&overlay).expect("overlay digest");
        let overlay_json = serialize_assertion_overlay_jcs(&overlay)
            .expect("overlay jcs")
            .into_bytes();

        let digest_c = "c".repeat(64);
        let digest_d = "d".repeat(64);
        let digest_e = "e".repeat(64);
        let digest_f = "f".repeat(64);

        let baseline_receipt = DerivationReceipt {
            version: DERIVATION_RECEIPT_VERSION.to_owned(),
            derivation_digest: digest_c.clone(),
            result_digest: digest_d.clone(),
            query_ir_digest: digest_e.clone(),
            cut_digest: base_cut.clone(),
            catalog_digest: digest_f.clone(),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: digest_e.clone(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            authorized_scope: vec![fx.policy.scope.clone()],
            lineage_refs: Vec::new(),
            row_count: 0,
            metadata: ExecutionMetadata {
                invocation_id: "pr07-inv".to_owned(),
                physical_plan_id: "pr07-plan".to_owned(),
                elapsed_ms: 0,
                cache_hit: false,
            },
        };
        let baseline_receipt_json =
            serde_json::to_vec(&baseline_receipt).expect("baseline receipt json");

        let lineage = BranchLineageRecord::from_rows(&[]).expect("lineage");
        let lineage_digest = verify_branch_lineage(&lineage).expect("lineage digest");
        let lineage_json = canonical_branch_lineage_jcs(&lineage)
            .expect("lineage jcs")
            .into_bytes();

        let scenario_identity = ScenarioIdentity::new(
            base_cut.clone(),
            overlay_digest.clone(),
            res_profile_digest.clone(),
        )
        .expect("scenario identity");
        let scenario_digest = compute_scenario_digest(&scenario_identity)
            .expect("scenario digest")
            .into_inner();

        let branch_receipt = BranchReceipt {
            version: BRANCH_RECEIPT_VERSION.to_owned(),
            is_counterfactual: true,
            scenario_id: scenario_id.to_owned(),
            scenario_digest,
            overlay_digest,
            parent_artifact_digest: parent.artifact_digest().to_owned(),
            base_cut_digest: base_cut,
            baseline_derivation_digest: digest_c,
            baseline_result_digest: digest_d,
            query_ir_digest: digest_e.clone(),
            catalog_digest: digest_f.clone(),
            evidence_catalog_digest: digest_f.clone(),
            numeric_profile_digest: digest_e,
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            resolution_profile_digest: res_profile_digest,
            scope_digest,
            footprint_digest: digest_f.clone(),
            coverage_decision_digest: digest_f.clone(),
            resolution_trace_digest: digest_f.clone(),
            lineage_digest,
            result_digest: digest_f.clone(),
            delta_status: BranchDeltaStatus::UnsupportedDecomposition,
            delta_digest: None,
        };
        let branch_receipt_json = canonical_branch_receipt_jcs(&branch_receipt)
            .expect("branch receipt jcs")
            .into_bytes();

        let expected_result_json =
            format!("{{\"resultDigest\":\"{digest_f}\",\"rows\":[]}}").into_bytes();

        let scenario = ChildScenarioSpec {
            assertion_overlay_json: overlay_json,
            baseline_receipt_json,
            branch_receipt_json,
            expected_result_json,
            expected_lineage_json: lineage_json,
            expected_explanation_json: None,
            coverage_decision_json: None,
            resolution_profile_json: None,
            trust_snapshot_json: None,
        };
        let presentation = ChildPresentationSpec {
            title: fx.approved_child_scenario.title.clone(),
            static_summary: fx.approved_child_scenario.static_summary.clone(),
            ..ChildPresentationSpec::default()
        };
        let staged_child = assemble_staged_child_investigation(
            &parent,
            scenario,
            &ChildAssemblyPolicy::default(),
            &presentation,
            ChildAssemblyLimits::default(),
        )
        .expect("assemble staged child investigation");

        (parent, staged_child)
    }

    pub(super) fn renderer_for_branch(is_html: bool) -> RendererApproval {
        if is_html {
            RendererApproval {
                template_id: "template.html-inert/v1".to_owned(),
                output_shape: "html.inert/v1".to_owned(),
                carrier_kind: StagedCarrierKind::HtmlInertV1,
                approved_shell_version: Some("ken.shell-inert/v1".to_owned()),
                approved_wasm_sha256: None,
                approved_script_sha256_integrity: None,
                approved_style_sha256_integrity: None,
                approved_worker_sha256: None,
                allowed_bundle_roles: replayable_child_allowed_roles(),
                allow_nested_carriers: false,
                allow_external_entries: false,
            }
        } else {
            RendererApproval {
                template_id: "template.ken-v2/v1".to_owned(),
                output_shape: "bundle.portable/v2".to_owned(),
                carrier_kind: StagedCarrierKind::KenBinaryV2,
                approved_shell_version: None,
                approved_wasm_sha256: None,
                approved_script_sha256_integrity: None,
                approved_style_sha256_integrity: None,
                approved_worker_sha256: None,
                allowed_bundle_roles: replayable_child_allowed_roles(),
                allow_nested_carriers: false,
                allow_external_entries: false,
            }
        }
    }

    pub(super) fn renderer_for_baseline(is_html: bool) -> RendererApproval {
        let mut r = renderer_for_branch(is_html);
        let mut roles = RendererApproval::standard_baseline_roles();
        roles.insert(BundleRoleV2::ResolutionProfile);
        r.allowed_bundle_roles = roles;
        r
    }

    pub(super) fn target_for_child(
        fx: &Pr07Fixture,
        staged_child: &StagedChildInvestigation,
        is_html: bool,
    ) -> StagingTarget {
        if is_html {
            let shell = build_hypothetical_html_shell(
                &fx.approved_child_scenario.title,
                &fx.approved_child_scenario.static_summary,
                "ken.shell-inert/v1",
                &staged_child.dependency_inventory().scenario_id,
                &staged_child.dependency_inventory().parent_artifact_digest,
            );
            StagingTarget::HtmlInertV1 {
                profile: HtmlCarrierProfile::V1,
                shell,
            }
        } else {
            StagingTarget::KenBinaryV2
        }
    }

    pub(super) fn resolve_checked_cell(
        cut_digest: &str,
        measure_name: &str,
        time_basis: &str,
        unit_domain: &str,
        unit_key_fields: &[String],
        cell_id: &str,
        min_distinct_units: u64,
        min_minor: i128,
        max_minor: i128,
        units: &[UnitPairFixture],
        indices: &[usize],
    ) -> CheckedCellContributions {
        let unit_spec = ProtectionUnitSpec::new(unit_domain, unit_key_fields.to_vec())
            .expect("protection unit spec");
        let records: Vec<ContributionRecord> = indices
            .iter()
            .enumerate()
            .map(|(i, &idx)| {
                let u = &units[idx];
                ContributionRecord {
                    grain_id: format!("rec-{cell_id}-{i}"),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        unit_key_fields[0].clone(),
                        Some(UnitKeyValue::String(u.unit.clone())),
                    )])),
                    contribution_minor_units: u
                        .contribution
                        .parse::<i128>()
                        .expect("parse contribution"),
                    source_fanout: SourceFanout::None,
                }
            })
            .collect();

        let req = CellResolutionRequest {
            cell_id: cell_id.to_owned(),
            cut_digest: cut_digest.to_owned(),
            measure_name: measure_name.to_owned(),
            time_basis: time_basis.to_owned(),
            unit_spec,
            min_distinct_units,
            bounds: ExactContributionBounds::new(min_minor, max_minor).expect("bounds"),
            limits: default_analysis_limits(),
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            records,
        };
        match resolve_cell_contributions(&req).expect("resolve cell") {
            UnitResolutionOutcome::Checked(cell) => *cell,
            UnitResolutionOutcome::Blocked { reasons, .. } => {
                panic!("expected checked cell for {cell_id}, got blocked: {reasons:?}")
            }
        }
    }

    pub(super) fn build_checked_aggregate_execution(
        fx: &Pr07Fixture,
        pair: &CheckedCatalogPair,
        audience: &str,
    ) -> (CheckedExecutionResult, QueryIr) {
        const PROVIDER_KIND: &str = "parley-vous";
        const RESOLVER_VERSION: &str = "ken.resolver/v1";
        const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
        const ADMISSION_POLICY_DIGEST: &str =
            "6666666666666666666666666666666666666666666666666666666666666666";
        const POPULATION_SCOPE: &str = "relation=ClinicRoster;layer=silver";
        const VALID_FROM: &str = "2026-01-01T00:00:00Z";
        const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";
        const KEY_ID: &str = "key.pr07.agg.1";
        const SECRET_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let query = QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Group {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        name: fx.policy.scope.clone(),
                        layer: Layer::Silver,
                        schema_digest: None,
                    },
                }),
                keys: vec![GroupKey {
                    alias: "cohort".to_owned(),
                    expr: Expr::Field {
                        field_id: "display_name".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![Measure {
                    alias: "total_minor_units".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(Expr::Field {
                        field_id: "visit_count".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        };

        let cut_digest = fx.aggregate_only_rebuild.private_cut_digest.clone();
        let catalog_pair =
            PinnedCatalogPair::new(pair.base_digest(), pair.companion_digest()).expect("pair");
        let scope = ScopeBinding::new(audience, POPULATION_SCOPE).expect("scope");
        let exact_profile_digest =
            profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");
        let subject = EvidenceSubject {
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: fx.policy.provider_namespace.clone(),
            native_cut_digest: cut_digest.clone(),
            resolver_version: RESOLVER_VERSION.to_owned(),
            catalog_digest: pair.base_digest().to_owned(),
            evidence_catalog_digest: Some(pair.companion_digest().to_owned()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: exact_profile_digest,
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        };

        let admitted_at = UtcTimestamp::parse("2026-04-01T00:00:00Z").expect("admitted_at");
        let dispatched_at = UtcTimestamp::parse("2026-04-01T00:01:00Z").expect("dispatched_at");

        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(KEY_ID, KEN_HMAC_SHA256_ALG, SECRET_HEX)
            .expect("register key");

        let mut snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "snap.pr07.agg".to_owned(),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: fx.policy.issuer_id.clone(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![
                        AuthorityKind::Attested,
                        AuthorityKind::Reconstructed,
                    ],
                    allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
                    allowed_providers: vec![PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![fx.policy.provider_namespace.clone()],
                    allowed_audiences: vec![audience.to_owned()],
                    allowed_layers: vec![Layer::Silver],
                    allowed_relations: vec![fx.policy.scope.clone()],
                    allowed_claim_kinds: vec![CompletenessKind::CompleteRelation],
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
        let trust_snapshot_digest =
            trust_snapshot_digest_hex(&snapshot).expect("trust snapshot digest");
        snapshot.snapshot_digest = Some(trust_snapshot_digest.clone());

        let seg_id = "seg.pr07.agg.complete".to_owned();
        let mut seg_store =
            CutBoundSegmentStore::new(PROVIDER_KIND, &fx.policy.provider_namespace, &cut_digest)
                .expect("segment store");
        let seg_rows: Vec<SegmentRow> = fx
            .aggregate_only_rebuild
            .cells
            .iter()
            .map(|cell| SegmentRow {
                values: BTreeMap::from([
                    (
                        "display_name".to_owned(),
                        CanonicalValue::String(cell.cohort.clone()),
                    ),
                    (
                        "visit_count".to_owned(),
                        CanonicalValue::ExactInt(
                            ExactInt::parse(&cell.total_minor_units).expect("exact int"),
                        ),
                    ),
                ]),
            })
            .collect();
        let (content_digest, byte_length) = seg_store
            .register_segment_rows(&seg_id, seg_rows)
            .expect("register segment rows");

        let domain = PopulationDomain {
            equalities: Vec::new(),
            key_sets: Vec::new(),
            intervals: Vec::new(),
            null_constraints: Vec::new(),
            temporal_role: None,
            unrestricted: true,
        };
        let mut witness = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: "wit.pr07.agg".to_owned(),
            subject: subject.clone(),
            layer: Layer::Silver,
            relation: fx.policy.scope.clone(),
            claim_kind: CompletenessKind::CompleteRelation,
            domain: domain.clone(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![content_digest.clone()],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Attested,
                issuer_id: fx.policy.issuer_id.clone(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                trust_snapshot_digest: Some(trust_snapshot_digest.clone()),
                valid_from: Some(VALID_FROM.to_owned()),
                valid_until: Some(VALID_UNTIL.to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        let w_digest = witness_digest_hex(&witness).expect("witness digest");
        witness.witness_digest = Some(w_digest.clone());

        let att = OfflineTrustVerifier::sign_attestation(
            &witness,
            &trust_snapshot_digest,
            audience,
            KEY_ID,
            KEN_HMAC_SHA256_ALG,
            SECRET_HEX,
        )
        .expect("sign attestation");

        let typed_fields = vec![
            TypedFieldRef {
                field_id: "record_id".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("id".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "display_name".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("label".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "visit_count".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
        ];

        let claim_id = "claim.pr07.agg".to_owned();
        let mut manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            issuer_id: fx.policy.issuer_id.clone(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            segments: vec![SegmentDescriptor {
                segment_id: seg_id.clone(),
                layer: Layer::Silver,
                relation: fx.policy.scope.clone(),
                grain: vec!["record_id".to_owned()],
                fields: typed_fields,
                domain,
                temporal_axis: None,
                completeness_kind: CompletenessKind::CompleteRelation,
                content_ref: ContentRef::Local {
                    content_digest,
                    byte_length,
                },
            }],
            coverage_claims: vec![CoverageClaim {
                claim_id: claim_id.clone(),
                segment_id: seg_id,
                establishment_kind: EstablishmentKind::Attested,
                witness_digest: Some(w_digest),
            }],
            manifest_digest: None,
            signatures: Vec::new(),
            metadata: None,
        };
        manifest.manifest_digest = Some(manifest_digest_hex(&manifest).expect("manifest"));

        let claim_inputs = BTreeMap::from([(
            claim_id,
            ClaimVerificationInput {
                witness,
                proof: WitnessProof::Attestation(att),
            },
        )]);
        let auth = CheckedAuthorization {
            audience: audience.to_owned(),
            population_scope: POPULATION_SCOPE.to_owned(),
            grant: AudienceGrant::Entitled,
            authorized_relations: BTreeSet::from([fx.policy.scope.clone()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::RedactedGeneric,
        };
        let solver_config = CoverageSolverConfig {
            admission_policy_digest: ADMISSION_POLICY_DIGEST.to_owned(),
            trust_profile_digest: trust_snapshot_digest.clone(),
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let catalog_metas = BTreeMap::from([(
            fx.policy.scope.clone(),
            RelationMeta {
                name: fx.policy.scope.clone(),
                grain: vec!["record_id".to_owned()],
                fields: BTreeMap::from([
                    (
                        "record_id".to_owned(),
                        FieldMeta {
                            field_id: "record_id".to_owned(),
                            quantity_kind: "ClinicRecordId".to_owned(),
                            unit: "id".to_owned(),
                            currency: None,
                            law: MeasureLaw::NonAdditive,
                            additive_across: BTreeSet::new(),
                            temporal_role: None,
                        },
                    ),
                    (
                        "display_name".to_owned(),
                        FieldMeta {
                            field_id: "display_name".to_owned(),
                            quantity_kind: "DisplayName".to_owned(),
                            unit: "label".to_owned(),
                            currency: None,
                            law: MeasureLaw::NonAdditive,
                            additive_across: BTreeSet::new(),
                            temporal_role: None,
                        },
                    ),
                    (
                        "visit_count".to_owned(),
                        FieldMeta {
                            field_id: "visit_count".to_owned(),
                            quantity_kind: "VisitCount".to_owned(),
                            unit: "count".to_owned(),
                            currency: None,
                            law: MeasureLaw::Sum,
                            additive_across: BTreeSet::from(["record_id".to_owned()]),
                            temporal_role: None,
                        },
                    ),
                ]),
            },
        )]);
        let field_types = BTreeMap::from([
            (
                (fx.policy.scope.clone(), "record_id".to_owned()),
                SemanticType::String,
            ),
            (
                (fx.policy.scope.clone(), "display_name".to_owned()),
                SemanticType::String,
            ),
            (
                (fx.policy.scope.clone(), "visit_count".to_owned()),
                SemanticType::ExactInt,
            ),
        ]);
        let admission = admit_checked_query(
            &CheckedAdmissionRequest {
                ir: &query,
                operation: OperationKind::Query,
                requested_observations: &[ObservationKind::Values, ObservationKind::Lineage],
                subject: &subject,
                catalog: &catalog_metas,
                catalog_pair: &catalog_pair,
                field_types: &field_types,
                manifest: &manifest,
                claim_inputs: &claim_inputs,
                trust_snapshot: &snapshot,
                authorization: &auth,
                evaluation_time: admitted_at,
                live_revocation_verified: false,
                disjointness_evidence: &[],
                required_disjointness_fields: &BTreeSet::new(),
                footprint_limits: FootprintLimits::DEFAULT,
                domain_budget: DomainBudget::DEFAULT,
                solver_config: &solver_config,
            },
            &verifier,
            &seg_store,
        );
        let CheckedAdmissionOutcome::Admitted(checked_ctx) = admission else {
            panic!("expected Admitted aggregate query, got {admission:?}");
        };

        let mut tracker = ExactTracker::new(ExactBudget::default());
        let mut provider = InMemoryCutProvider::new();
        let mut rows = Vec::new();
        for (idx, cell) in fx.aggregate_only_rebuild.cells.iter().enumerate() {
            let amt =
                ExactBigInt::parse_str(&cell.total_minor_units, &mut tracker).expect("exact int");
            rows.push(Row::with_evidence(
                BTreeMap::from([
                    ("record_id".to_owned(), Value::String(format!("rec.{idx}"))),
                    (
                        "display_name".to_owned(),
                        Value::String(cell.cohort.clone()),
                    ),
                    ("visit_count".to_owned(), Value::ExactInt(amt)),
                ]),
                vec![format!("priv-row-{idx}")],
            ));
        }
        provider.insert(&cut_digest, &fx.policy.scope, rows);

        let contracts = CheckedDispatchContracts {
            provider_kind: PROVIDER_KIND,
            namespace: &fx.policy.provider_namespace,
            active_cut_digest: &cut_digest,
            resolver_version: RESOLVER_VERSION,
            catalog_pair: &catalog_pair,
            trust_snapshot_digest: &trust_snapshot_digest,
            admission_policy_digest: ADMISSION_POLICY_DIGEST,
            authorization: &auth,
            dispatch_time: dispatched_at,
        };
        let exec_ctx = ExecContext::with_scopes([fx.policy.scope.as_str()]);
        let metadata = ExecutionMetadata {
            invocation_id: "pr07-agg-inv".to_owned(),
            physical_plan_id: "pr07-agg-plan".to_owned(),
            elapsed_ms: 0,
            cache_hit: false,
        };
        let dispatch_req = CheckedDispatchRequest::with_default_budget(
            &checked_ctx,
            &query,
            &contracts,
            &exec_ctx,
            metadata,
        );
        let checked = execute_checked(&dispatch_req, &provider).expect("execute_checked agg");
        (checked, query)
    }

    pub(super) fn publish_parent_bundle_through_gate(
        fx: &Pr07Fixture,
        pair: &CheckedCatalogPair,
        gate: &ManagedPublicationGate,
        policy: &ReleasePolicy,
        parent: &PortableBundleV2,
        request_id: &str,
        audience: &str,
        destination: &str,
        composition_domain: &str,
        mode: ReleaseMode,
        restricted_composition: Option<&RestrictedCompositionInput>,
        submitter_secret: &SubmitterSecret,
        audit_log: &mut PrivilegedAuditLog,
    ) -> (String, String, Vec<u8>) {
        let auth_req = build_auth_request(
            fx,
            pair,
            policy.policy_id(),
            audience,
            destination,
            mode,
            false,
            false,
        );
        let history_req =
            build_history_request(fx, policy.policy_id(), audience, composition_domain);
        let query_spec = build_candidate_query_spec();
        let snap = gate.worker().store().read_snapshot().expect("snapshot");
        let disclosure = DisclosureClassifier::new()
            .evaluate(
                pair,
                &snap.authorizer(),
                &auth_req,
                &query_spec,
                &DisclosureContext::default(),
            )
            .expect("disclosure");

        let renderer = renderer_for_baseline(false);
        let staging = stage_publication(&StagingRequest {
            policy,
            disclosure_decision: &disclosure,
            staged_projection: None,
            bundle: parent,
            renderer: &renderer,
            target: &StagingTarget::KenBinaryV2,
            protected_markers: BTreeSet::new(),
            limits: StagingLimits::default(),
        })
        .expect("stage parent");
        let StagingOutcome::Staged(staged_parent) = staging else {
            panic!("expected parent staging to succeed: {staging:?}");
        };

        let mut sink = InstrumentedSink::new(destination);
        let queries = [query_spec];
        let trusted_labels = BTreeMap::new();
        let submission = ManagedSubmission {
            interface: AdapterInterface::Cli,
            submitter_id: fx.identities.submitter_id.clone(),
            submitter_credential: submitter_secret,
            session_export: SessionExportState::Authorized,
            candidate: CommitCandidateInput {
                request_id: request_id.to_owned(),
                package_id: None,
                artifact_name: "parent.ken".to_owned(),
                auth_request: &auth_req,
                catalog_pair: pair,
                candidate_queries: &queries,
                auxiliary_associations: &[],
                trusted_association_labels: &trusted_labels,
                coverage: ReleaseCoverageBinding {
                    query_access: QueryAccessState::Established,
                    coverage_decision_digest: None,
                    footprint_digest: None,
                    operation_kind: Some("values_only".to_owned()),
                },
                source_cut_digests: BTreeSet::from([fx
                    .approved_child_scenario
                    .base_cut_digest
                    .clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_request: &history_req,
                staged_candidate: StagedCandidateInput::Staged(&staged_parent),
                restricted_composition,
                cross_policy_comparison: None,
                non_restricted_witness: None,
                recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
            },
        };
        let outcome = gate.submit_and_deliver(&submission, &mut sink, audit_log);
        assert!(
            outcome.public_response.is_allowed(),
            "parent publication must succeed: {outcome:?}"
        );
        let intent_id = outcome.committed_intent_id.expect("parent intent_id");
        let snap_after = gate.worker().store().read_snapshot().expect("snap after");
        let decision_id = snap_after
            .delivery_intent(&intent_id)
            .expect("parent intent")
            .decision_id()
            .to_owned();
        let bytes = sink.accepted_payloads()[0].to_vec();
        (intent_id, decision_id, bytes)
    }

    pub mod golden {
        use super::*;

        #[test]
        fn approved_synthetic_child_gets_independent_detached_decisions_for_ken_and_html_carriers()
        {
            let fx = load_pr07_fixture();
            assert_eq!(fx.fixture_version, "ken.pr07-child-publication-fixture/v1");
            assert_eq!(fx.probe, "PR07");
            assert_eq!(fx.card, "T14");
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("golden-carriers");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.golden",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-submitter-secret");
            let audit_secret = SubmitterSecret::new("pr07-audit-secret");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let child_publisher = ManagedChildPublisher::enabled(gate.clone());
            assert!(child_publisher.is_enabled());

            let (parent, staged_child) = build_parent_and_staged_child(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "golden-parent",
            );
            assert_eq!(
                staged_child.release_status(),
                ChildReleaseStatus::PrivateStagingOnlyNoGrant
            );
            assert!(!staged_child.publication_grant_inherited());

            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            // 1. Publish parent independently first.
            let (parent_intent_id, parent_decision_id, _parent_bytes) =
                publish_parent_bundle_through_gate(
                    &fx,
                    &pair,
                    &gate,
                    &policy,
                    &parent,
                    "req.pr07.parent.ken",
                    &fx.identities.public_audience,
                    &fx.identities.public_destination,
                    &fx.identities.public_domain,
                    ReleaseMode::PublicMaterial,
                    None,
                    &submitter_secret,
                    &mut audit_log,
                );
            let exposures_after_parent = store.read_snapshot().unwrap().total_exposure_count();
            assert_eq!(exposures_after_parent, 1);

            // 2. Publish child binary `.ken` carrier through ManagedChildPublisher.
            let auth_ken = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let ken_renderer = renderer_for_branch(false);
            let ken_target = target_for_child(&fx, &staged_child, false);
            let parent_link_policy = ChildParentLinkPolicy::AuthorizedParent {
                expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                authorized_relationship: fx.policy.authorized_parent_link_relationship.clone(),
            };

            let mut ken_sink = TracingDeliverySink::new(
                AdapterInterface::WorkbenchSecondaryChildExport,
                InstrumentedSink::new(&fx.identities.public_destination),
            );
            let ken_outcome = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::WorkbenchSecondaryChildExport,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.child.ken".to_owned(),
                    package_id: None,
                    artifact_name: "child.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_ken,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy: parent_link_policy.clone(),
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::from([fx
                            .approved_child_scenario
                            .private_branch_note
                            .clone()]),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut ken_sink,
                &mut audit_log,
            );

            assert!(
                ken_outcome.public_response.is_allowed(),
                "approved child .ken must succeed: {ken_outcome:?}, audit={:?}",
                audit_log.read_authorized(&audit_secret)
            );
            let ken_intent_id = ken_outcome
                .committed_intent_id
                .clone()
                .expect("ken intent id");
            let ken_decision_id = ken_outcome
                .committed_decision_id
                .clone()
                .expect("ken decision id");
            assert_ne!(ken_intent_id, parent_intent_id);
            assert_ne!(ken_decision_id, parent_decision_id);

            let delivered_ken = ken_sink.inner().accepted_payloads()[0];
            assert_eq!(delivered_ken, staged_child.ken_carrier_bytes());
            assert_eq!(
                ken_outcome.delivered_bytes_count,
                u64::try_from(delivered_ken.len()).unwrap()
            );

            let ken_inv = ken_outcome
                .child_inventory
                .as_ref()
                .expect("child .ken inventory");
            assert!(ken_inv.parent_link_authorized());
            assert_ne!(ken_inv.inherited_evidence(), []);
            assert_eq!(
                ken_inv.stable_references().parent_artifact_digest,
                parent.artifact_digest()
            );
            assert_eq!(ken_inv.overlay_target_count(), 1);
            assert_eq!(
                ken_inv.shell_binding().carrier_kind,
                StagedCarrierKind::KenBinaryV2
            );

            let ken_audit = child_publisher
                .audit_committed_child_release(
                    &ken_intent_id,
                    delivered_ken,
                    staged_child.bundle().artifact_digest(),
                    StagedCarrierKind::KenBinaryV2,
                    Some(parent.artifact_digest()),
                )
                .expect("audit committed child .ken release");
            assert_eq!(ken_audit.decision_id, ken_decision_id);
            assert_eq!(ken_audit.final_byte_digest, sha256_hex(delivered_ken));
            assert!(!ken_audit.exposure_ids.is_empty());

            // 3. Publish child self-contained `.html` carrier independently.
            let auth_html = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                true,
                true,
            );
            let html_renderer = renderer_for_branch(true);
            let html_target = target_for_child(&fx, &staged_child, true);
            let mut html_sink = TracingDeliverySink::new(
                AdapterInterface::WorkbenchPrimaryHtml,
                InstrumentedSink::new(&fx.identities.public_destination),
            );
            let html_outcome = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::WorkbenchPrimaryHtml,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.child.html".to_owned(),
                    package_id: None,
                    artifact_name: "child.html".to_owned(),
                    policy: &policy,
                    auth_request: &auth_html,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &html_target,
                        renderer: &html_renderer,
                        parent_link_policy,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::from([fx
                            .approved_child_scenario
                            .private_branch_note
                            .clone()]),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut html_sink,
                &mut audit_log,
            );

            assert!(
                html_outcome.public_response.is_allowed(),
                "approved child .html must succeed: {html_outcome:?}"
            );
            let html_intent_id = html_outcome
                .committed_intent_id
                .clone()
                .expect("html intent id");
            let html_decision_id = html_outcome
                .committed_decision_id
                .clone()
                .expect("html decision id");
            assert_ne!(html_intent_id, ken_intent_id);
            assert_ne!(html_intent_id, parent_intent_id);
            assert_ne!(html_decision_id, ken_decision_id);
            assert_ne!(html_decision_id, parent_decision_id);

            let delivered_html = html_sink.inner().accepted_payloads()[0];
            assert_eq!(
                delivered_html,
                staged_child.inert_html().html_bytes.as_slice()
            );

            let html_inv = html_outcome
                .child_inventory
                .as_ref()
                .expect("child .html inventory");
            assert_eq!(
                html_inv.shell_binding().carrier_kind,
                StagedCarrierKind::HtmlInertV1
            );
            assert!(html_inv.shell_binding().shell_digest.is_some());
            assert_ne!(
                html_inv.shell_binding().final_file_sha256,
                ken_inv.shell_binding().final_file_sha256
            );

            let html_audit = verify_committed_child_release(
                &store,
                &html_intent_id,
                delivered_html,
                staged_child.bundle().artifact_digest(),
                StagedCarrierKind::HtmlInertV1,
                Some(parent.artifact_digest()),
            )
            .expect("audit committed child .html release");
            assert_eq!(html_audit.decision_id, html_decision_id);
            assert_ne!(html_audit.exposure_ids, ken_audit.exposure_ids);

            // Store holds 3 separate committed exposures & 3 separate delivery records (parent, child .ken, child .html).
            let snap = store.read_snapshot().unwrap();
            assert_eq!(snap.total_exposure_count(), 3);
            assert_eq!(snap.delivery_intents().len(), 3);

            // Cross-carrier detached decision check fails closed.
            let ken_dec = snap.decision(&ken_decision_id).unwrap().decision();
            let html_dec = snap.decision(&html_decision_id).unwrap().decision();
            assert!(matches!(
                verify_detached_child_decision(
                    ken_dec,
                    delivered_html,
                    staged_child.bundle().artifact_digest(),
                    StagedCarrierKind::HtmlInertV1,
                    Some(parent.artifact_digest()),
                ),
                Err(ChildReleaseBindingError::CarrierKindMismatch { .. }
                    | ChildReleaseBindingError::ExactBytesMismatch { .. })
            ));
            assert!(matches!(
                verify_detached_child_decision(
                    html_dec,
                    delivered_ken,
                    staged_child.bundle().artifact_digest(),
                    StagedCarrierKind::KenBinaryV2,
                    Some(parent.artifact_digest()),
                ),
                Err(ChildReleaseBindingError::CarrierKindMismatch { .. }
                    | ChildReleaseBindingError::ExactBytesMismatch { .. })
            ));
        }

        #[test]
        fn aggregate_only_rebuild_over_fresh_cut_contains_zero_private_parent_refs_or_branch_receipts()
         {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("golden-aggregate-only");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                1000,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.agg",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-agg-submitter");
            let audit_secret = SubmitterSecret::new("pr07-agg-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone())
                .with_restricted_aggregate_approved(true);
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let child_publisher = ManagedChildPublisher::enabled(gate);

            let (checked_exec, private_query) =
                build_checked_aggregate_execution(&fx, &pair, &fx.identities.public_audience);
            let auth_req_ken = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::RestrictedAggregate,
                false,
                false,
            );
            let candidate_query = CandidateQuerySpec {
                dataset_id: "ChildAggregateSummary".to_owned(),
                query: private_query,
                hidden_joins: Vec::new(),
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };
            let snap = store.read_snapshot().unwrap();
            let summary_disclosure = DisclosureClassifier::new()
                .evaluate(
                    &pair,
                    &snap.authorizer(),
                    &auth_req_ken,
                    &candidate_query,
                    &DisclosureContext::default(),
                )
                .expect("summary disclosure");
            assert_eq!(
                summary_disclosure.verdict(),
                ReleaseVerdict::Allow,
                "summary disclosure failed: deny={:?}, review={:?}",
                summary_disclosure.deny_reasons(),
                summary_disclosure.review_reasons()
            );

            let public_query = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Sort {
                    input: Box::new(QueryNode::Project {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                name: fx.aggregate_only_rebuild.public_relation.clone(),
                                layer: Layer::Silver,
                                schema_digest: None,
                            },
                        }),
                        fields: vec![
                            ProjectedField {
                                alias: "cohort".to_owned(),
                                expr: Expr::Field {
                                    field_id: "cohort".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedField {
                                alias: "total_minor_units".to_owned(),
                                expr: Expr::Field {
                                    field_id: "total_minor_units".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                    }),
                    keys: vec![SortKey {
                        expr: Expr::Field {
                            field_id: "cohort".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    }],
                },
            };

            let private_parent_artifact_digest = "7".repeat(64);
            let private_scenario_digest = "8".repeat(64);
            let private_branch_receipt_digest = "9".repeat(64);
            let private_overlay_digest = "a".repeat(64);

            let private_branch_provenance = PrivateBranchProvenance {
                parent_cut_digest: fx.aggregate_only_rebuild.private_cut_digest.clone(),
                parent_derivation_digest: "b".repeat(64),
                overlay_digest: Some(private_overlay_digest.clone()),
                rehearsal_digest: Some(private_branch_receipt_digest.clone()),
                scenario_id: fx.aggregate_only_rebuild.private_scenario_id.clone(),
                branch_note: Some(fx.aggregate_only_rebuild.private_branch_note.clone()),
                parent_reference_domain: "domain.private.parent".to_owned(),
                parent_link_required_for_full_replay: true,
            };

            // Build approved checked cells anchoring the two aggregate summary cohorts so
            // RestrictedAggregate evaluation passes U04/U08 cleanly too.
            let unit_spec =
                ProtectionUnitSpec::new("domain.employee", vec!["employee_id".to_owned()]).unwrap();
            let make_cohort_cell = |cell_id: &str, prefix: &str, contrib: i128| {
                let records: Vec<ContributionRecord> = (0..5)
                    .map(|i| ContributionRecord {
                        grain_id: format!("{prefix}-r{i}"),
                        mapping: UnitMapping::Resolved(BTreeMap::from([(
                            "employee_id".to_owned(),
                            Some(UnitKeyValue::String(format!("{prefix}-u{i}"))),
                        )])),
                        contribution_minor_units: contrib,
                        source_fanout: SourceFanout::None,
                    })
                    .collect();
                match resolve_cell_contributions(&CellResolutionRequest {
                    cell_id: cell_id.to_owned(),
                    cut_digest: fx.aggregate_only_rebuild.private_cut_digest.clone(),
                    measure_name: "total_minor_units".to_owned(),
                    time_basis: "FISCAL_2026_Q2".to_owned(),
                    unit_spec: unit_spec.clone(),
                    min_distinct_units: 5,
                    bounds: ExactContributionBounds::new(0, 1000).unwrap(),
                    limits: default_analysis_limits(),
                    preaggregation: PreaggregationMode::OneRecordPerUnit,
                    records,
                })
                .unwrap()
                {
                    UnitResolutionOutcome::Checked(cell) => *cell,
                    UnitResolutionOutcome::Blocked { reasons, .. } => {
                        panic!("unexpected block: {reasons:?}")
                    }
                }
            };
            let cell_north = make_cohort_cell("cell.north", "north", 50); // 5 * 50 = 250
            let cell_south = make_cohort_cell("cell.south", "south", 62); // 5 * 62 = 310

            let mut checked_cell_anchors = BTreeMap::new();
            checked_cell_anchors.insert(
                BTreeMap::from([(
                    "cohort".to_owned(),
                    ProjectedScalar::String("north".to_owned()),
                )]),
                ken_bundle::publisher::CheckedCellAnchor::from_checked_cell(&cell_north),
            );
            checked_cell_anchors.insert(
                BTreeMap::from([(
                    "cohort".to_owned(),
                    ProjectedScalar::String("south".to_owned()),
                )]),
                ken_bundle::publisher::CheckedCellAnchor::from_checked_cell(&cell_south),
            );

            let projection_spec = ProjectionSpec {
                public_relation: fx.aggregate_only_rebuild.public_relation.clone(),
                approved_labels: vec![ApprovedColumnSpec {
                    source_field: "cohort".to_owned(),
                    public_label: "cohort".to_owned(),
                    semantic_type: SemanticType::String,
                }],
                approved_measures: vec![ApprovedColumnSpec {
                    source_field: "total_minor_units".to_owned(),
                    public_label: "total_minor_units".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }],
                approved_cell_keys: None,
                require_all_approved_cells: false,
                checked_cell_anchors,
                public_query,
            };

            let html_shell = HtmlShellSpec {
                title: "Approved Public Cohort Summary".to_owned(),
                shell_version: "ken.shell-inert/v1".to_owned(),
                static_summary: "Aggregate-only public summary rebuilt over fresh cut.".to_owned(),
            };
            let html_target = StagingTarget::HtmlInertV1 {
                profile: HtmlCarrierProfile::V1,
                shell: html_shell,
            };
            let html_renderer = renderer_for_baseline(true);
            let auth_req_html = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::RestrictedAggregate,
                true,
                false,
            );
            let summary_disclosure_html = DisclosureClassifier::new()
                .evaluate(
                    &pair,
                    &snap.authorizer(),
                    &auth_req_html,
                    &candidate_query,
                    &DisclosureContext::default(),
                )
                .expect("summary disclosure html");

            let rebuilt_outcome = rebuild_aggregate_only_child(&AggregateOnlyChildRequest {
                private_source: &checked_exec,
                summary_disclosure_decision: &summary_disclosure_html,
                policy: &policy,
                release_mode: ReleaseMode::RestrictedAggregate,
                projection_spec,
                private_branch_provenance,
                private_parent_artifact_digest: private_parent_artifact_digest.clone(),
                private_scenario_digest: Some(private_scenario_digest.clone()),
                private_branch_receipt_digest: Some(private_branch_receipt_digest.clone()),
                assessment_id: fx.aggregate_only_rebuild.assessment_id.clone(),
                residual_partition_digest: None,
                renderer: &html_renderer,
                target: &html_target,
                protected_markers: BTreeSet::new(),
                analysis_limits: default_analysis_limits(),
                staging_limits: StagingLimits::default(),
                exec_budget: ExactBudget::default(),
            })
            .expect("rebuild aggregate-only child");

            let AggregateOnlyRebuildOutcome::Rebuilt(rebuilt) = rebuilt_outcome else {
                panic!("expected clean aggregate-only rebuild, got {rebuilt_outcome:?}");
            };
            assert!(rebuilt.audit_summary().verified_zero_parent_references);
            assert!(rebuilt.audit_summary().verified_zero_branch_receipts);
            assert_eq!(rebuilt.bundle().manifest.kind, BundleKindV2::Baseline);
            assert!(rebuilt.bundle().manifest.parent.is_none());
            assert!(
                rebuilt
                    .bundle()
                    .manifest
                    .entries
                    .iter()
                    .all(|e| !e.role.is_branch_only()),
                "aggregate-only bundle must carry zero branch-only roles"
            );

            // Publish aggregate-only HTML child through ManagedChildPublisher.
            let comp_input = RestrictedCompositionInput {
                cut_digest: fx.aggregate_only_rebuild.private_cut_digest.clone(),
                measure_name: "total_minor_units".to_owned(),
                time_basis: "FISCAL_2026_Q2".to_owned(),
                unit_spec,
                candidate_cells: vec![
                    CandidateCellComponent::from_checked(
                        "agg-north",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_north,
                    ),
                    CandidateCellComponent::from_checked(
                        "agg-south",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_south,
                    ),
                ],
                additional_known_units: Vec::new(),
            };
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let queries = [candidate_query];
            let trusted_labels = BTreeMap::new();
            let mut sink = InstrumentedSink::new(&fx.identities.public_destination);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret);

            let pub_outcome = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.agg-only.html".to_owned(),
                    package_id: None,
                    artifact_name: "child-aggregate-only.html".to_owned(),
                    policy: &policy,
                    auth_request: &auth_req_html,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("values_only".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .aggregate_only_rebuild
                        .private_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: Some(&comp_input),
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::AggregateOnly {
                        rebuilt: &rebuilt,
                        target: &html_target,
                        renderer: &html_renderer,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut sink,
                &mut audit_log,
            );

            assert!(
                pub_outcome.public_response.is_allowed(),
                "aggregate-only child publication must succeed: {pub_outcome:?}"
            );
            let delivered_html = sink.accepted_payloads()[0];
            let intent_id = pub_outcome.committed_intent_id.expect("intent id");

            // Audit committed release with expected_parent_artifact_digest = None.
            let audit = verify_committed_child_release(
                &store,
                &intent_id,
                delivered_html,
                rebuilt.bundle().artifact_digest(),
                StagedCarrierKind::HtmlInertV1,
                None,
            )
            .expect("audit aggregate-only child");
            assert!(audit.parent_artifact_digest.is_none());
            assert!(audit.branch_receipt_digest.is_none());
            assert!(audit.overlay_digest.is_none());

            // Verify zero private parent references, branch receipts, or overlays anywhere in bytes!
            verify_aggregate_only_carrier_clean(
                rebuilt.bundle(),
                delivered_html,
                StagedCarrierKind::HtmlInertV1,
                rebuilt.forbidden_provenance_markers(),
                StagingLimits::default(),
            )
            .expect("aggregate-only carrier must be completely clean");

            let extracted = extract_carrier_bytes_from_html(
                delivered_html,
                HtmlCarrierProfile::V1,
                HtmlCarrierLimits::default(),
            )
            .expect("extract embedded .ken");
            let html_text = String::from_utf8_lossy(delivered_html);
            let ken_text = String::from_utf8_lossy(&extracted.carrier_bytes);
            for forbidden in [
                "branchReceipt",
                "ken.branch-receipt/v1",
                "assertionOverlay",
                "ken.assertion-overlay/v1",
                "parentManifest",
                "parentArtifactDigest",
                "authorizedParent",
                private_parent_artifact_digest.as_str(),
                private_scenario_digest.as_str(),
                private_branch_receipt_digest.as_str(),
                private_overlay_digest.as_str(),
                fx.aggregate_only_rebuild.private_cut_digest.as_str(),
                fx.aggregate_only_rebuild.private_scenario_id.as_str(),
                fx.aggregate_only_rebuild.private_branch_note.as_str(),
            ] {
                assert!(
                    !html_text.contains(forbidden),
                    "aggregate-only HTML leaked forbidden string {forbidden:?}"
                );
                assert!(
                    !ken_text.contains(forbidden),
                    "aggregate-only embedded .ken leaked forbidden string {forbidden:?}"
                );
            }

            // Independently replay the fresh public cut with zero private inputs.
            let replay = replay_projected_claim_bytes(
                rebuilt.staged_projection().projected_bytes(),
                default_analysis_limits(),
                ExactBudget::default(),
            )
            .expect("independent replay of aggregate-only projected claim");
            assert!(!replay.has_parent_reference);
            assert_eq!(replay.replayed_rows.len(), 2);
            assert_eq!(
                replay.replayed_rows[0].fields.get("total_minor_units"),
                Some(&ProjectedScalar::ExactInt("250".to_owned()))
            );
            assert_eq!(
                replay.replayed_rows[1].fields.get("total_minor_units"),
                Some(&ProjectedScalar::ExactInt("310".to_owned()))
            );
        }
    }

    pub mod boundary {
        use super::*;

        #[test]
        fn replayable_salary_isolating_child_and_pending_review_each_produce_zero_handoffs() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-salary-and-review");
            let trace = &fx.salary_isolation_trace;

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.partner_domain_a,
                &fx.identities.partner_audience_a,
                &fx.identities.partner_destination_a,
                trace.min_distinct_units,
                trace.min_minor_units.parse().unwrap(),
                trace.max_minor_units.parse().unwrap(),
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.salary",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-sal-submitter");
            let audit_secret = SubmitterSecret::new("pr07-sal-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone())
                .with_restricted_aggregate_approved(true);
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let child_publisher = ManagedChildPublisher::enabled(gate.clone());
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            let (parent, staged_child) = build_parent_and_staged_child(
                &fx,
                "sc.pr07.salary-isolation",
                &trace.isolated_unit,
                "salary-parent",
            );

            let min_m: i128 = trace.min_minor_units.parse().unwrap();
            let max_m: i128 = trace.max_minor_units.parse().unwrap();
            let parent_cell = resolve_checked_cell(
                &trace.cut_digest,
                &trace.measure_name,
                &trace.time_basis,
                &trace.unit_domain,
                &trace.unit_key_fields,
                "cell.payroll.all10",
                trace.min_distinct_units,
                min_m,
                max_m,
                &trace.units,
                &trace.parent_unit_indices,
            );
            let parent_sum = parent_cell.cell_total_minor_units();
            assert_eq!(parent_sum.to_string(), trace.parent_expected_sum);

            let unit_spec =
                ProtectionUnitSpec::new(&trace.unit_domain, trace.unit_key_fields.clone()).unwrap();
            let parent_cell_for_review = parent_cell.clone();
            let parent_comp = RestrictedCompositionInput {
                cut_digest: trace.cut_digest.clone(),
                measure_name: trace.measure_name.clone(),
                time_basis: trace.time_basis.clone(),
                unit_spec: unit_spec.clone(),
                candidate_cells: vec![CandidateCellComponent::from_checked(
                    "parent-all10",
                    CandidateCellRole::Baseline,
                    BranchValueBasis::FrozenContributions,
                    parent_cell,
                )],
                additional_known_units: Vec::new(),
            };

            // 1. Publish parent 10-employee payroll sum (250) -> Allowed.
            publish_parent_bundle_through_gate(
                &fx,
                &pair,
                &gate,
                &policy,
                &parent,
                "req.pr07.salary.parent",
                &fx.identities.partner_audience_a,
                &fx.identities.partner_destination_a,
                &fx.identities.partner_domain_a,
                ReleaseMode::RestrictedAggregate,
                Some(&parent_comp),
                &submitter_secret,
                &mut audit_log,
            );
            let exposures_after_parent = store.read_snapshot().unwrap().total_exposure_count();
            let intents_after_parent = store.read_snapshot().unwrap().delivery_intents().len();

            // 2. Submit replayable salary-isolating child (9 employees, sum 220; 250 - 220 = 30 isolates emp-10)
            //    for BOTH .ken and .html carriers -> ZERO handoffs, uniform RELEASE_BLOCKED!
            let child_cell = resolve_checked_cell(
                &trace.cut_digest,
                &trace.measure_name,
                &trace.time_basis,
                &trace.unit_domain,
                &trace.unit_key_fields,
                "cell.payroll.without_emp10",
                trace.min_distinct_units,
                min_m,
                max_m,
                &trace.units,
                &trace.child_unit_indices,
            );
            assert_eq!(
                child_cell.cell_total_minor_units().to_string(),
                trace.child_expected_sum
            );
            assert_eq!(
                (parent_sum - child_cell.cell_total_minor_units()).to_string(),
                trace.isolated_salary
            );
            let child_comp = RestrictedCompositionInput {
                cut_digest: trace.cut_digest.clone(),
                measure_name: trace.measure_name.clone(),
                time_basis: trace.time_basis.clone(),
                unit_spec: unit_spec.clone(),
                candidate_cells: vec![CandidateCellComponent::from_checked(
                    "child-retract-emp10",
                    CandidateCellRole::CounterfactualOverlay,
                    BranchValueBasis::FrozenContributions,
                    child_cell.clone(),
                )],
                additional_known_units: Vec::new(),
            };

            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.partner_audience_a,
                &fx.identities.partner_domain_a,
            );
            let parent_link_policy = ChildParentLinkPolicy::AuthorizedParent {
                expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                authorized_relationship: fx.policy.authorized_parent_link_relationship.clone(),
            };

            for (is_html, req_id) in [
                (false, "req.pr07.salary.child.ken"),
                (true, "req.pr07.salary.child.html"),
            ] {
                let auth_req = build_auth_request(
                    &fx,
                    &pair,
                    policy.policy_id(),
                    &fx.identities.partner_audience_a,
                    &fx.identities.partner_destination_a,
                    ReleaseMode::RestrictedAggregate,
                    is_html,
                    true,
                );
                let renderer = renderer_for_branch(is_html);
                let target = target_for_child(&fx, &staged_child, is_html);
                let mut sink = InstrumentedSink::new(&fx.identities.partner_destination_a);
                let outcome = child_publisher.publish_child(
                    &ChildPublishRequest {
                        interface: AdapterInterface::WorkbenchSecondaryChildExport,
                        submitter_id: fx.identities.submitter_id.clone(),
                        submitter_credential: &submitter_secret,
                        session_export: SessionExportState::Authorized,
                        request_id: req_id.to_owned(),
                        package_id: None,
                        artifact_name: if is_html {
                            "salary-child.html".to_owned()
                        } else {
                            "salary-child.ken".to_owned()
                        },
                        policy: &policy,
                        auth_request: &auth_req,
                        catalog_pair: &pair,
                        candidate_queries: &queries,
                        auxiliary_associations: &[],
                        trusted_association_labels: &trusted_labels,
                        coverage: ReleaseCoverageBinding {
                            query_access: QueryAccessState::Established,
                            coverage_decision_digest: None,
                            footprint_digest: None,
                            operation_kind: Some("source_retraction".to_owned()),
                        },
                        source_cut_digests: BTreeSet::from([trace.cut_digest.clone()]),
                        history_request: &history_req,
                        restricted_composition: Some(&child_comp),
                        cross_policy_comparison: None,
                        non_restricted_witness: None,
                        recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                        carrier: ChildCandidateCarrier::ReplayableBranch {
                            staged_child: &staged_child,
                            target: &target,
                            renderer: &renderer,
                            parent_link_policy: parent_link_policy.clone(),
                            candidate_bytes_override: None,
                            protected_markers: BTreeSet::new(),
                            staging_limits: StagingLimits::default(),
                        },
                    },
                    &mut sink,
                    &mut audit_log,
                );

                assert_eq!(
                    outcome.public_response,
                    ManagedPublicResponse::Blocked {
                        code: fx.identities.public_refusal_code.clone(),
                    }
                );
                assert_eq!(outcome.delivered_bytes_count, 0);
                assert!(outcome.committed_intent_id.is_none());
                assert_eq!(sink.call_count(), 0);
                assert_eq!(sink.total_bytes_written(), 0);
            }

            // 3. Pending `Review` child (restored earlier winner changing value basis over a
            //    non-isolating 10-unit cell so the verdict is strictly Review, NOT Deny) ->
            //    ZERO handoffs, identical uniform RELEASE_BLOCKED!
            let review_comp = RestrictedCompositionInput {
                cut_digest: trace.cut_digest.clone(),
                measure_name: trace.measure_name.clone(),
                time_basis: trace.time_basis.clone(),
                unit_spec,
                candidate_cells: vec![CandidateCellComponent::from_checked(
                    "child-restored-winner",
                    CandidateCellRole::CounterfactualOverlay,
                    BranchValueBasis::RestoredEarlierWinner {
                        scenario_id: fx.pending_review_scenario.scenario_id.clone(),
                        detail: fx.pending_review_scenario.detail.clone(),
                    },
                    parent_cell_for_review,
                )],
                additional_known_units: Vec::new(),
            };
            let auth_review = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.partner_audience_a,
                &fx.identities.partner_destination_a,
                ReleaseMode::RestrictedAggregate,
                false,
                true,
            );
            let renderer = renderer_for_branch(false);
            let target = target_for_child(&fx, &staged_child, false);
            let mut review_sink = InstrumentedSink::new(&fx.identities.partner_destination_a);
            let review_outcome = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.review.child.ken".to_owned(),
                    package_id: None,
                    artifact_name: "review-child.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_review,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([trace.cut_digest.clone()]),
                    history_request: &history_req,
                    restricted_composition: Some(&review_comp),
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 2,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &target,
                        renderer: &renderer,
                        parent_link_policy,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut review_sink,
                &mut audit_log,
            );

            assert_eq!(
                review_outcome.public_response,
                ManagedPublicResponse::Blocked {
                    code: RELEASE_BLOCKED_CODE.to_owned(),
                }
            );
            assert_eq!(review_outcome.delivered_bytes_count, 0);
            assert_eq!(review_sink.call_count(), 0);
            assert_eq!(review_sink.total_bytes_written(), 0);

            // Zero new exposures or delivery intents added by either Deny or Review!
            let snap_end = store.read_snapshot().unwrap();
            assert_eq!(snap_end.total_exposure_count(), exposures_after_parent);
            assert_eq!(snap_end.delivery_intents().len(), intents_after_parent);

            // Privileged audit log strictly distinguishes Deny (salary isolation) vs Review
            // (restored earlier winner) while public responses remained identical RELEASE_BLOCKED.
            let records = audit_log
                .read_authorized(&audit_secret)
                .expect("audit read");
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.salary.child.ken"
                    && matches!(&r.reason, PrivilegedAuditReason::ReleaseDenied { reasons, .. }
                        if reasons.iter().any(|s| s.contains("ResidualClassBelowMinimum")))
            }));
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.review.child.ken"
                    && matches!(&r.reason, PrivilegedAuditReason::ReleaseReviewRequired { reasons, .. }
                        if reasons.iter().any(|s| s.contains("RestoredWinnerChangedValueBasis")))
            }));
        }

        #[test]
        fn substituting_html_shell_or_unapproved_parent_link_blocks_distribution() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-substitution");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.subst",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-sub-submitter");
            let audit_secret = SubmitterSecret::new("pr07-sub-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let child_publisher = ManagedChildPublisher::enabled(gate);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret);

            let (parent, staged_child) = build_parent_and_staged_child(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "subst-parent-1",
            );
            let (_other_parent, other_parent_child) = build_parent_and_staged_child(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "subst-parent-UNAPPROVED",
            );

            // Render a substituted HTML shell carrying the EXACT SAME child .ken payload!
            let tampered_shell = HtmlShellSpec {
                title: fx.approved_child_scenario.substituted_shell_title.clone(),
                shell_version: "ken.shell-inert/v1".to_owned(),
                static_summary: fx.approved_child_scenario.substituted_shell_summary.clone(),
            };
            let substituted_html = render_html_carrier_v2(
                staged_child.bundle(),
                HtmlCarrierProfile::V1,
                &tampered_shell,
                HtmlCarrierLimits::default(),
            )
            .expect("render substituted html");
            assert_ne!(
                substituted_html.html_bytes,
                staged_child.inert_html().html_bytes
            );

            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let auth_html = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                true,
                true,
            );
            let html_renderer = renderer_for_branch(true);
            let html_target = target_for_child(&fx, &staged_child, true);
            let authorized_parent_policy = ChildParentLinkPolicy::AuthorizedParent {
                expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                authorized_relationship: fx.policy.authorized_parent_link_relationship.clone(),
            };

            // 1. Pre-commit HTML shell substitution -> blocked, 0 bytes.
            let mut sink1 = InstrumentedSink::new(&fx.identities.public_destination);
            let out_pre_shell = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::WorkbenchPrimaryHtml,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.subst.pre-shell".to_owned(),
                    package_id: None,
                    artifact_name: "child.html".to_owned(),
                    policy: &policy,
                    auth_request: &auth_html,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &html_target,
                        renderer: &html_renderer,
                        parent_link_policy: authorized_parent_policy.clone(),
                        candidate_bytes_override: Some(&substituted_html.html_bytes),
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut sink1,
                &mut audit_log,
            );
            assert_eq!(
                out_pre_shell.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(sink1.call_count(), 0);
            assert_eq!(sink1.total_bytes_written(), 0);

            // 2. Pre-commit unapproved parent link (child points to different parent) -> blocked, 0 bytes.
            let auth_ken = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let ken_renderer = renderer_for_branch(false);
            let other_ken_target = target_for_child(&fx, &other_parent_child, false);
            let mut sink2 = InstrumentedSink::new(&fx.identities.public_destination);
            let out_unapproved_parent = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.subst.unapproved-parent".to_owned(),
                    package_id: None,
                    artifact_name: "child-other-parent.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_ken,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &other_parent_child,
                        target: &other_ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy: authorized_parent_policy.clone(),
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut sink2,
                &mut audit_log,
            );
            assert_eq!(
                out_unapproved_parent.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(sink2.call_count(), 0);
            assert_eq!(sink2.total_bytes_written(), 0);

            // 3. Post-approval substitution: commit approved HTML (interrupted at 0 bytes), then
            //    attempt delivery with substituted HTML shell OR different-parent child bytes -> 0 bytes!
            let mut interrupting_sink = InstrumentedSink::with_actions(
                &fx.identities.public_destination,
                [SinkFaultAction::InterruptAfterBytes {
                    bytes_to_write: 0,
                    detail: "paused before handoff".to_owned(),
                }],
            );
            let _ = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::WorkbenchPrimaryHtml,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.subst.post-approval".to_owned(),
                    package_id: None,
                    artifact_name: "child-approved.html".to_owned(),
                    policy: &policy,
                    auth_request: &auth_html,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 2,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &html_target,
                        renderer: &html_renderer,
                        parent_link_policy: authorized_parent_policy,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut interrupting_sink,
                &mut audit_log,
            );
            assert!(
                store
                    .read_snapshot()
                    .unwrap()
                    .delivery_intent_for_request("req.pr07.subst.post-approval")
                    .is_some(),
                "approved child commit must exist in store before post-approval substitution probe"
            );

            // Substitute HTML shell after approval -> blocked, 0 bytes!
            let mut post_shell_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let out_post_shell = child_publisher.retry_child_delivery(
                &ChildRetryRequest {
                    interface: AdapterInterface::WorkbenchPrimaryHtml,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.subst.post-approval".to_owned(),
                    auth_request: &auth_html,
                    presented_bytes: &substituted_html.html_bytes,
                    expected_staged_candidate_digest: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 3,
                },
                &mut post_shell_sink,
                &mut audit_log,
            );
            assert_eq!(
                out_post_shell.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(post_shell_sink.call_count(), 0);
            assert_eq!(post_shell_sink.total_bytes_written(), 0);

            // Substitute unapproved parent child bytes after approval -> blocked, 0 bytes!
            let mut post_parent_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let out_post_parent = child_publisher.retry_child_delivery(
                &ChildRetryRequest {
                    interface: AdapterInterface::WorkbenchPrimaryHtml,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.subst.post-approval".to_owned(),
                    auth_request: &auth_html,
                    presented_bytes: &other_parent_child.inert_html().html_bytes,
                    expected_staged_candidate_digest: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 4,
                },
                &mut post_parent_sink,
                &mut audit_log,
            );
            assert_eq!(
                out_post_parent.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(post_parent_sink.call_count(), 0);
            assert_eq!(post_parent_sink.total_bytes_written(), 0);
        }

        #[test]
        fn reusing_parent_approval_or_payload_only_signing_cannot_authorize_child() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-reuse");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.reuse",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-reuse-submitter");
            let audit_secret = SubmitterSecret::new("pr07-reuse-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let child_publisher = ManagedChildPublisher::enabled(gate.clone());
            let mut audit_log = PrivilegedAuditLog::new(audit_secret);

            let (parent, staged_child) = build_parent_and_staged_child(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "reuse-parent",
            );

            // 1. Approve & deliver parent under `req.pr07.parent.only`.
            let (_parent_intent, parent_decision_id, _parent_bytes) =
                publish_parent_bundle_through_gate(
                    &fx,
                    &pair,
                    &gate,
                    &policy,
                    &parent,
                    "req.pr07.parent.only",
                    &fx.identities.public_audience,
                    &fx.identities.public_destination,
                    &fx.identities.public_domain,
                    ReleaseMode::PublicMaterial,
                    None,
                    &submitter_secret,
                    &mut audit_log,
                );

            // Parent's detached decision CANNOT verify child bytes!
            let snap = store.read_snapshot().unwrap();
            let parent_decision = snap.decision(&parent_decision_id).unwrap().decision();
            assert!(matches!(
                verify_detached_child_decision(
                    parent_decision,
                    staged_child.ken_carrier_bytes(),
                    staged_child.bundle().artifact_digest(),
                    StagedCarrierKind::KenBinaryV2,
                    Some(parent.artifact_digest()),
                ),
                Err(ChildReleaseBindingError::ExactBytesMismatch { .. }
                    | ChildReleaseBindingError::ArtifactDigestMismatch { .. })
            ));

            // Attempting to submit child reusing parent's request_id -> blocked, 0 bytes!
            let auth_ken = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let ken_renderer = renderer_for_branch(false);
            let ken_target = target_for_child(&fx, &staged_child, false);
            let parent_link_policy = ChildParentLinkPolicy::AuthorizedParent {
                expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                authorized_relationship: fx.policy.authorized_parent_link_relationship.clone(),
            };

            let mut reuse_parent_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let reuse_out = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.parent.only".to_owned(),
                    package_id: None,
                    artifact_name: "child-reusing-parent-req.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_ken,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy: parent_link_policy.clone(),
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut reuse_parent_sink,
                &mut audit_log,
            );
            assert_eq!(
                reuse_out.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(reuse_parent_sink.call_count(), 0);
            assert_eq!(reuse_parent_sink.total_bytes_written(), 0);

            // 2. Approve child `.ken` under `req.pr07.child.ken.only`, then attempt to reuse
            //    that request_id to deliver child `.html` (same payload!) -> blocked, 0 bytes!
            let mut ken_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let ken_out = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.child.ken.only".to_owned(),
                    package_id: None,
                    artifact_name: "child.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_ken,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 2,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy: parent_link_policy.clone(),
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut ken_sink,
                &mut audit_log,
            );
            assert!(ken_out.public_response.is_allowed());

            let auth_html = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                true,
                true,
            );
            let html_renderer = renderer_for_branch(true);
            let html_target = target_for_child(&fx, &staged_child, true);
            let mut reuse_html_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let reuse_html_out = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::WorkbenchPrimaryHtml,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.child.ken.only".to_owned(),
                    package_id: None,
                    artifact_name: "child-reusing-ken-req.html".to_owned(),
                    policy: &policy,
                    auth_request: &auth_html,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 3,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &html_target,
                        renderer: &html_renderer,
                        parent_link_policy,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut reuse_html_sink,
                &mut audit_log,
            );
            assert_eq!(
                reuse_html_out.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(reuse_html_sink.call_count(), 0);
            assert_eq!(reuse_html_sink.total_bytes_written(), 0);
        }

        #[test]
        fn offline_reader_and_disabled_adapter_have_zero_publication_authority() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-offline-disabled");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.offline",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-off-submitter");
            let audit_secret = SubmitterSecret::new("pr07-off-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);

            let enabled_pub = ManagedChildPublisher::enabled(gate);
            let disabled_pub = ManagedChildPublisher::default();
            assert!(!disabled_pub.is_enabled());

            let (parent, staged_child) = build_parent_and_staged_child(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "offline-parent",
            );
            let auth_ken = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let ken_renderer = renderer_for_branch(false);
            let ken_target = target_for_child(&fx, &staged_child, false);
            let parent_link_policy = ChildParentLinkPolicy::AuthorizedParent {
                expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                authorized_relationship: fx.policy.authorized_parent_link_relationship.clone(),
            };

            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            // 1. Offline reader submission against enabled gate -> refused, 0 bytes, zero store change.
            let mut off_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let off_out = enabled_pub.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::OfflineReader,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.offline-reader".to_owned(),
                    package_id: None,
                    artifact_name: "offline-child.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_ken,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy: parent_link_policy.clone(),
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut off_sink,
                &mut audit_log,
            );
            assert_eq!(
                off_out.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(off_sink.call_count(), 0);
            assert_eq!(off_sink.total_bytes_written(), 0);

            // 2. Disabled adapter refuses distribution -> 0 bytes, zero store change.
            let mut dis_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let dis_out = disabled_pub.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.disabled-adapter".to_owned(),
                    package_id: None,
                    artifact_name: "disabled-child.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_ken,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut dis_sink,
                &mut audit_log,
            );
            assert_eq!(
                dis_out.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(dis_sink.call_count(), 0);
            assert_eq!(dis_sink.total_bytes_written(), 0);

            let snap = store.read_snapshot().unwrap();
            assert_eq!(snap.total_exposure_count(), 0);
            assert_eq!(snap.delivery_intents().len(), 0);

            let records = audit_log.read_authorized(&audit_secret).unwrap();
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.offline-reader"
                    && matches!(
                        r.reason,
                        PrivilegedAuditReason::OfflineReaderAuthorityRefused
                    )
            }));
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.disabled-adapter"
                    && matches!(r.reason, PrivilegedAuditReason::ManagedPublishingDisabled)
            }));
        }

        #[test]
        fn stress_concurrent_overlapping_audience_child_race_prevents_double_delivery_and_isolation()
         {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let race = &fx.concurrent_race_trace;
            let min_m: i128 = race.min_minor_units.parse().unwrap();
            let max_m: i128 = race.max_minor_units.parse().unwrap();
            let unit_spec =
                ProtectionUnitSpec::new(&race.unit_domain, race.unit_key_fields.clone()).unwrap();

            for round in 0..race.race_rounds {
                let is_html = round % 2 == 1;
                let dir = TempStoreDir::new(&format!("stress-race-r{round}"));

                let policy_a = build_policy(
                    &fx,
                    &pair,
                    "policy.pr07.race-a",
                    &fx.identities.partner_domain_a,
                    &fx.identities.partner_audience_a,
                    &fx.identities.partner_destination_a,
                    race.min_distinct_units,
                    race.min_minor_units.parse().unwrap(),
                    race.max_minor_units.parse().unwrap(),
                );
                let policy_b = build_policy(
                    &fx,
                    &pair,
                    "policy.pr07.race-b",
                    &fx.identities.partner_domain_b,
                    &fx.identities.partner_audience_b,
                    &fx.identities.partner_destination_b,
                    race.min_distinct_units,
                    race.min_minor_units.parse().unwrap(),
                    race.max_minor_units.parse().unwrap(),
                );

                let mut init = StoreInitConfig::new(
                    format!("store.pr07.race.{round}"),
                    BTreeSet::from([fx.policy.issuer_id.clone()]),
                    vec![policy_a.clone(), policy_b.clone()],
                    build_overlap_index(&fx, true),
                );
                init.publication_enabled = true;
                init.limits = concurrent_store_limits();
                let store = PublisherStore::initialize(dir.path(), init).expect("init race store");

                let submitter_secret = SubmitterSecret::new("pr07-race-submitter");
                let audit_secret = SubmitterSecret::new("pr07-race-audit");
                let gate_cfg = ManagedGateConfig::opt_in()
                    .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                    .with_audit_access_secret(audit_secret.clone())
                    .with_restricted_aggregate_approved(true);
                let parent_gate = ManagedPublicationGate::new(
                    PublisherDeliveryWorker::new(store.clone()),
                    gate_cfg.clone(),
                );

                let (parent, child_b) = build_parent_and_staged_child(
                    &fx,
                    &format!("sc.pr07.race-b.{round}"),
                    "emp-06",
                    &format!("race-parent-{round}"),
                );
                let (parent_dup, child_c) = build_parent_and_staged_child(
                    &fx,
                    &format!("sc.pr07.race-c.{round}"),
                    "emp-01",
                    &format!("race-parent-{round}"),
                );
                assert_eq!(parent.artifact_digest(), parent_dup.artifact_digest());

                // Record parent A (all 11 employees, sum 267) first.
                let cell_a = resolve_checked_cell(
                    &race.cut_digest,
                    &race.measure_name,
                    &race.time_basis,
                    &race.unit_domain,
                    &race.unit_key_fields,
                    "cell.race.all11",
                    race.min_distinct_units,
                    min_m,
                    max_m,
                    &race.units,
                    &race.parent_indices,
                );
                let comp_a = RestrictedCompositionInput {
                    cut_digest: race.cut_digest.clone(),
                    measure_name: race.measure_name.clone(),
                    time_basis: race.time_basis.clone(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "parent-a",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_a,
                    )],
                    additional_known_units: Vec::new(),
                };
                let mut parent_audit = PrivilegedAuditLog::new(audit_secret.clone());
                publish_parent_bundle_through_gate(
                    &fx,
                    &pair,
                    &parent_gate,
                    &policy_a,
                    &parent,
                    &format!("req.pr07.race.parent.{round}"),
                    &fx.identities.partner_audience_a,
                    &fx.identities.partner_destination_a,
                    &fx.identities.partner_domain_a,
                    ReleaseMode::RestrictedAggregate,
                    Some(&comp_a),
                    &submitter_secret,
                    &mut parent_audit,
                );
                let intents_before_race = store.read_snapshot().unwrap().delivery_intents().len();

                let cell_b = resolve_checked_cell(
                    &race.cut_digest,
                    &race.measure_name,
                    &race.time_basis,
                    &race.unit_domain,
                    &race.unit_key_fields,
                    "cell.race.first5",
                    race.min_distinct_units,
                    min_m,
                    max_m,
                    &race.units,
                    &race.child_b_indices,
                );
                let cell_c = resolve_checked_cell(
                    &race.cut_digest,
                    &race.measure_name,
                    &race.time_basis,
                    &race.unit_domain,
                    &race.unit_key_fields,
                    "cell.race.next5",
                    race.min_distinct_units,
                    min_m,
                    max_m,
                    &race.units,
                    &race.child_c_indices,
                );

                // Race Child B (partner A) vs Child C (partner B) across independent store connections!
                let barrier = Arc::new(Barrier::new(2));
                let root_path = dir.path().to_path_buf();
                let parent_digest = parent.artifact_digest().to_owned();

                let spawn_racer = |racer_label: &'static str,
                                   racer_policy: ReleasePolicy,
                                   audience: String,
                                   dest: String,
                                   domain: String,
                                   staged: StagedChildInvestigation,
                                   cell: CheckedCellContributions,
                                   bar: Arc<Barrier>,
                                   root: PathBuf,
                                   fx_c: Pr07Fixture,
                                   pair_c: CheckedCatalogPair,
                                   gate_c: ManagedGateConfig,
                                   sub_c: SubmitterSecret,
                                   aud_c: SubmitterSecret,
                                   uspec: ProtectionUnitSpec,
                                   p_digest: String| {
                    thread::spawn(move || {
                        let s = PublisherStore::open_with_limits(&root, concurrent_store_limits())
                            .expect("open independent store");
                        let g =
                            ManagedPublicationGate::new(PublisherDeliveryWorker::new(s), gate_c);
                        let publisher = ManagedChildPublisher::enabled(g);
                        let auth_req = build_auth_request(
                            &fx_c,
                            &pair_c,
                            racer_policy.policy_id(),
                            &audience,
                            &dest,
                            ReleaseMode::RestrictedAggregate,
                            is_html,
                            true,
                        );
                        let history_req = build_history_request(
                            &fx_c,
                            racer_policy.policy_id(),
                            &audience,
                            &domain,
                        );
                        let comp = RestrictedCompositionInput {
                            cut_digest: fx_c.concurrent_race_trace.cut_digest.clone(),
                            measure_name: fx_c.concurrent_race_trace.measure_name.clone(),
                            time_basis: fx_c.concurrent_race_trace.time_basis.clone(),
                            unit_spec: uspec,
                            candidate_cells: vec![CandidateCellComponent::from_checked(
                                racer_label,
                                CandidateCellRole::CounterfactualOverlay,
                                BranchValueBasis::FrozenContributions,
                                cell,
                            )],
                            additional_known_units: Vec::new(),
                        };
                        let queries = [build_candidate_query_spec()];
                        let trusted_labels = BTreeMap::new();
                        let renderer = renderer_for_branch(is_html);
                        let target = target_for_child(&fx_c, &staged, is_html);
                        let mut sink = InstrumentedSink::new(&dest);
                        let mut audit = PrivilegedAuditLog::new(aud_c);

                        bar.wait();
                        let out = publisher.publish_child(
                            &ChildPublishRequest {
                                interface: AdapterInterface::WorkbenchSecondaryChildExport,
                                submitter_id: fx_c.identities.submitter_id.clone(),
                                submitter_credential: &sub_c,
                                session_export: SessionExportState::Authorized,
                                request_id: format!("req.pr07.race.{racer_label}.r{round}"),
                                package_id: None,
                                artifact_name: format!("{racer_label}.carrier"),
                                policy: &racer_policy,
                                auth_request: &auth_req,
                                catalog_pair: &pair_c,
                                candidate_queries: &queries,
                                auxiliary_associations: &[],
                                trusted_association_labels: &trusted_labels,
                                coverage: ReleaseCoverageBinding {
                                    query_access: QueryAccessState::Established,
                                    coverage_decision_digest: None,
                                    footprint_digest: None,
                                    operation_kind: Some("source_retraction".to_owned()),
                                },
                                source_cut_digests: BTreeSet::from([fx_c
                                    .concurrent_race_trace
                                    .cut_digest
                                    .clone()]),
                                history_request: &history_req,
                                restricted_composition: Some(&comp),
                                cross_policy_comparison: None,
                                non_restricted_witness: None,
                                recorded_at_epoch_secs: fx_c.policy.evaluated_at_epoch_secs + 10,
                                carrier: ChildCandidateCarrier::ReplayableBranch {
                                    staged_child: &staged,
                                    target: &target,
                                    renderer: &renderer,
                                    parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                                        expected_parent_artifact_digest: p_digest,
                                        authorized_relationship: fx_c
                                            .policy
                                            .authorized_parent_link_relationship
                                            .clone(),
                                    },
                                    candidate_bytes_override: None,
                                    protected_markers: BTreeSet::new(),
                                    staging_limits: StagingLimits::default(),
                                },
                            },
                            &mut sink,
                            &mut audit,
                        );
                        (
                            out.public_response.is_allowed(),
                            sink.call_count(),
                            sink.total_bytes_written(),
                        )
                    })
                };

                let t_b = spawn_racer(
                    "child-b",
                    policy_a,
                    fx.identities.partner_audience_a.clone(),
                    fx.identities.partner_destination_a.clone(),
                    fx.identities.partner_domain_a.clone(),
                    child_b,
                    cell_b,
                    Arc::clone(&barrier),
                    root_path.clone(),
                    fx.clone(),
                    pair.clone(),
                    gate_cfg.clone(),
                    submitter_secret.clone(),
                    audit_secret.clone(),
                    unit_spec.clone(),
                    parent_digest.clone(),
                );
                let t_c = spawn_racer(
                    "child-c",
                    policy_b,
                    fx.identities.partner_audience_b.clone(),
                    fx.identities.partner_destination_b.clone(),
                    fx.identities.partner_domain_b.clone(),
                    child_c,
                    cell_c,
                    barrier,
                    root_path,
                    fx.clone(),
                    pair.clone(),
                    gate_cfg,
                    submitter_secret,
                    audit_secret,
                    unit_spec.clone(),
                    parent_digest,
                );

                let (b_allowed, b_calls, b_bytes) = t_b.join().expect("join thread B");
                let (c_allowed, c_calls, c_bytes) = t_c.join().expect("join thread C");

                // Exactly ONE child wins and delivers; the overlapping competitor gets 0 bytes!
                assert_ne!(
                    b_allowed, c_allowed,
                    "round {round} (seed={}): expected exactly one winner, got B={b_allowed}, C={c_allowed}",
                    race.stress_seed
                );
                if b_allowed {
                    assert_eq!(b_calls, 1);
                    assert!(b_bytes > 0);
                    assert_eq!(c_calls, 0);
                    assert_eq!(c_bytes, 0);
                } else {
                    assert_eq!(c_calls, 1);
                    assert!(c_bytes > 0);
                    assert_eq!(b_calls, 0);
                    assert_eq!(b_bytes, 0);
                }

                store
                    .verify_integrity()
                    .expect("store integrity after race");
                let snap_end = store.read_snapshot().unwrap();
                assert_eq!(snap_end.delivery_intents().len(), intents_before_race + 1);
            }
        }

        #[test]
        fn stress_mid_write_interruption_retry_recovers_atomically_without_duplicate_exposure_or_substitution()
         {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();

            for is_html in [false, true] {
                for &cut_quarter in &fx.mid_write_retry_cut_fractions {
                    let label = if is_html { "html" } else { "ken" };
                    let dir = TempStoreDir::new(&format!("stress-retry-{label}-q{cut_quarter}"));

                    let policy = build_policy(
                        &fx,
                        &pair,
                        &fx.policy.policy_id,
                        &fx.identities.public_domain,
                        &fx.identities.public_audience,
                        &fx.identities.public_destination,
                        5,
                        0,
                        100,
                    );
                    let mut init = StoreInitConfig::new(
                        format!("store.pr07.retry.{label}.{cut_quarter}"),
                        BTreeSet::from([fx.policy.issuer_id.clone()]),
                        vec![policy.clone()],
                        build_overlap_index(&fx, false),
                    );
                    init.publication_enabled = true;
                    let store = PublisherStore::initialize(dir.path(), init).expect("init store");

                    let submitter_secret = SubmitterSecret::new("pr07-retry-submitter");
                    let audit_secret = SubmitterSecret::new("pr07-retry-audit");
                    let gate_cfg = ManagedGateConfig::opt_in()
                        .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                        .with_audit_access_secret(audit_secret.clone());
                    let gate = ManagedPublicationGate::new(
                        PublisherDeliveryWorker::new(store.clone()),
                        gate_cfg.clone(),
                    );
                    let child_publisher = ManagedChildPublisher::enabled(gate);

                    let (parent, staged_child) = build_parent_and_staged_child(
                        &fx,
                        &fx.approved_child_scenario.scenario_id,
                        "fact.clinic.1",
                        &format!("retry-{label}-{cut_quarter}"),
                    );
                    let expected_bytes: &[u8] = if is_html {
                        &staged_child.inert_html().html_bytes
                    } else {
                        staged_child.ken_carrier_bytes()
                    };
                    let cut_bytes_usize = (expected_bytes.len() * cut_quarter) / 4;
                    let cut_bytes = u64::try_from(cut_bytes_usize).unwrap();

                    let auth_req = build_auth_request(
                        &fx,
                        &pair,
                        policy.policy_id(),
                        &fx.identities.public_audience,
                        &fx.identities.public_destination,
                        ReleaseMode::PublicMaterial,
                        is_html,
                        true,
                    );
                    let queries = [build_candidate_query_spec()];
                    let trusted_labels = BTreeMap::new();
                    let history_req = build_history_request(
                        &fx,
                        policy.policy_id(),
                        &fx.identities.public_audience,
                        &fx.identities.public_domain,
                    );
                    let renderer = renderer_for_branch(is_html);
                    let target = target_for_child(&fx, &staged_child, is_html);
                    let req_id = format!("req.pr07.retry.{label}.q{cut_quarter}");

                    // 1. Attempt 1: interrupted mid-write after `cut_bytes`.
                    let mut interrupted_sink = InstrumentedSink::with_actions(
                        &fx.identities.public_destination,
                        [SinkFaultAction::InterruptAfterBytes {
                            bytes_to_write: cut_bytes_usize,
                            detail: format!(
                                "simulated mid-write interruption at {cut_bytes} bytes"
                            ),
                        }],
                    );
                    let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
                    let attempt1 = child_publisher.publish_child(
                        &ChildPublishRequest {
                            interface: AdapterInterface::Cli,
                            submitter_id: fx.identities.submitter_id.clone(),
                            submitter_credential: &submitter_secret,
                            session_export: SessionExportState::Authorized,
                            request_id: req_id.clone(),
                            package_id: None,
                            artifact_name: format!("child.{label}"),
                            policy: &policy,
                            auth_request: &auth_req,
                            catalog_pair: &pair,
                            candidate_queries: &queries,
                            auxiliary_associations: &[],
                            trusted_association_labels: &trusted_labels,
                            coverage: ReleaseCoverageBinding {
                                query_access: QueryAccessState::Established,
                                coverage_decision_digest: None,
                                footprint_digest: None,
                                operation_kind: Some("source_retraction".to_owned()),
                            },
                            source_cut_digests: BTreeSet::from([fx
                                .approved_child_scenario
                                .base_cut_digest
                                .clone()]),
                            history_request: &history_req,
                            restricted_composition: None,
                            cross_policy_comparison: None,
                            non_restricted_witness: None,
                            recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                            carrier: ChildCandidateCarrier::ReplayableBranch {
                                staged_child: &staged_child,
                                target: &target,
                                renderer: &renderer,
                                parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                                    expected_parent_artifact_digest: parent
                                        .artifact_digest()
                                        .to_owned(),
                                    authorized_relationship: fx
                                        .policy
                                        .authorized_parent_link_relationship
                                        .clone(),
                                },
                                candidate_bytes_override: None,
                                protected_markers: BTreeSet::new(),
                                staging_limits: StagingLimits::default(),
                            },
                        },
                        &mut interrupted_sink,
                        &mut audit_log,
                    );
                    assert_eq!(
                        attempt1.public_response.blocked_code(),
                        Some(RELEASE_BLOCKED_CODE)
                    );
                    assert_eq!(attempt1.delivered_bytes_count, cut_bytes);

                    // 2. Restart & reconcile: intent is recoverable and exposure count == 1.
                    let (reopened_worker, report) =
                        PublisherDeliveryWorker::open_and_reconcile(dir.path())
                            .expect("reopen and reconcile");
                    assert_eq!(report.total_exposure_count, 1);
                    let reconciled = report
                        .intent_for_request(&req_id)
                        .expect("reconciled intent");
                    assert!(matches!(
                        reconciled.classification,
                        ReconciledIntentClassification::InterruptedTransferRecoverable {
                            attempt_count: 1,
                            bytes_written,
                        } if bytes_written == cut_bytes
                    ));

                    let reopened_pub = ManagedChildPublisher::enabled(ManagedPublicationGate::new(
                        reopened_worker,
                        gate_cfg,
                    ));

                    // 3. Silent substitution attempt during retry -> blocked, 0 bytes, still 1 exposure!
                    let mut mutated = expected_bytes.to_vec();
                    mutated[0] ^= 0xFF;
                    let mut bad_sink = InstrumentedSink::new(&fx.identities.public_destination);
                    let bad_retry = reopened_pub.retry_child_delivery(
                        &ChildRetryRequest {
                            interface: AdapterInterface::Cli,
                            submitter_id: fx.identities.submitter_id.clone(),
                            submitter_credential: &submitter_secret,
                            session_export: SessionExportState::Authorized,
                            request_id: req_id.clone(),
                            auth_request: &auth_req,
                            presented_bytes: &mutated,
                            expected_staged_candidate_digest: None,
                            recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                        },
                        &mut bad_sink,
                        &mut audit_log,
                    );
                    assert_eq!(
                        bad_retry.public_response.blocked_code(),
                        Some(RELEASE_BLOCKED_CODE)
                    );
                    assert_eq!(bad_sink.call_count(), 0);
                    assert_eq!(bad_sink.total_bytes_written(), 0);

                    // 4. Exact retry succeeds atomically with ZERO duplicate exposure!
                    let mut healthy_sink = InstrumentedSink::new(&fx.identities.public_destination);
                    let good_retry = reopened_pub.retry_child_delivery(
                        &ChildRetryRequest {
                            interface: AdapterInterface::Cli,
                            submitter_id: fx.identities.submitter_id.clone(),
                            submitter_credential: &submitter_secret,
                            session_export: SessionExportState::Authorized,
                            request_id: req_id.clone(),
                            auth_request: &auth_req,
                            presented_bytes: expected_bytes,
                            expected_staged_candidate_digest: None,
                            recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 2,
                        },
                        &mut healthy_sink,
                        &mut audit_log,
                    );
                    assert!(
                        good_retry.public_response.is_allowed(),
                        "exact retry after interruption must recover cleanly: {good_retry:?}"
                    );
                    assert_eq!(healthy_sink.call_count(), 1);
                    assert_eq!(healthy_sink.accepted_payloads()[0], expected_bytes);

                    let intent_id = good_retry.committed_intent_id.expect("intent id");
                    let audit = reopened_pub
                        .audit_committed_child_release(
                            &intent_id,
                            expected_bytes,
                            staged_child.bundle().artifact_digest(),
                            if is_html {
                                StagedCarrierKind::HtmlInertV1
                            } else {
                                StagedCarrierKind::KenBinaryV2
                            },
                            Some(parent.artifact_digest()),
                        )
                        .expect("audit recovered delivery");
                    assert_eq!(audit.exposure_ids.len(), 1);

                    // Exposure count MUST remain 1 (no duplicate exposure on retry!).
                    let reopened_store = PublisherStore::open(dir.path()).unwrap();
                    assert_eq!(
                        reopened_store
                            .read_snapshot()
                            .unwrap()
                            .total_exposure_count(),
                        1
                    );

                    // 5. Idempotent post-delivery retry writes 0 extra bytes.
                    let mut extra_sink = InstrumentedSink::new(&fx.identities.public_destination);
                    let idem = reopened_pub.retry_child_delivery(
                        &ChildRetryRequest {
                            interface: AdapterInterface::Cli,
                            submitter_id: fx.identities.submitter_id.clone(),
                            submitter_credential: &submitter_secret,
                            session_export: SessionExportState::Authorized,
                            request_id: req_id,
                            auth_request: &auth_req,
                            presented_bytes: expected_bytes,
                            expected_staged_candidate_digest: None,
                            recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 3,
                        },
                        &mut extra_sink,
                        &mut audit_log,
                    );
                    assert!(idem.public_response.is_allowed());
                    assert_eq!(extra_sink.call_count(), 0);
                    assert_eq!(extra_sink.total_bytes_written(), 0);
                }
            }
        }

        #[test]
        fn unauthenticated_submitter_and_disabled_store_block_before_staging_and_return_zero_inventory()
         {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-f1-auth-and-disabled-store");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.f1.auth",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-f1-submitter");
            let wrong_secret = SubmitterSecret::new("pr07-f1-wrong-secret");
            let operator_secret = SubmitterSecret::new("pr07-f1-operator");
            let audit_secret = SubmitterSecret::new("pr07-f1-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_operator_secret(operator_secret.clone())
                .with_audit_access_secret(audit_secret.clone())
                .with_restricted_aggregate_approved(false);
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            let (parent, staged_child) = build_parent_and_staged_child(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "f1-parent",
            );
            let auth_public = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let auth_restricted = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::RestrictedAggregate,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let ken_renderer = renderer_for_branch(false);
            let ken_target = target_for_child(&fx, &staged_child, false);
            let parent_link_policy = ChildParentLinkPolicy::AuthorizedParent {
                expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                authorized_relationship: fx.policy.authorized_parent_link_relationship.clone(),
            };
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            // 1. Wrong non-blank submitter credential with valid replayable branch must block
            // BEFORE staging/inventory and MUST return child_inventory == None.
            let mut wrong_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let wrong_out = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &wrong_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.f1.wrong-cred".to_owned(),
                    package_id: None,
                    artifact_name: "wrong-cred.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_public,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy: parent_link_policy.clone(),
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut wrong_sink,
                &mut audit_log,
            );
            assert_eq!(
                wrong_out.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert!(
                wrong_out.child_inventory.is_none(),
                "unauthenticated submitter must never receive private ChildCarrierInventory"
            );
            assert!(wrong_out.committed_intent_id.is_none());
            assert!(wrong_out.committed_decision_id.is_none());
            assert_eq!(wrong_out.delivered_bytes_count, 0);
            assert_eq!(wrong_sink.call_count(), 0);
            assert_eq!(wrong_sink.total_bytes_written(), 0);

            // 2. Wrong credential with empty queries must still audit UnauthorizedSubmitter
            // (not DeliveryWorkerError), proving disclosure/store preflight never ran before auth.
            let mut wrong_empty_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let wrong_empty_out = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &wrong_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.f1.wrong-cred-empty".to_owned(),
                    package_id: None,
                    artifact_name: "wrong-cred-empty.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_public,
                    catalog_pair: &pair,
                    candidate_queries: &[],
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy: parent_link_policy.clone(),
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut wrong_empty_sink,
                &mut audit_log,
            );
            assert_eq!(
                wrong_empty_out.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert!(wrong_empty_out.child_inventory.is_none());
            assert_eq!(wrong_empty_out.delivered_bytes_count, 0);

            // 3. Unapproved RestrictedAggregate mode must fail gate preflight before disclosure/staging.
            let mut unapproved_mode_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let unapproved_mode_out = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.f1.unapproved-restricted".to_owned(),
                    package_id: None,
                    artifact_name: "unapproved-restricted.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_restricted,
                    catalog_pair: &pair,
                    candidate_queries: &[],
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 2,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy: parent_link_policy.clone(),
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut unapproved_mode_sink,
                &mut audit_log,
            );
            assert_eq!(
                unapproved_mode_out.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert!(unapproved_mode_out.child_inventory.is_none());
            assert_eq!(unapproved_mode_out.delivered_bytes_count, 0);

            // 4. Operator disables publication on the store -> valid submitter gets uniform
            // RELEASE_BLOCKED, child_inventory == None, 0 bytes, and PublicationDisabledOnStore.
            publisher
                .gate()
                .expect("attached gate")
                .rollback_as_operator(&operator_secret)
                .expect("operator rollback disables store");

            let mut disabled_store_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let disabled_store_out = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.f1.disabled-store".to_owned(),
                    package_id: None,
                    artifact_name: "disabled-store.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_public,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 3,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &ken_target,
                        renderer: &ken_renderer,
                        parent_link_policy,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut disabled_store_sink,
                &mut audit_log,
            );
            assert_eq!(
                disabled_store_out.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert!(
                disabled_store_out.child_inventory.is_none(),
                "disabled-store call must never return private ChildCarrierInventory"
            );
            assert_eq!(disabled_store_out.delivered_bytes_count, 0);
            assert_eq!(disabled_store_sink.call_count(), 0);
            assert_eq!(disabled_store_sink.total_bytes_written(), 0);

            // 5. Retry with wrong credential and against disabled store also blocks uniformly.
            let mut retry_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let retry_wrong = publisher.retry_child_delivery(
                &ChildRetryRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &wrong_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.f1.retry-wrong".to_owned(),
                    auth_request: &auth_public,
                    presented_bytes: staged_child.ken_carrier_bytes(),
                    expected_staged_candidate_digest: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 4,
                },
                &mut retry_sink,
                &mut audit_log,
            );
            assert_eq!(
                retry_wrong.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(retry_wrong.delivered_bytes_count, 0);

            let retry_disabled = publisher.retry_child_delivery(
                &ChildRetryRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.f1.retry-disabled".to_owned(),
                    auth_request: &auth_public,
                    presented_bytes: staged_child.ken_carrier_bytes(),
                    expected_staged_candidate_digest: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 5,
                },
                &mut retry_sink,
                &mut audit_log,
            );
            assert_eq!(
                retry_disabled.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(retry_disabled.delivered_bytes_count, 0);
            assert_eq!(retry_sink.call_count(), 0);

            let snap = store.read_snapshot().unwrap();
            assert_eq!(snap.total_exposure_count(), 0);
            assert_eq!(snap.delivery_intents().len(), 0);

            let records = audit_log.read_authorized(&audit_secret).unwrap();
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.f1.wrong-cred"
                    && matches!(
                        r.reason,
                        PrivilegedAuditReason::UnauthorizedSubmitter { .. }
                    )
            }));
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.f1.wrong-cred-empty"
                    && matches!(
                        r.reason,
                        PrivilegedAuditReason::UnauthorizedSubmitter { .. }
                    )
            }));
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.f1.unapproved-restricted"
                    && matches!(
                        r.reason,
                        PrivilegedAuditReason::RestrictedAggregateNotApprovedByOperator
                    )
            }));
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.f1.disabled-store"
                    && matches!(r.reason, PrivilegedAuditReason::PublicationDisabledOnStore)
            }));
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.f1.retry-wrong"
                    && matches!(
                        r.reason,
                        PrivilegedAuditReason::UnauthorizedSubmitter { .. }
                    )
            }));
            assert!(records.iter().any(|r| {
                r.request_id == "req.pr07.f1.retry-disabled"
                    && matches!(r.reason, PrivilegedAuditReason::PublicationDisabledOnStore)
            }));
        }

        #[test]
        fn aggregate_only_offline_reader_html_succeeds_when_clean_and_rejects_leaks_outside_pinned_reader_js()
         {
            const MINIMAL_VALID_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-f2-offline-reader-agg-only");

            let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair");
            let effective_interval = EffectiveInterval::new(
                fx.policy.interval_start_epoch_secs,
                fx.policy.interval_end_epoch_secs,
            )
            .expect("effective interval");
            let bounds = ContributionBounds::new(0, 1000).expect("bounds");
            let restricted = RestrictedAggregateRules::new(5, bounds).expect("restricted rules");
            let rel = fx.policy.authorized_parent_link_relationship.clone();
            let restricted_grant = ReleaseGrant {
                grant_id: format!(
                    "grant.restricted.offline.{}.{}",
                    fx.identities.public_audience, fx.identities.public_destination
                ),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::RestrictedAggregate,
                principals: BTreeSet::from([fx.identities.principal.clone()]),
                audience: fx.identities.public_audience.clone(),
                purpose: "purpose.child-publication".to_owned(),
                destination: fx.identities.public_destination.clone(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair: catalog_pair.clone(),
                scopes: BTreeSet::from([fx.policy.scope.clone()]),
                allowed_fields: BTreeSet::from([
                    "display_name".to_owned(),
                    "visit_count".to_owned(),
                ]),
                allowed_relationships: BTreeSet::from([rel.clone()]),
                allowed_output_shapes: BTreeSet::from(["html.offline-reader/v1".to_owned()]),
                allowed_templates: BTreeSet::from(["template.html-offline-reader/v1".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            };
            let policy = ReleasePolicy::from_spec(ReleasePolicySpec {
                version: "ken.release-policy/v1".to_owned(),
                policy_id: fx.policy.policy_id.clone(),
                revision: fx.policy.policy_revision,
                issuer: fx.policy.issuer_id.clone(),
                effective_interval,
                permitted_principals: BTreeSet::from([fx.identities.principal.clone()]),
                permitted_audiences: BTreeSet::from([fx.identities.public_audience.clone()]),
                permitted_purposes: BTreeSet::from(["purpose.child-publication".to_owned()]),
                permitted_destinations: BTreeSet::from([fx.identities.public_destination.clone()]),
                permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
                catalog_pair,
                provider_namespaces: BTreeSet::from([fx.policy.provider_namespace.clone()]),
                permitted_cut_scopes: BTreeSet::from([fx.policy.scope.clone()]),
                unit_of_protection: Some("employee_id".to_owned()),
                identity_domains: BTreeSet::from(["domain.employee".to_owned()]),
                exportable_fields: BTreeSet::from([
                    "display_name".to_owned(),
                    "visit_count".to_owned(),
                ]),
                exportable_relationships: BTreeSet::from([rel]),
                permitted_transformations: BTreeSet::from([
                    "identity".to_owned(),
                    "rename".to_owned(),
                    "sum".to_owned(),
                    "group_key".to_owned(),
                    "sum_exact".to_owned(),
                ]),
                permitted_output_shapes: BTreeSet::from(["html.offline-reader/v1".to_owned()]),
                permitted_templates: BTreeSet::from(["template.html-offline-reader/v1".to_owned()]),
                auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
                composition_domain: fx.identities.public_domain.clone(),
                protected_facts: BTreeSet::from(["individual_salary".to_owned()]),
                review_triggers: BTreeSet::from(["trigger.manual-hold".to_owned()]),
                analysis_limits: default_analysis_limits(),
                field_classifications: BTreeMap::from([
                    ("display_name".to_owned(), FieldClassification::Public),
                    ("visit_count".to_owned(), FieldClassification::Protected),
                ]),
                restricted_aggregate: Some(restricted),
                grants: vec![restricted_grant],
            })
            .expect("offline reader policy");

            let mut init = StoreInitConfig::new(
                "store.pr07.f2.offline-agg",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-f2-submitter");
            let audit_secret = SubmitterSecret::new("pr07-f2-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone())
                .with_restricted_aggregate_approved(true);
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let child_publisher = ManagedChildPublisher::enabled(gate);

            let (checked_exec, private_query) =
                build_checked_aggregate_execution(&fx, &pair, &fx.identities.public_audience);
            let mut auth_req_offline = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::RestrictedAggregate,
                true,
                false,
            );
            auth_req_offline.output_shape = "html.offline-reader/v1".to_owned();
            auth_req_offline.template = "template.html-offline-reader/v1".to_owned();

            let candidate_query = CandidateQuerySpec {
                dataset_id: "ChildAggregateSummary".to_owned(),
                query: private_query,
                hidden_joins: Vec::new(),
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };
            let snap = store.read_snapshot().unwrap();
            let summary_disclosure = DisclosureClassifier::new()
                .evaluate(
                    &pair,
                    &snap.authorizer(),
                    &auth_req_offline,
                    &candidate_query,
                    &DisclosureContext::default(),
                )
                .expect("summary disclosure");
            assert_eq!(summary_disclosure.verdict(), ReleaseVerdict::Allow);

            let public_query = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Sort {
                    input: Box::new(QueryNode::Project {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                name: fx.aggregate_only_rebuild.public_relation.clone(),
                                layer: Layer::Silver,
                                schema_digest: None,
                            },
                        }),
                        fields: vec![
                            ProjectedField {
                                alias: "cohort".to_owned(),
                                expr: Expr::Field {
                                    field_id: "cohort".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedField {
                                alias: "total_minor_units".to_owned(),
                                expr: Expr::Field {
                                    field_id: "total_minor_units".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                    }),
                    keys: vec![SortKey {
                        expr: Expr::Field {
                            field_id: "cohort".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    }],
                },
            };

            let private_parent_artifact_digest = "7".repeat(64);
            let private_scenario_digest = "8".repeat(64);
            let private_branch_receipt_digest = "9".repeat(64);
            let private_branch_provenance = PrivateBranchProvenance {
                parent_cut_digest: fx.aggregate_only_rebuild.private_cut_digest.clone(),
                parent_derivation_digest: "b".repeat(64),
                overlay_digest: Some("a".repeat(64)),
                rehearsal_digest: Some(private_branch_receipt_digest.clone()),
                scenario_id: fx.aggregate_only_rebuild.private_scenario_id.clone(),
                branch_note: Some(fx.aggregate_only_rebuild.private_branch_note.clone()),
                parent_reference_domain: "domain.private.parent".to_owned(),
                parent_link_required_for_full_replay: true,
            };

            let unit_spec =
                ProtectionUnitSpec::new("domain.employee", vec!["employee_id".to_owned()]).unwrap();
            let make_cohort_cell = |cell_id: &str, prefix: &str, contrib: i128| {
                let records: Vec<ContributionRecord> = (0..5)
                    .map(|i| ContributionRecord {
                        grain_id: format!("{prefix}-r{i}"),
                        mapping: UnitMapping::Resolved(BTreeMap::from([(
                            "employee_id".to_owned(),
                            Some(UnitKeyValue::String(format!("{prefix}-u{i}"))),
                        )])),
                        contribution_minor_units: contrib,
                        source_fanout: SourceFanout::None,
                    })
                    .collect();
                match resolve_cell_contributions(&CellResolutionRequest {
                    cell_id: cell_id.to_owned(),
                    cut_digest: fx.aggregate_only_rebuild.private_cut_digest.clone(),
                    measure_name: "total_minor_units".to_owned(),
                    time_basis: "FISCAL_2026_Q2".to_owned(),
                    unit_spec: unit_spec.clone(),
                    min_distinct_units: 5,
                    bounds: ExactContributionBounds::new(0, 1000).unwrap(),
                    limits: default_analysis_limits(),
                    preaggregation: PreaggregationMode::OneRecordPerUnit,
                    records,
                })
                .unwrap()
                {
                    UnitResolutionOutcome::Checked(cell) => *cell,
                    UnitResolutionOutcome::Blocked { reasons, .. } => {
                        panic!("unexpected block: {reasons:?}")
                    }
                }
            };
            let cell_north = make_cohort_cell("cell.north", "north", 50);
            let cell_south = make_cohort_cell("cell.south", "south", 62);

            let mut checked_cell_anchors = BTreeMap::new();
            checked_cell_anchors.insert(
                BTreeMap::from([(
                    "cohort".to_owned(),
                    ProjectedScalar::String("north".to_owned()),
                )]),
                ken_bundle::publisher::CheckedCellAnchor::from_checked_cell(&cell_north),
            );
            checked_cell_anchors.insert(
                BTreeMap::from([(
                    "cohort".to_owned(),
                    ProjectedScalar::String("south".to_owned()),
                )]),
                ken_bundle::publisher::CheckedCellAnchor::from_checked_cell(&cell_south),
            );

            let projection_spec = ProjectionSpec {
                public_relation: fx.aggregate_only_rebuild.public_relation.clone(),
                approved_labels: vec![ApprovedColumnSpec {
                    source_field: "cohort".to_owned(),
                    public_label: "cohort".to_owned(),
                    semantic_type: SemanticType::String,
                }],
                approved_measures: vec![ApprovedColumnSpec {
                    source_field: "total_minor_units".to_owned(),
                    public_label: "total_minor_units".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }],
                approved_cell_keys: None,
                require_all_approved_cells: false,
                checked_cell_anchors,
                public_query,
            };

            let mut allowed_roles = RendererApproval::standard_baseline_roles();
            allowed_roles.insert(BundleRoleV2::ResolutionProfile);
            let offline_renderer = RendererApproval::for_current_offline_reader(
                "template.html-offline-reader/v1",
                "html.offline-reader/v1",
                sha256_hex(MINIMAL_VALID_WASM),
                allowed_roles,
            );
            let offline_target = StagingTarget::HtmlOfflineReaderV1 {
                profile: HtmlCarrierProfile::V1,
                shell: OfflineReaderShellSpec {
                    title: "Approved Offline Reader Cohort Summary".to_owned(),
                    static_summary: "Aggregate-only offline reader rebuilt over fresh cut."
                        .to_owned(),
                    ..OfflineReaderShellSpec::default()
                },
                wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
            };

            // 1. Clean HtmlOfflineReaderV1 aggregate-only rebuild MUST succeed.
            let rebuilt_outcome = rebuild_aggregate_only_child(&AggregateOnlyChildRequest {
                private_source: &checked_exec,
                summary_disclosure_decision: &summary_disclosure,
                policy: &policy,
                release_mode: ReleaseMode::RestrictedAggregate,
                projection_spec,
                private_branch_provenance,
                private_parent_artifact_digest: private_parent_artifact_digest.clone(),
                private_scenario_digest: Some(private_scenario_digest),
                private_branch_receipt_digest: Some(private_branch_receipt_digest),
                assessment_id: fx.aggregate_only_rebuild.assessment_id.clone(),
                residual_partition_digest: None,
                renderer: &offline_renderer,
                target: &offline_target,
                protected_markers: BTreeSet::new(),
                analysis_limits: default_analysis_limits(),
                staging_limits: StagingLimits::default(),
                exec_budget: ExactBudget::default(),
            })
            .expect("clean HtmlOfflineReaderV1 aggregate-only rebuild must succeed");

            let AggregateOnlyRebuildOutcome::Rebuilt(rebuilt) = rebuilt_outcome else {
                panic!("expected clean HtmlOfflineReaderV1 rebuild, got {rebuilt_outcome:?}");
            };
            assert_eq!(
                rebuilt.audit_summary().carrier_kind,
                StagedCarrierKind::HtmlOfflineReaderV1
            );

            // 2. End-to-end publication through ManagedChildPublisher succeeds and audits cleanly.
            let comp_input = RestrictedCompositionInput {
                cut_digest: fx.aggregate_only_rebuild.private_cut_digest.clone(),
                measure_name: "total_minor_units".to_owned(),
                time_basis: "FISCAL_2026_Q2".to_owned(),
                unit_spec,
                candidate_cells: vec![
                    CandidateCellComponent::from_checked(
                        "agg-north-offline",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_north,
                    ),
                    CandidateCellComponent::from_checked(
                        "agg-south-offline",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_south,
                    ),
                ],
                additional_known_units: Vec::new(),
            };
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let queries = [candidate_query];
            let trusted_labels = BTreeMap::new();
            let mut sink = InstrumentedSink::new(&fx.identities.public_destination);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret);

            let pub_outcome = child_publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.f2.agg-only.offline-reader".to_owned(),
                    package_id: None,
                    artifact_name: "child-aggregate-only-offline.html".to_owned(),
                    policy: &policy,
                    auth_request: &auth_req_offline,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("values_only".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .aggregate_only_rebuild
                        .private_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: Some(&comp_input),
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::AggregateOnly {
                        rebuilt: &rebuilt,
                        target: &offline_target,
                        renderer: &offline_renderer,
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut sink,
                &mut audit_log,
            );
            assert!(
                pub_outcome.public_response.is_allowed(),
                "aggregate-only HtmlOfflineReaderV1 publication must succeed: {pub_outcome:?}"
            );
            let delivered_html = sink.accepted_payloads()[0];
            let intent_id = pub_outcome.committed_intent_id.expect("intent id");
            let audit = verify_committed_child_release(
                &store,
                &intent_id,
                delivered_html,
                rebuilt.bundle().artifact_digest(),
                StagedCarrierKind::HtmlOfflineReaderV1,
                None,
            )
            .expect("audit HtmlOfflineReaderV1 aggregate-only release");
            assert!(audit.parent_artifact_digest.is_none());

            // 3. Injecting an extra "parentArtifactDigest" outside pinned READER_JS MUST fail closed.
            let clean_html = String::from_utf8(delivered_html.to_vec()).expect("utf8 html");
            let with_extra_token = clean_html.replacen(
                "Approved Offline Reader Cohort Summary",
                "Approved parentArtifactDigest Cohort Summary",
                1,
            );
            assert_ne!(with_extra_token, clean_html);
            assert!(matches!(
                verify_aggregate_only_carrier_clean(
                    rebuilt.bundle(),
                    with_extra_token.as_bytes(),
                    StagedCarrierKind::HtmlOfflineReaderV1,
                    rebuilt.forbidden_provenance_markers(),
                    StagingLimits::default(),
                ),
                Err(AggregateOnlyRebuildError::LeakDetected { .. })
            ));

            // 4. Modifying pinned READER_JS (injecting a comment inside <script>) MUST fail closed.
            let with_modified_reader_js = clean_html.replacen(
                "</script>\n<script>",
                "</script>\n<script>/* tampered */",
                1,
            );
            assert_ne!(with_modified_reader_js, clean_html);
            assert!(matches!(
                verify_aggregate_only_carrier_clean(
                    rebuilt.bundle(),
                    with_modified_reader_js.as_bytes(),
                    StagedCarrierKind::HtmlOfflineReaderV1,
                    rebuilt.forbidden_provenance_markers(),
                    StagingLimits::default(),
                ),
                Err(AggregateOnlyRebuildError::LeakDetected { .. })
            ));

            // 5. Injecting a forbidden private provenance marker outside READER_JS MUST fail closed.
            let with_private_marker = clean_html.replacen(
                "Approved Offline Reader Cohort Summary",
                &format!("Approved {private_parent_artifact_digest} Summary"),
                1,
            );
            assert!(matches!(
                verify_aggregate_only_carrier_clean(
                    rebuilt.bundle(),
                    with_private_marker.as_bytes(),
                    StagedCarrierKind::HtmlOfflineReaderV1,
                    rebuilt.forbidden_provenance_markers(),
                    StagingLimits::default(),
                ),
                Err(AggregateOnlyRebuildError::LeakDetected { .. })
            ));

            // 6. Duplicating the pinned READER_JS <script> block MUST fail closed.
            let boot_start = clean_html
                .find("</script>\n<script>")
                .expect("bootstrap script start")
                + "</script>\n".len();
            let boot_end = clean_html
                .rfind("</script>\n</body>")
                .expect("bootstrap script end")
                + "</script>".len();
            let boot_script = &clean_html[boot_start..boot_end];
            let with_duplicate_reader_js =
                clean_html.replacen("</body>", &format!("{boot_script}\n</body>"), 1);
            assert!(matches!(
                verify_aggregate_only_carrier_clean(
                    rebuilt.bundle(),
                    with_duplicate_reader_js.as_bytes(),
                    StagedCarrierKind::HtmlOfflineReaderV1,
                    rebuilt.forbidden_provenance_markers(),
                    StagingLimits::default(),
                ),
                Err(AggregateOnlyRebuildError::LeakDetected { .. })
            ));
        }

        #[test]
        fn verify_committed_child_release_rejects_undelivered_and_reauth_blocked_intents_until_delivered()
         {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-f3-delivery-intent-state");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.f3.intent-state",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-f3-submitter");
            let audit_secret = SubmitterSecret::new("pr07-f3-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            let (parent, staged_child) = build_parent_and_staged_child(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "f3-parent",
            );
            let expected_bytes = staged_child.ken_carrier_bytes();
            let auth_req = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let renderer = renderer_for_branch(false);
            let target = target_for_child(&fx, &staged_child, false);
            let req_id = "req.pr07.f3.interrupted-intent".to_owned();
            let mut audit_log = PrivilegedAuditLog::new(audit_secret);

            // 1. Interrupt delivery mid-write so the committed intent remains InProgress.
            let mut interrupted_sink = InstrumentedSink::with_actions(
                &fx.identities.public_destination,
                [SinkFaultAction::InterruptAfterBytes {
                    bytes_to_write: 16,
                    detail: "simulated partial transfer interruption".to_owned(),
                }],
            );
            let attempt1 = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: req_id.clone(),
                    package_id: None,
                    artifact_name: "f3-child.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_req,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &target,
                        renderer: &renderer,
                        parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                            expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                            authorized_relationship: fx
                                .policy
                                .authorized_parent_link_relationship
                                .clone(),
                        },
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut interrupted_sink,
                &mut audit_log,
            );
            assert_eq!(
                attempt1.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );

            let snap_interrupted = store.read_snapshot().unwrap();
            let intent = snap_interrupted
                .delivery_intents()
                .values()
                .find(|i| i.request_id() == req_id)
                .expect("committed interrupted intent");
            let intent_id = intent.intent_id().to_owned();
            assert!(
                matches!(intent.state(), DeliveryIntentState::InProgress { .. }),
                "expected InProgress intent after partial transfer, got {:?}",
                intent.state()
            );

            // verify_committed_child_release MUST reject the InProgress intent.
            let in_progress_err = verify_committed_child_release(
                &store,
                &intent_id,
                expected_bytes,
                staged_child.bundle().artifact_digest(),
                StagedCarrierKind::KenBinaryV2,
                Some(parent.artifact_digest()),
            )
            .expect_err("InProgress intent must be rejected by verify_committed_child_release");
            assert!(matches!(
                in_progress_err,
                ChildReleaseBindingError::CommittedAuditFailed {
                    field: "deliveryIntentState",
                    ..
                }
            ));

            // 2. Retry with an expired authorization timestamp so intent becomes BlockedOnReauthorization.
            let mut expired_auth = auth_req.clone();
            expired_auth.evaluated_at_epoch_secs = fx.policy.interval_end_epoch_secs + 100;
            let mut blocked_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let blocked_retry = publisher.retry_child_delivery(
                &ChildRetryRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: req_id.clone(),
                    auth_request: &expired_auth,
                    presented_bytes: expected_bytes,
                    expected_staged_candidate_digest: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                },
                &mut blocked_sink,
                &mut audit_log,
            );
            assert_eq!(
                blocked_retry.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE)
            );
            assert_eq!(blocked_sink.call_count(), 0);

            let snap_blocked = store.read_snapshot().unwrap();
            let blocked_intent = snap_blocked
                .delivery_intent(&intent_id)
                .expect("intent after reauth block");
            assert!(
                matches!(
                    blocked_intent.state(),
                    DeliveryIntentState::BlockedOnReauthorization { .. }
                ),
                "expected BlockedOnReauthorization state, got {:?}",
                blocked_intent.state()
            );

            // verify_committed_child_release MUST reject the BlockedOnReauthorization intent.
            let reauth_err = publisher
                .audit_committed_child_release(
                    &intent_id,
                    expected_bytes,
                    staged_child.bundle().artifact_digest(),
                    StagedCarrierKind::KenBinaryV2,
                    Some(parent.artifact_digest()),
                )
                .expect_err("BlockedOnReauthorization intent must be rejected");
            assert!(matches!(
                reauth_err,
                ChildReleaseBindingError::CommittedAuditFailed {
                    field: "deliveryIntentState",
                    ..
                }
            ));

            // 3. Complete retry with valid reauthorization -> intent transitions to Delivered and audit succeeds!
            let mut healthy_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let good_retry = publisher.retry_child_delivery(
                &ChildRetryRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: req_id,
                    auth_request: &auth_req,
                    presented_bytes: expected_bytes,
                    expected_staged_candidate_digest: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 2,
                },
                &mut healthy_sink,
                &mut audit_log,
            );
            assert!(
                good_retry.public_response.is_allowed(),
                "valid retry must complete delivery: {good_retry:?}"
            );

            let snap_delivered = store.read_snapshot().unwrap();
            let delivered_intent = snap_delivered
                .delivery_intent(&intent_id)
                .expect("delivered intent");
            assert!(matches!(
                delivered_intent.state(),
                DeliveryIntentState::Delivered { .. }
            ));

            let audit = verify_committed_child_release(
                &store,
                &intent_id,
                expected_bytes,
                staged_child.bundle().artifact_digest(),
                StagedCarrierKind::KenBinaryV2,
                Some(parent.artifact_digest()),
            )
            .expect("Delivered intent must pass verify_committed_child_release");
            assert_eq!(audit.intent_id, intent_id);
            assert_eq!(audit.exposure_ids.len(), 1);
        }

        #[test]
        fn replayable_child_with_protected_inherited_input_field_blocked_under_public_material() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-cr1-protected-inherited-input");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.cr1.protected-inherited",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-cr1-submitter");
            let audit_secret = SubmitterSecret::new("pr07-cr1-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            // Parent input carries protected ClinicRoster.visit_count with NO protected marker string,
            // while candidate_queries projects ONLY public display_name under PublicMaterial.
            let (parent, staged_child) = build_parent_and_staged_child_with_custom_entries(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "cr1-protected-parent",
                b"{\"display_name\":\"Clinic A\",\"visit_count\":42}\n".to_vec(),
                br#"{"rows":[]}"#.to_vec(),
            );

            let auth_public = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let renderer = renderer_for_branch(false);
            let target = target_for_child(&fx, &staged_child, false);
            let mut sink = InstrumentedSink::new(&fx.identities.public_destination);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            let outcome = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.cr1.protected-inherited-input".to_owned(),
                    package_id: None,
                    artifact_name: "cr1-protected-child.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_public,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &target,
                        renderer: &renderer,
                        parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                            expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                            authorized_relationship: fx
                                .policy
                                .authorized_parent_link_relationship
                                .clone(),
                        },
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut sink,
                &mut audit_log,
            );

            assert_eq!(
                outcome.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE),
                "protected inherited input field ClinicRoster.visit_count must be refused under PublicMaterial"
            );
            assert_eq!(outcome.delivered_bytes_count, 0);
            assert_eq!(sink.call_count(), 0);
            assert_eq!(sink.total_bytes_written(), 0);
            assert!(outcome.committed_intent_id.is_none());
            assert!(outcome.committed_decision_id.is_none());
            assert!(outcome.child_inventory.is_none());
            assert_eq!(store.read_snapshot().unwrap().total_exposure_count(), 0);

            let entries = audit_log
                .read_authorized(&audit_secret)
                .expect("read privileged audit log");
            assert!(
                entries.iter().any(|entry| matches!(
                    &entry.reason,
                    PrivilegedAuditReason::ReleaseDenied { reasons, .. }
                        if reasons.iter().any(|r| r.contains("visit_count") || r.contains("ProtectedDependencyInPublicMode"))
                )),
                "expected ReleaseDenied citing visit_count / ProtectedDependencyInPublicMode in privileged audit log, got {entries:?}"
            );
        }

        #[test]
        fn replayable_child_with_unrecognized_or_unparseable_inherited_evidence_fails_closed() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-cr1-unrecognized-inherited");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.cr1.unrecognized-inherited",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-cr1-unrec-submitter");
            let audit_secret = SubmitterSecret::new("pr07-cr1-unrec-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            let auth_public = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let renderer = renderer_for_branch(false);

            let bad_cases: [(&str, Vec<u8>, Vec<u8>); 3] = [
                (
                    "unrecognized-field",
                    b"{\"display_name\":\"Clinic A\",\"unlisted_secret\":\"hidden\"}\n".to_vec(),
                    br#"{"rows":[]}"#.to_vec(),
                ),
                (
                    "unparseable-input",
                    b"not-valid-json-bytes\xff\x00".to_vec(),
                    br#"{"rows":[]}"#.to_vec(),
                ),
                (
                    "protected-in-parent-auxiliary-result",
                    b"{\"display_name\":\"Clinic A\"}\n".to_vec(),
                    br#"{"rows":[{"display_name":"Clinic A","visit_count":99}]}"#.to_vec(),
                ),
            ];

            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());
            for (idx, (label, pinned_bytes, parent_result_bytes)) in
                bad_cases.into_iter().enumerate()
            {
                let (parent, staged_child) = build_parent_and_staged_child_with_custom_entries(
                    &fx,
                    &fx.approved_child_scenario.scenario_id,
                    "fact.clinic.1",
                    label,
                    pinned_bytes,
                    parent_result_bytes,
                );
                let target = target_for_child(&fx, &staged_child, false);
                let mut sink = InstrumentedSink::new(&fx.identities.public_destination);

                let outcome = publisher.publish_child(
                    &ChildPublishRequest {
                        interface: AdapterInterface::Cli,
                        submitter_id: fx.identities.submitter_id.clone(),
                        submitter_credential: &submitter_secret,
                        session_export: SessionExportState::Authorized,
                        request_id: format!("req.pr07.cr1.{label}.{idx}"),
                        package_id: None,
                        artifact_name: format!("cr1-{label}.ken"),
                        policy: &policy,
                        auth_request: &auth_public,
                        catalog_pair: &pair,
                        candidate_queries: &queries,
                        auxiliary_associations: &[],
                        trusted_association_labels: &trusted_labels,
                        coverage: ReleaseCoverageBinding {
                            query_access: QueryAccessState::Established,
                            coverage_decision_digest: None,
                            footprint_digest: None,
                            operation_kind: Some("source_retraction".to_owned()),
                        },
                        source_cut_digests: BTreeSet::from([fx
                            .approved_child_scenario
                            .base_cut_digest
                            .clone()]),
                        history_request: &history_req,
                        restricted_composition: None,
                        cross_policy_comparison: None,
                        non_restricted_witness: None,
                        recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs
                            + i64::try_from(idx).unwrap(),
                        carrier: ChildCandidateCarrier::ReplayableBranch {
                            staged_child: &staged_child,
                            target: &target,
                            renderer: &renderer,
                            parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                                expected_parent_artifact_digest: parent
                                    .artifact_digest()
                                    .to_owned(),
                                authorized_relationship: fx
                                    .policy
                                    .authorized_parent_link_relationship
                                    .clone(),
                            },
                            candidate_bytes_override: None,
                            protected_markers: BTreeSet::new(),
                            staging_limits: StagingLimits::default(),
                        },
                    },
                    &mut sink,
                    &mut audit_log,
                );

                assert_eq!(
                    outcome.public_response.blocked_code(),
                    Some(RELEASE_BLOCKED_CODE),
                    "case {label} must fail closed with RELEASE_BLOCKED"
                );
                assert_eq!(outcome.delivered_bytes_count, 0, "case {label}");
                assert_eq!(sink.call_count(), 0, "case {label}");
                assert!(outcome.committed_intent_id.is_none(), "case {label}");
                assert!(outcome.child_inventory.is_none(), "case {label}");
            }

            assert_eq!(store.read_snapshot().unwrap().total_exposure_count(), 0);
        }

        #[test]
        fn replayable_child_restricted_mode_allows_policy_authorized_inherited_fields_and_blocks_unauthorized()
         {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-cr1-restricted-inherited-auth");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.cr1.restricted-inherited",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-cr1-restr-submitter");
            let audit_secret = SubmitterSecret::new("pr07-cr1-restr-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone())
                .with_restricted_aggregate_approved(true);
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            let auth_restricted = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::RestrictedAggregate,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let renderer = renderer_for_branch(false);

            let unit_spec =
                ProtectionUnitSpec::new("domain.employee", vec!["employee_id".to_owned()]).unwrap();
            let records: Vec<ContributionRecord> = (1..=6)
                .map(|idx| ContributionRecord {
                    grain_id: format!("rec-{idx}"),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        "employee_id".to_owned(),
                        Some(UnitKeyValue::String(format!("emp-{idx}"))),
                    )])),
                    contribution_minor_units: 10,
                    source_fanout: SourceFanout::None,
                })
                .collect();
            let checked_cell = match resolve_cell_contributions(&CellResolutionRequest {
                cell_id: "cell.cr1.restricted".to_owned(),
                measure_name: "visit_count".to_owned(),
                time_basis: "FISCAL_2026_Q2".to_owned(),
                cut_digest: fx.approved_child_scenario.base_cut_digest.clone(),
                unit_spec: unit_spec.clone(),
                min_distinct_units: 5,
                bounds: ExactContributionBounds::new(0, 100).unwrap(),
                limits: default_analysis_limits(),
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                records,
            })
            .unwrap()
            {
                UnitResolutionOutcome::Checked(cell) => *cell,
                UnitResolutionOutcome::Blocked { reasons, .. } => {
                    panic!("unexpected cell block: {reasons:?}")
                }
            };
            let comp_input = RestrictedCompositionInput {
                cut_digest: fx.approved_child_scenario.base_cut_digest.clone(),
                measure_name: "visit_count".to_owned(),
                time_basis: "FISCAL_2026_Q2".to_owned(),
                unit_spec,
                candidate_cells: vec![CandidateCellComponent::from_checked(
                    "cell.cr1.restricted",
                    CandidateCellRole::Baseline,
                    BranchValueBasis::FrozenContributions,
                    checked_cell,
                )],
                additional_known_units: Vec::new(),
            };

            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            // 1. RestrictedAggregate allows inherited ClinicRoster.visit_count because policy + grant authorize it.
            let (auth_parent, auth_child) = build_parent_and_staged_child_with_custom_entries(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "cr1-restr-ok",
                b"{\"display_name\":\"Clinic A\",\"visit_count\":12}\n".to_vec(),
                br#"{"rows":[]}"#.to_vec(),
            );
            let auth_target = target_for_child(&fx, &auth_child, false);
            let mut ok_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let ok_outcome = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.cr1.restricted.authorized-visit-count".to_owned(),
                    package_id: None,
                    artifact_name: "cr1-restricted-ok.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_restricted,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: Some(&comp_input),
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &auth_child,
                        target: &auth_target,
                        renderer: &renderer,
                        parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                            expected_parent_artifact_digest: auth_parent
                                .artifact_digest()
                                .to_owned(),
                            authorized_relationship: fx
                                .policy
                                .authorized_parent_link_relationship
                                .clone(),
                        },
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut ok_sink,
                &mut audit_log,
            );
            assert!(
                ok_outcome.public_response.is_allowed(),
                "RestrictedAggregate with authorized visit_count must succeed: {ok_outcome:?}, audit={:?}",
                audit_log.read_authorized(&audit_secret)
            );
            assert_eq!(ok_sink.call_count(), 1);

            // 2. RestrictedAggregate MUST STILL DENY inherited ClinicRoster.diagnosis_code (not in grant).
            let (deny_parent, deny_child) = build_parent_and_staged_child_with_custom_entries(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.2",
                "cr1-restr-deny",
                b"{\"display_name\":\"Clinic A\",\"diagnosis_code\":\"D42\"}\n".to_vec(),
                br#"{"rows":[]}"#.to_vec(),
            );
            let deny_target = target_for_child(&fx, &deny_child, false);
            let mut deny_sink = InstrumentedSink::new(&fx.identities.public_destination);
            let deny_outcome = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.cr1.restricted.unauthorized-diagnosis".to_owned(),
                    package_id: None,
                    artifact_name: "cr1-restricted-deny.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_restricted,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: Some(&comp_input),
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs + 1,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &deny_child,
                        target: &deny_target,
                        renderer: &renderer,
                        parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                            expected_parent_artifact_digest: deny_parent
                                .artifact_digest()
                                .to_owned(),
                            authorized_relationship: fx
                                .policy
                                .authorized_parent_link_relationship
                                .clone(),
                        },
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut deny_sink,
                &mut audit_log,
            );
            assert_eq!(
                deny_outcome.public_response.blocked_code(),
                Some(RELEASE_BLOCKED_CODE),
                "unauthorized inherited diagnosis_code must be denied even under RestrictedAggregate"
            );
            assert_eq!(deny_outcome.delivered_bytes_count, 0);
            assert_eq!(deny_sink.call_count(), 0);
            assert!(deny_outcome.committed_intent_id.is_none());
            assert!(deny_outcome.child_inventory.is_none());
        }

        #[test]
        fn replayable_child_with_unrecognized_explanation_wrapper_keys_fails_closed() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-f3-explanation-wrapper");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.f3.explanation-wrapper",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-f3-expl-submitter");
            let audit_secret = SubmitterSecret::new("pr07-f3-expl-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            let auth_public = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let renderer = renderer_for_branch(false);

            let bad_explanations: [(&str, &[u8]); 5] = [
                (
                    "silver-transitions-sibling",
                    br#"{"rows":[],"silverTransitions":[{"salary":999999}]}"#,
                ),
                ("flat-salary-sibling", br#"{"rows":[],"salary":999999}"#),
                (
                    "nested-object-version",
                    br#"{"rows":[],"version":{"leaked":1}}"#,
                ),
                ("non-string-version", br#"{"rows":[],"version":123}"#),
                ("negative-row-count", br#"{"rows":[],"rowCount":-1}"#),
            ];

            let mut audit_log = PrivilegedAuditLog::new(audit_secret);
            for (idx, (label, expl_bytes)) in bad_explanations.into_iter().enumerate() {
                let (parent, staged_child) = build_parent_and_staged_child_with_inherited_evidence(
                    &fx,
                    &fx.approved_child_scenario.scenario_id,
                    "fact.clinic.1",
                    label,
                    b"{\"display_name\":\"Clinic A\"}\n".to_vec(),
                    br#"{"rows":[]}"#.to_vec(),
                    br#"{"rows":[]}"#.to_vec(),
                    Some(expl_bytes.to_vec()),
                );
                let target = target_for_child(&fx, &staged_child, false);
                let mut sink = InstrumentedSink::new(&fx.identities.public_destination);

                let outcome = publisher.publish_child(
                    &ChildPublishRequest {
                        interface: AdapterInterface::Cli,
                        submitter_id: fx.identities.submitter_id.clone(),
                        submitter_credential: &submitter_secret,
                        session_export: SessionExportState::Authorized,
                        request_id: format!("req.pr07.f3.expl.{label}.{idx}"),
                        package_id: None,
                        artifact_name: format!("f3-expl-{label}.ken"),
                        policy: &policy,
                        auth_request: &auth_public,
                        catalog_pair: &pair,
                        candidate_queries: &queries,
                        auxiliary_associations: &[],
                        trusted_association_labels: &trusted_labels,
                        coverage: ReleaseCoverageBinding {
                            query_access: QueryAccessState::Established,
                            coverage_decision_digest: None,
                            footprint_digest: None,
                            operation_kind: Some("source_retraction".to_owned()),
                        },
                        source_cut_digests: BTreeSet::from([fx
                            .approved_child_scenario
                            .base_cut_digest
                            .clone()]),
                        history_request: &history_req,
                        restricted_composition: None,
                        cross_policy_comparison: None,
                        non_restricted_witness: None,
                        recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs
                            + i64::try_from(idx).unwrap(),
                        carrier: ChildCandidateCarrier::ReplayableBranch {
                            staged_child: &staged_child,
                            target: &target,
                            renderer: &renderer,
                            parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                                expected_parent_artifact_digest: parent
                                    .artifact_digest()
                                    .to_owned(),
                                authorized_relationship: fx
                                    .policy
                                    .authorized_parent_link_relationship
                                    .clone(),
                            },
                            candidate_bytes_override: None,
                            protected_markers: BTreeSet::new(),
                            staging_limits: StagingLimits::default(),
                        },
                    },
                    &mut sink,
                    &mut audit_log,
                );

                assert_eq!(
                    outcome.public_response.blocked_code(),
                    Some(RELEASE_BLOCKED_CODE),
                    "explanation case {label} must fail closed with RELEASE_BLOCKED"
                );
                assert_eq!(outcome.delivered_bytes_count, 0, "case {label}");
                assert_eq!(sink.call_count(), 0, "case {label}");
                assert_eq!(sink.total_bytes_written(), 0, "case {label}");
                assert!(outcome.committed_intent_id.is_none(), "case {label}");
                assert!(outcome.child_inventory.is_none(), "case {label}");
            }

            assert_eq!(store.read_snapshot().unwrap().total_exposure_count(), 0);
        }

        #[test]
        fn replayable_child_with_nested_object_or_malformed_lineage_metadata_fails_closed() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-f3-lineage-metadata");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.f3.lineage-metadata",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-f3-lin-submitter");
            let audit_secret = SubmitterSecret::new("pr07-f3-lin-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            let auth_public = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let renderer = renderer_for_branch(false);

            let bad_lineages: [(&str, &[u8]); 6] = [
                (
                    "refs-nested-object",
                    br#"{"refs":[{"patient_id":"p-1","salary":999999}]}"#,
                ),
                (
                    "version-nested-object",
                    br#"{"rows":[],"version":{"leaked":1}}"#,
                ),
                ("refs-non-string-element", br#"{"rows":[],"refs":[123]}"#),
                ("refs-not-array", br#"{"rows":[],"refs":"not-an-array"}"#),
                ("version-non-string", br#"{"rows":[],"version":7}"#),
                ("row-count-negative", br#"{"rows":[],"rowCount":-1}"#),
            ];

            let mut audit_log = PrivilegedAuditLog::new(audit_secret);
            for (idx, (label, lineage_bytes)) in bad_lineages.into_iter().enumerate() {
                let (parent, staged_child) = build_parent_and_staged_child_with_inherited_evidence(
                    &fx,
                    &fx.approved_child_scenario.scenario_id,
                    "fact.clinic.1",
                    label,
                    b"{\"display_name\":\"Clinic A\"}\n".to_vec(),
                    br#"{"rows":[]}"#.to_vec(),
                    lineage_bytes.to_vec(),
                    None,
                );
                let target = target_for_child(&fx, &staged_child, false);
                let mut sink = InstrumentedSink::new(&fx.identities.public_destination);

                let outcome = publisher.publish_child(
                    &ChildPublishRequest {
                        interface: AdapterInterface::Cli,
                        submitter_id: fx.identities.submitter_id.clone(),
                        submitter_credential: &submitter_secret,
                        session_export: SessionExportState::Authorized,
                        request_id: format!("req.pr07.f3.lin.{label}.{idx}"),
                        package_id: None,
                        artifact_name: format!("f3-lin-{label}.ken"),
                        policy: &policy,
                        auth_request: &auth_public,
                        catalog_pair: &pair,
                        candidate_queries: &queries,
                        auxiliary_associations: &[],
                        trusted_association_labels: &trusted_labels,
                        coverage: ReleaseCoverageBinding {
                            query_access: QueryAccessState::Established,
                            coverage_decision_digest: None,
                            footprint_digest: None,
                            operation_kind: Some("source_retraction".to_owned()),
                        },
                        source_cut_digests: BTreeSet::from([fx
                            .approved_child_scenario
                            .base_cut_digest
                            .clone()]),
                        history_request: &history_req,
                        restricted_composition: None,
                        cross_policy_comparison: None,
                        non_restricted_witness: None,
                        recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs
                            + i64::try_from(idx).unwrap(),
                        carrier: ChildCandidateCarrier::ReplayableBranch {
                            staged_child: &staged_child,
                            target: &target,
                            renderer: &renderer,
                            parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                                expected_parent_artifact_digest: parent
                                    .artifact_digest()
                                    .to_owned(),
                                authorized_relationship: fx
                                    .policy
                                    .authorized_parent_link_relationship
                                    .clone(),
                            },
                            candidate_bytes_override: None,
                            protected_markers: BTreeSet::new(),
                            staging_limits: StagingLimits::default(),
                        },
                    },
                    &mut sink,
                    &mut audit_log,
                );

                assert_eq!(
                    outcome.public_response.blocked_code(),
                    Some(RELEASE_BLOCKED_CODE),
                    "lineage case {label} must fail closed with RELEASE_BLOCKED"
                );
                assert_eq!(outcome.delivered_bytes_count, 0, "case {label}");
                assert_eq!(sink.call_count(), 0, "case {label}");
                assert_eq!(sink.total_bytes_written(), 0, "case {label}");
                assert!(outcome.committed_intent_id.is_none(), "case {label}");
                assert!(outcome.child_inventory.is_none(), "case {label}");
            }

            assert_eq!(store.read_snapshot().unwrap().total_exposure_count(), 0);
        }

        #[test]
        fn replayable_child_with_unknown_or_protected_explanation_relation_hint_fails_closed() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-f3-explanation-rel-hint");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.f3.explanation-rel-hint",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-f3-rel-submitter");
            let audit_secret = SubmitterSecret::new("pr07-f3-rel-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            let auth_public = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let renderer = renderer_for_branch(false);

            let cases: [(&str, &[u8]); 2] = [
                (
                    "unknown-relation-hint",
                    br#"{"version":"ken.explanation/v1","rowCount":1,"relation":"UnknownRelation","rows":[{"display_name":"Clinic A"}]}"#,
                ),
                (
                    "protected-field-under-relation-hint",
                    br#"{"version":"ken.explanation/v1","rowCount":1,"relation":"ClinicRoster","rows":[{"visit_count":42}]}"#,
                ),
            ];

            let mut audit_log = PrivilegedAuditLog::new(audit_secret);
            for (idx, (label, expl_bytes)) in cases.into_iter().enumerate() {
                let (parent, staged_child) = build_parent_and_staged_child_with_inherited_evidence(
                    &fx,
                    &fx.approved_child_scenario.scenario_id,
                    "fact.clinic.1",
                    label,
                    b"{\"display_name\":\"Clinic A\"}\n".to_vec(),
                    br#"{"rows":[]}"#.to_vec(),
                    br#"{"rows":[]}"#.to_vec(),
                    Some(expl_bytes.to_vec()),
                );
                let target = target_for_child(&fx, &staged_child, false);
                let mut sink = InstrumentedSink::new(&fx.identities.public_destination);

                let outcome = publisher.publish_child(
                    &ChildPublishRequest {
                        interface: AdapterInterface::Cli,
                        submitter_id: fx.identities.submitter_id.clone(),
                        submitter_credential: &submitter_secret,
                        session_export: SessionExportState::Authorized,
                        request_id: format!("req.pr07.f3.rel.{label}.{idx}"),
                        package_id: None,
                        artifact_name: format!("f3-rel-{label}.ken"),
                        policy: &policy,
                        auth_request: &auth_public,
                        catalog_pair: &pair,
                        candidate_queries: &queries,
                        auxiliary_associations: &[],
                        trusted_association_labels: &trusted_labels,
                        coverage: ReleaseCoverageBinding {
                            query_access: QueryAccessState::Established,
                            coverage_decision_digest: None,
                            footprint_digest: None,
                            operation_kind: Some("source_retraction".to_owned()),
                        },
                        source_cut_digests: BTreeSet::from([fx
                            .approved_child_scenario
                            .base_cut_digest
                            .clone()]),
                        history_request: &history_req,
                        restricted_composition: None,
                        cross_policy_comparison: None,
                        non_restricted_witness: None,
                        recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs
                            + i64::try_from(idx).unwrap(),
                        carrier: ChildCandidateCarrier::ReplayableBranch {
                            staged_child: &staged_child,
                            target: &target,
                            renderer: &renderer,
                            parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                                expected_parent_artifact_digest: parent
                                    .artifact_digest()
                                    .to_owned(),
                                authorized_relationship: fx
                                    .policy
                                    .authorized_parent_link_relationship
                                    .clone(),
                            },
                            candidate_bytes_override: None,
                            protected_markers: BTreeSet::new(),
                            staging_limits: StagingLimits::default(),
                        },
                    },
                    &mut sink,
                    &mut audit_log,
                );

                assert_eq!(
                    outcome.public_response.blocked_code(),
                    Some(RELEASE_BLOCKED_CODE),
                    "relation hint case {label} must fail closed with RELEASE_BLOCKED"
                );
                assert_eq!(outcome.delivered_bytes_count, 0, "case {label}");
                assert_eq!(sink.call_count(), 0, "case {label}");
                assert!(outcome.committed_intent_id.is_none(), "case {label}");
            }

            assert_eq!(store.read_snapshot().unwrap().total_exposure_count(), 0);
        }

        #[test]
        fn replayable_child_with_valid_explanation_and_lineage_metadata_passes_public_release() {
            let fx = load_pr07_fixture();
            let pair = load_dc03_catalog_pair();
            let dir = TempStoreDir::new("boundary-f3-valid-expl-and-lineage");

            let policy = build_policy(
                &fx,
                &pair,
                &fx.policy.policy_id,
                &fx.identities.public_domain,
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                5,
                0,
                100,
            );
            let mut init = StoreInitConfig::new(
                "store.pr07.f3.valid-expl-and-lineage",
                BTreeSet::from([fx.policy.issuer_id.clone()]),
                vec![policy.clone()],
                build_overlap_index(&fx, false),
            );
            init.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init).expect("init store");

            let submitter_secret = SubmitterSecret::new("pr07-f3-ok-submitter");
            let audit_secret = SubmitterSecret::new("pr07-f3-ok-audit");
            let gate_cfg = ManagedGateConfig::opt_in()
                .with_submitter(&fx.identities.submitter_id, submitter_secret.clone())
                .with_audit_access_secret(audit_secret.clone());
            let gate =
                ManagedPublicationGate::new(PublisherDeliveryWorker::new(store.clone()), gate_cfg);
            let publisher = ManagedChildPublisher::enabled(gate);

            let (parent, staged_child) = build_parent_and_staged_child_with_inherited_evidence(
                &fx,
                &fx.approved_child_scenario.scenario_id,
                "fact.clinic.1",
                "f3-valid-positive-control",
                b"{\"display_name\":\"Clinic A\"}\n".to_vec(),
                br#"{"rows":[]}"#.to_vec(),
                br#"{"version":"ken.branch-lineage/v1","rowCount":1,"refs":["ref-1"],"rows":[{"ordinal":0,"evidenceRefs":["ref-1"]}]}"#.to_vec(),
                Some(
                    br#"{"version":"ken.explanation/v1","rowCount":1,"relation":"ClinicRoster","rows":[{"display_name":"Clinic A"}]}"#
                        .to_vec(),
                ),
            );

            let auth_public = build_auth_request(
                &fx,
                &pair,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_destination,
                ReleaseMode::PublicMaterial,
                false,
                true,
            );
            let queries = [build_candidate_query_spec()];
            let trusted_labels = BTreeMap::new();
            let history_req = build_history_request(
                &fx,
                policy.policy_id(),
                &fx.identities.public_audience,
                &fx.identities.public_domain,
            );
            let renderer = renderer_for_branch(false);
            let target = target_for_child(&fx, &staged_child, false);
            let mut sink = InstrumentedSink::new(&fx.identities.public_destination);
            let mut audit_log = PrivilegedAuditLog::new(audit_secret.clone());

            let outcome = publisher.publish_child(
                &ChildPublishRequest {
                    interface: AdapterInterface::Cli,
                    submitter_id: fx.identities.submitter_id.clone(),
                    submitter_credential: &submitter_secret,
                    session_export: SessionExportState::Authorized,
                    request_id: "req.pr07.f3.valid-positive-control".to_owned(),
                    package_id: None,
                    artifact_name: "f3-valid-positive-control.ken".to_owned(),
                    policy: &policy,
                    auth_request: &auth_public,
                    catalog_pair: &pair,
                    candidate_queries: &queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: Some("source_retraction".to_owned()),
                    },
                    source_cut_digests: BTreeSet::from([fx
                        .approved_child_scenario
                        .base_cut_digest
                        .clone()]),
                    history_request: &history_req,
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: fx.policy.evaluated_at_epoch_secs,
                    carrier: ChildCandidateCarrier::ReplayableBranch {
                        staged_child: &staged_child,
                        target: &target,
                        renderer: &renderer,
                        parent_link_policy: ChildParentLinkPolicy::AuthorizedParent {
                            expected_parent_artifact_digest: parent.artifact_digest().to_owned(),
                            authorized_relationship: fx
                                .policy
                                .authorized_parent_link_relationship
                                .clone(),
                        },
                        candidate_bytes_override: None,
                        protected_markers: BTreeSet::new(),
                        staging_limits: StagingLimits::default(),
                    },
                },
                &mut sink,
                &mut audit_log,
            );

            assert!(
                outcome.public_response.is_allowed(),
                "clean ExpectedExplanation and ExpectedLineage positive control must pass: {outcome:?}, audit={:?}",
                audit_log.read_authorized(&audit_secret)
            );
            assert_eq!(sink.call_count(), 1);
            assert!(outcome.delivered_bytes_count > 0);
            assert!(outcome.committed_intent_id.is_some());
            assert!(outcome.child_inventory.is_some());
        }
    }
}
