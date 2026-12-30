//! Opt-in managed publication adapter for `ken-workbench` (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`).
//!
//! Preserves existing [`super::SqlTabSession::authorize_export`] and local inspection
//! contracts while routing EVERY workbench export entry point (primary bundle/HTML
//! exports AND every secondary download/copy/child button) through a single
//! [`ken_bundle::publisher::ManagedPublicationGate`] backed by
//! [`ken_bundle::publisher::PublisherDeliveryWorker`].

use ken_bundle::publisher::{
    AdapterInterface, AuditEntryMeta, CommitCandidateInput, DeliverySink, FaultPlan,
    ManagedPublicResponse, ManagedPublicationGate, ManagedSubmission, PrivilegedAuditLog,
    PrivilegedAuditReason, RELEASE_BLOCKED_CODE, RedactedPublicLog, SessionExportState,
    SubmitterSecret,
};
use ken_exec::ExecContext;
use serde::{Deserialize, Serialize};

use crate::sql_tab::SqlTabSession;

/// Public HTML fallback notice shown when a managed workbench export succeeds.
pub const WORKBENCH_HTML_RELEASE_APPROVED: &str = "RELEASE_APPROVED";

/// Every export button or download action surfaced by the workbench UI (`U13`, `DC08`).
///
/// Every variant routes through [`ManagedWorkbenchPublisher::publish_export`] so no
/// secondary export button can bypass session authorization or publisher accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkbenchExportAction {
    /// Primary managed `.ken` bundle export button.
    PrimaryBundleExport,
    /// Primary managed `.html` report export button.
    PrimaryHtmlExport,
    /// Secondary raw payload download button.
    SecondaryRawDownload,
    /// Secondary table/CSV export download button.
    SecondaryTableDownload,
    /// Secondary copy/share export action.
    SecondaryCopyExport,
    /// Secondary counterfactual/child branch export action.
    SecondaryChildExport,
}

impl WorkbenchExportAction {
    /// All workbench export actions in canonical order for exhaustive accounting checks.
    pub const ALL: [Self; 6] = [
        Self::PrimaryBundleExport,
        Self::PrimaryHtmlExport,
        Self::SecondaryRawDownload,
        Self::SecondaryTableDownload,
        Self::SecondaryCopyExport,
        Self::SecondaryChildExport,
    ];

    /// Maps this workbench export action to its canonical [`AdapterInterface`].
    #[must_use]
    pub const fn adapter_interface(self) -> AdapterInterface {
        match self {
            Self::PrimaryBundleExport => AdapterInterface::WorkbenchPrimaryBundle,
            Self::PrimaryHtmlExport => AdapterInterface::WorkbenchPrimaryHtml,
            Self::SecondaryRawDownload => AdapterInterface::WorkbenchSecondaryRawDownload,
            Self::SecondaryTableDownload => AdapterInterface::WorkbenchSecondaryTableDownload,
            Self::SecondaryCopyExport => AdapterInterface::WorkbenchSecondaryCopyExport,
            Self::SecondaryChildExport => AdapterInterface::WorkbenchSecondaryChildExport,
        }
    }
}

/// Request submitted from a workbench export button to [`ManagedWorkbenchPublisher`].
#[derive(Debug, Clone)]
pub struct WorkbenchManagedPublishRequest<'a> {
    /// Workbench export button or secondary download action invoked.
    pub action: WorkbenchExportAction,
    /// Publisher-only submitter identifier.
    pub submitter_id: String,
    /// Publisher-only submitter credential verified in constant time.
    pub submitter_credential: &'a SubmitterSecret,
    /// Complete transactional candidate submitted to the shared managed worker.
    pub candidate: CommitCandidateInput<'a>,
}

/// Public UI-visible outcome returned by [`ManagedWorkbenchPublisher::publish_export`].
///
/// Never carries protected markers, denial/review distinctions, counts, keys, prior
/// releases, or internal error strings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct WorkbenchPublishOutcome {
    /// Uniform public response (`Allowed` or `Blocked { code: "RELEASE_BLOCKED" }`).
    pub public_response: ManagedPublicResponse,
    /// Strictly redacted workbench operational log entry.
    pub public_log: RedactedPublicLog,
    /// `true` strictly when one or more committed bytes were written to the authorized sink
    /// during this action (including partial bytes written before an interrupted post-commit transfer).
    pub download_bytes_exposed: bool,
    /// Uniform HTML fallback notice (`"RELEASE_BLOCKED"` on refusal; `"RELEASE_APPROVED"` on allow).
    pub html_fallback_notice: String,
    /// Bound committed delivery intent identifier (present strictly on `Allowed`).
    pub committed_intent_id: Option<String>,
    /// Bytes delivered to the sink during this action (`0` on pre-handoff refusals;
    /// partial bytes if an interrupted post-commit transfer reported partial delivery).
    pub delivered_bytes_count: u64,
}

/// Opt-in workbench managed publication adapter (`RFC 12` §6, `DC08`, `U13`).
///
/// Stays disabled until an owner explicitly attaches a configured [`ManagedPublicationGate`].
#[derive(Debug, Clone)]
pub struct ManagedWorkbenchPublisher {
    gate: Option<ManagedPublicationGate>,
}

impl ManagedWorkbenchPublisher {
    /// Creates a disabled workbench publisher (safe intermediate state).
    #[must_use]
    pub const fn disabled() -> Self {
        Self { gate: None }
    }

    /// Creates an opt-in workbench publisher routed through `gate`.
    #[must_use]
    pub const fn enabled(gate: ManagedPublicationGate) -> Self {
        Self { gate: Some(gate) }
    }

    /// Returns `true` iff a managed gate is attached and enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.gate
            .as_ref()
            .is_some_and(ManagedPublicationGate::is_enabled)
    }

    /// Routes a workbench export action (primary OR secondary) through existing
    /// [`SqlTabSession::authorize_export`] and the single [`ManagedPublicationGate`].
    pub fn publish_export<S: DeliverySink>(
        &self,
        session: &SqlTabSession,
        exec_ctx: &ExecContext,
        request: &WorkbenchManagedPublishRequest<'_>,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> WorkbenchPublishOutcome {
        self.publish_export_with_faults(
            session,
            exec_ctx,
            request,
            &FaultPlan::none(),
            sink,
            audit_log,
        )
    }

    /// Like [`Self::publish_export`], forwarding an explicit [`FaultPlan`] for commit-boundary tests.
    pub fn publish_export_with_faults<S: DeliverySink>(
        &self,
        session: &SqlTabSession,
        exec_ctx: &ExecContext,
        request: &WorkbenchManagedPublishRequest<'_>,
        fault_plan: &FaultPlan,
        sink: &mut S,
        audit_log: &mut PrivilegedAuditLog,
    ) -> WorkbenchPublishOutcome {
        let interface = request.action.adapter_interface();
        let meta = AuditEntryMeta {
            recorded_at_epoch_secs: request.candidate.recorded_at_epoch_secs,
            interface,
            submitter_id: &request.submitter_id,
            request_id: &request.candidate.request_id,
            destination: &request.candidate.auth_request.destination,
        };

        // Preserve existing session export authorization (`E23`) unconditionally for EVERY button.
        if let Err(err) = session.authorize_export(exec_ctx) {
            audit_log.record_entry(
                meta,
                false,
                PrivilegedAuditReason::SessionExportNotAuthorized {
                    detail: err.to_string(),
                },
            );
            return blocked_workbench_outcome(interface);
        }

        let Some(gate) = &self.gate else {
            audit_log.record_entry(
                meta,
                false,
                PrivilegedAuditReason::ManagedPublishingDisabled,
            );
            return blocked_workbench_outcome(interface);
        };

        let submission = ManagedSubmission {
            interface,
            submitter_id: request.submitter_id.clone(),
            submitter_credential: request.submitter_credential,
            session_export: SessionExportState::Authorized,
            candidate: request.candidate.clone(),
        };
        let outcome = gate.submit_with_faults_and_deliver(&submission, fault_plan, sink, audit_log);
        let allowed = outcome.public_response.is_allowed();
        WorkbenchPublishOutcome {
            public_response: outcome.public_response,
            public_log: outcome.public_log,
            download_bytes_exposed: outcome.delivered_bytes_count > 0,
            html_fallback_notice: if allowed {
                WORKBENCH_HTML_RELEASE_APPROVED.to_owned()
            } else {
                RELEASE_BLOCKED_CODE.to_owned()
            },
            committed_intent_id: outcome.committed_intent_id,
            delivered_bytes_count: outcome.delivered_bytes_count,
        }
    }
}

fn blocked_workbench_outcome(interface: AdapterInterface) -> WorkbenchPublishOutcome {
    WorkbenchPublishOutcome {
        public_response: ManagedPublicResponse::blocked(),
        public_log: RedactedPublicLog::blocked(interface),
        download_bytes_exposed: false,
        html_fallback_notice: RELEASE_BLOCKED_CODE.to_owned(),
        committed_intent_id: None,
        delivered_bytes_count: 0,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ken_bundle::publisher::{
        AnalysisLimits, AudienceRecord, CandidateQuerySpec, CatalogPairBinding,
        DisclosureClassifier, DisclosureContext, EffectiveInterval, FieldClassification,
        GrantEffect, HistoryAvailability, HistoryQueryRequest, HistoryWatermarkCheck,
        InstrumentedSink, ManagedGateConfig, OverlapIndex, OverlapIndexSpec, OverlapResolution,
        PublisherDeliveryWorker, PublisherStore, QueryAccessState, RELEASE_POLICY_VERSION,
        ReleaseAuthRequest, ReleaseAuthorizer, ReleaseCoverageBinding, ReleaseGrant, ReleaseMode,
        ReleasePolicy, ReleasePolicySpec, RendererApproval, SeparationEvidence, SinkFaultAction,
        StagedCandidateInput, StagedCarrierKind, StagedPublicationCandidate, StagingLimits,
        StagingOutcome, StagingRequest, StagingTarget, StoreInitConfig, TrustedPolicyRegistry,
        stage_publication,
    };
    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, PortableBundleV2,
        export_bundle_v2,
    };
    use ken_canon::canonicalize_value_jcs;
    use ken_catalog::{CheckedCatalogPair, load_checked_catalog_pair_json};
    use ken_compiler::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Expr, Layer, ProjectedField, QueryIr,
        QueryNode, RelationRef, SemanticType,
    };
    use ken_numeric::EXACT_PROFILE_ID;
    use serde_json::json;

    use crate::WorkbenchIdentities;

    use super::*;

    const ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
    const POLICY_ID: &str = "pol.wb-managed-unit/v1";
    const EVAL_EPOCH_SECS: i64 = 1_775_000_000;
    const INTERVAL_START: i64 = 1_770_000_000;
    const INTERVAL_END: i64 = 1_790_000_000;
    const DESTINATION_ID: &str = "dest.wb.public";
    const AUDIENCE_ID: &str = "aud.wb.entitled";
    const PRINCIPAL_ID: &str = "principal.wb.publisher";
    const SUBMITTER_ID: &str = "submitter.wb.publisher";
    const SUBMITTER_SECRET: &str = "submitter-secret-wb-unit";
    const AUDIT_SECRET: &str = "audit-secret-wb-unit";
    const DOMAIN_PUBLIC: &str = "dom.wb.public";
    const DOMAIN_PARTNER: &str = "dom.wb.partner";

    static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ken-wb-managed-{label}-{}-{seq}",
                std::process::id()
            ));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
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

    fn load_catalog_pair() -> CheckedCatalogPair {
        load_checked_catalog_pair_json(
            include_str!("../../../fixtures/publisher/dc03_catalog_base_v2.json"),
            include_str!("../../../fixtures/publisher/dc03_evidence_companion_v1.json"),
        )
        .expect("load dc03 catalog pair")
    }

    fn build_policy(pair: &CheckedCatalogPair) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair");
        let effective_interval =
            EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
        let grant = ReleaseGrant {
            grant_id: "grant.public.wb".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::PublicMaterial,
            principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            audience: AUDIENCE_ID.to_owned(),
            purpose: "purpose.public-report".to_owned(),
            destination: DESTINATION_ID.to_owned(),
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
            version: RELEASE_POLICY_VERSION.to_owned(),
            policy_id: POLICY_ID.to_owned(),
            revision: 1,
            issuer: ISSUER_ID.to_owned(),
            effective_interval,
            permitted_principals: BTreeSet::from([PRINCIPAL_ID.to_owned()]),
            permitted_audiences: BTreeSet::from([AUDIENCE_ID.to_owned()]),
            permitted_purposes: BTreeSet::from(["purpose.public-report".to_owned()]),
            permitted_destinations: BTreeSet::from([DESTINATION_ID.to_owned()]),
            permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            catalog_pair,
            provider_namespaces: BTreeSet::from(["parley.synthetic".to_owned()]),
            permitted_cut_scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            unit_of_protection: Some("employee_id".to_owned()),
            identity_domains: BTreeSet::from(["clinic.record/v1".to_owned()]),
            exportable_fields: BTreeSet::from(["display_name".to_owned()]),
            exportable_relationships: BTreeSet::new(),
            permitted_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
            permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
            auxiliary_knowledge_assumptions: BTreeSet::from(["none".to_owned()]),
            composition_domain: DOMAIN_PARTNER.to_owned(),
            protected_facts: BTreeSet::from(["individual_bonus".to_owned()]),
            review_triggers: BTreeSet::new(),
            analysis_limits: AnalysisLimits {
                max_units: 10_000,
                max_cells: 128,
                max_bytes: 16 * 1024 * 1024,
                max_work_steps: 250_000,
            },
            field_classifications: BTreeMap::from([(
                "display_name".to_owned(),
                FieldClassification::Public,
            )]),
            restricted_aggregate: None,
            grants: vec![grant],
        })
        .expect("valid policy")
    }

    fn build_overlap_index() -> OverlapIndex {
        OverlapIndex::from_spec(OverlapIndexSpec {
            generation: 1,
            public_domains: BTreeSet::from([DOMAIN_PUBLIC.to_owned()]),
            audiences: vec![AudienceRecord {
                audience_id: AUDIENCE_ID.to_owned(),
                aliases: BTreeSet::new(),
                composition_domains: BTreeSet::from([DOMAIN_PARTNER.to_owned()]),
                collusion_groups: BTreeSet::from(["cg.wb".to_owned()]),
                policy_namespaces: BTreeSet::from(["ns.wb".to_owned()]),
                separation: SeparationEvidence::VerifiedDisjoint {
                    attestation_id: "att.wb".to_owned(),
                    attested_by: ISSUER_ID.to_owned(),
                },
            }],
            edges: Vec::new(),
        })
        .expect("valid overlap index")
    }

    fn build_auth_request(pair: &CheckedCatalogPair) -> ReleaseAuthRequest {
        ReleaseAuthRequest {
            policy_id: POLICY_ID.to_owned(),
            policy_revision: 1,
            principal: PRINCIPAL_ID.to_owned(),
            audience: AUDIENCE_ID.to_owned(),
            purpose: "purpose.public-report".to_owned(),
            destination: DESTINATION_ID.to_owned(),
            operation: "export_bundle".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair"),
            provider_namespace: "parley.synthetic".to_owned(),
            scope: "ClinicRoster".to_owned(),
            mode: ReleaseMode::PublicMaterial,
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

    fn build_candidate_query() -> CandidateQuerySpec {
        CandidateQuerySpec {
            dataset_id: "ClinicPublicRoster".to_owned(),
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

    fn build_public_bundle() -> PortableBundleV2 {
        let result_json =
            canonicalize_value_jcs(&json!({ "label": "Ward Alpha" })).expect("canonical json");
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            vec![
                BundleEntryInputV2::Embedded {
                    path: "query/public.json".to_owned(),
                    role: BundleRoleV2::Query,
                    bytes: b"{\"label\":\"Ward Alpha\"}".to_vec(),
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
                    bytes: b"{\"pinned\":\"Ward Alpha\"}".to_vec(),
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
            ],
            BundleLimitsV2::default(),
        )
        .expect("export bundle v2")
    }

    fn stage_public_candidate(
        pair: &CheckedCatalogPair,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        query_spec: &CandidateQuerySpec,
    ) -> StagedPublicationCandidate {
        let mut registry = TrustedPolicyRegistry::new([ISSUER_ID.to_owned()]);
        registry
            .register_policy(policy.clone())
            .expect("register policy");
        let authorizer = ReleaseAuthorizer::new(registry);
        let context = DisclosureContext {
            prior_releases: Vec::new(),
            auxiliary_associations: Vec::new(),
            trusted_association_labels: BTreeMap::new(),
        };
        let disclosure = DisclosureClassifier::new()
            .evaluate(pair, &authorizer, auth_req, query_spec, &context)
            .expect("disclosure eval");
        let bundle = build_public_bundle();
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
        match stage_publication(&StagingRequest {
            policy,
            disclosure_decision: &disclosure,
            staged_projection: None,
            bundle: &bundle,
            renderer: &renderer,
            target: &StagingTarget::KenBinaryV2,
            protected_markers: BTreeSet::new(),
            limits: StagingLimits::default(),
        })
        .expect("stage publication")
        {
            StagingOutcome::Staged(staged) => *staged,
            StagingOutcome::Blocked {
                verdict,
                deny_reasons,
                review_reasons,
            } => {
                panic!(
                    "expected staged candidate, got blocked ({verdict:?}, deny={deny_reasons:?}, review={review_reasons:?})"
                )
            }
        }
    }

    fn build_session(pair: &CheckedCatalogPair, export_authorized: bool) -> SqlTabSession {
        SqlTabSession {
            identities: WorkbenchIdentities {
                cut_digest: "d".repeat(64),
                catalog_digest: pair.base_digest().to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                query_ir_digest: None,
            },
            relations_meta: BTreeMap::new(),
            lineage_authorized_scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            export_authorized,
        }
    }

    struct WorkbenchPublishFixture {
        _dir: TempDirGuard,
        publisher: ManagedWorkbenchPublisher,
        submitter_secret: SubmitterSecret,
        audit_secret: SubmitterSecret,
        pair: CheckedCatalogPair,
        auth_req: ReleaseAuthRequest,
        queries: [CandidateQuerySpec; 1],
        history_req: HistoryQueryRequest,
        staged: StagedPublicationCandidate,
        trusted_labels: BTreeMap<String, String>,
    }

    impl WorkbenchPublishFixture {
        fn new(label: &str) -> Self {
            let dir = TempDirGuard::new(label);
            let pair = load_catalog_pair();
            let policy = build_policy(&pair);
            let mut init_cfg = StoreInitConfig::new(
                "store.wb.unit",
                BTreeSet::from([ISSUER_ID.to_owned()]),
                vec![policy.clone()],
                build_overlap_index(),
            );
            init_cfg.initial_domains =
                BTreeSet::from([DOMAIN_PUBLIC.to_owned(), DOMAIN_PARTNER.to_owned()]);
            init_cfg.publication_enabled = true;
            let store = PublisherStore::initialize(dir.path(), init_cfg).expect("init store");

            let submitter_secret = SubmitterSecret::new(SUBMITTER_SECRET);
            let audit_secret = SubmitterSecret::new(AUDIT_SECRET);
            let gate_cfg =
                ManagedGateConfig::opt_in().with_submitter(SUBMITTER_ID, submitter_secret.clone());
            let gate = ManagedPublicationGate::new(PublisherDeliveryWorker::new(store), gate_cfg);
            let publisher = ManagedWorkbenchPublisher::enabled(gate);

            let auth_req = build_auth_request(&pair);
            let query_spec = build_candidate_query();
            let staged = stage_public_candidate(&pair, &policy, &auth_req, &query_spec);
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                AUDIENCE_ID,
                "ward-alpha.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );
            Self {
                _dir: dir,
                publisher,
                submitter_secret,
                audit_secret,
                pair,
                auth_req,
                queries: [query_spec],
                history_req,
                staged,
                trusted_labels: BTreeMap::new(),
            }
        }

        fn request(&self, request_id: &str) -> WorkbenchManagedPublishRequest<'_> {
            WorkbenchManagedPublishRequest {
                action: WorkbenchExportAction::PrimaryBundleExport,
                submitter_id: SUBMITTER_ID.to_owned(),
                submitter_credential: &self.submitter_secret,
                candidate: CommitCandidateInput {
                    request_id: request_id.to_owned(),
                    package_id: None,
                    artifact_name: "ward-alpha.ken".to_owned(),
                    auth_request: &self.auth_req,
                    catalog_pair: &self.pair,
                    candidate_queries: &self.queries,
                    auxiliary_associations: &[],
                    trusted_association_labels: &self.trusted_labels,
                    coverage: ReleaseCoverageBinding {
                        query_access: QueryAccessState::Established,
                        coverage_decision_digest: None,
                        footprint_digest: None,
                        operation_kind: None,
                    },
                    source_cut_digests: BTreeSet::from(["a".repeat(64)]),
                    parent_artifact_digest: None,
                    scenario_digest: None,
                    overlay_digest: None,
                    branch_receipt_digest: None,
                    staged_projection: None,
                    history_request: &self.history_req,
                    staged_candidate: StagedCandidateInput::Staged(&self.staged),
                    restricted_composition: None,
                    cross_policy_comparison: None,
                    non_restricted_witness: None,
                    recorded_at_epoch_secs: EVAL_EPOCH_SECS,
                },
            }
        }
    }

    #[test]
    fn workbench_publisher_defaults_disabled() {
        let publisher = ManagedWorkbenchPublisher::disabled();
        assert!(!publisher.is_enabled());
    }

    #[test]
    fn workbench_export_actions_map_distinct_interfaces() {
        let mapped: std::collections::BTreeSet<AdapterInterface> = WorkbenchExportAction::ALL
            .iter()
            .map(|a| a.adapter_interface())
            .collect();
        assert_eq!(mapped.len(), WorkbenchExportAction::ALL.len());
        assert!(
            mapped
                .iter()
                .all(|i| i.is_workbench() && !i.is_offline_reader())
        );
    }

    #[test]
    fn partial_transfer_interruption_marks_download_bytes_exposed() {
        let exec_ctx = ExecContext::with_scopes(["ClinicRoster"]);

        // 1. Interrupted partial transfer writing 16 bytes returns Blocked while reporting exposure.
        let partial_fix = WorkbenchPublishFixture::new("partial-transfer");
        let partial_session = build_session(&partial_fix.pair, true);
        let mut partial_audit = PrivilegedAuditLog::new(partial_fix.audit_secret.clone());
        let mut partial_sink = InstrumentedSink::with_actions(
            DESTINATION_ID,
            [SinkFaultAction::InterruptAfterBytes {
                bytes_to_write: 16,
                detail: "simulated partial sink write interruption".to_owned(),
            }],
        );
        let partial_req = partial_fix.request("req.wb.partial.1");
        let partial_out = partial_fix.publisher.publish_export(
            &partial_session,
            &exec_ctx,
            &partial_req,
            &mut partial_sink,
            &mut partial_audit,
        );
        assert_eq!(
            partial_out.public_response,
            ManagedPublicResponse::Blocked {
                code: RELEASE_BLOCKED_CODE.to_owned(),
            }
        );
        assert_eq!(partial_out.delivered_bytes_count, 16);
        assert!(partial_out.download_bytes_exposed);
        assert_eq!(partial_out.html_fallback_notice, RELEASE_BLOCKED_CODE);
        assert!(partial_out.committed_intent_id.is_none());

        // 2. Successful full delivery returns Allowed and marks download_bytes_exposed = true.
        let full_fix = WorkbenchPublishFixture::new("full-and-refused");
        let authorized_session = build_session(&full_fix.pair, true);
        let denied_session = build_session(&full_fix.pair, false);
        let mut full_audit = PrivilegedAuditLog::new(full_fix.audit_secret.clone());
        let mut full_sink = InstrumentedSink::new(DESTINATION_ID);
        let full_req = full_fix.request("req.wb.full.2");
        let full_out = full_fix.publisher.publish_export(
            &authorized_session,
            &exec_ctx,
            &full_req,
            &mut full_sink,
            &mut full_audit,
        );
        assert!(full_out.public_response.is_allowed());
        assert!(full_out.delivered_bytes_count > 0);
        assert!(full_out.download_bytes_exposed);
        assert_eq!(
            full_out.html_fallback_notice,
            WORKBENCH_HTML_RELEASE_APPROVED
        );
        assert!(full_out.committed_intent_id.is_some());

        // 3. Zero-byte refusal keeps download_bytes_exposed = false.
        let mut refused_sink = InstrumentedSink::new(DESTINATION_ID);
        let refused_req = full_fix.request("req.wb.refused.3");
        let refused_out = full_fix.publisher.publish_export(
            &denied_session,
            &exec_ctx,
            &refused_req,
            &mut refused_sink,
            &mut full_audit,
        );
        assert_eq!(
            refused_out.public_response,
            ManagedPublicResponse::Blocked {
                code: RELEASE_BLOCKED_CODE.to_owned(),
            }
        );
        assert_eq!(refused_out.delivered_bytes_count, 0);
        assert!(!refused_out.download_bytes_exposed);
        assert_eq!(refused_out.html_fallback_notice, RELEASE_BLOCKED_CODE);
        assert!(refused_out.committed_intent_id.is_none());
    }
}
