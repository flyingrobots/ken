//! Contract tests for `U08` — Evaluate branches and comparisons as a single release
//! (`RFC 12` §2, §4–§6, `ADR 0003`, `ADR 0004`, `DC05`, `flyingrobots/ken#113`).
//!
//! Structured into `ken_u08_contract::golden` and `ken_u08_contract::boundary` so:
//! - `cargo test -p ken-bundle --test ken_u08_contract`
//! - `cargo test -p ken-bundle --test ken_u08_contract ken_u08_contract::golden`
//! - `cargo test -p ken-bundle --test ken_u08_contract ken_u08_contract::boundary`
//!
//! execute the exact acceptance probes for `flyingrobots/ken#113`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_u08_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_bundle::publisher::{
        AnalysisLimits, ApprovedColumnSpec, AudienceRecord, AuxiliaryAssociation, BranchValueBasis,
        CandidateCellComponent, CandidateCellRole, CandidateQuerySpec, CatalogPairBinding,
        CellResolutionRequest, CheckedCellAnchor, CheckedCellContributions, ContributionBounds,
        ContributionRecord, CrossCutEquivalenceProof, CrossPolicyComparisonContext,
        DISCLOSURE_RULE_VERSION, DecisionPhase, DecisionReason, DeliveryAuthorityState,
        DisclosureClassifier, DisclosureContext, EffectiveInterval, ExactContributionBounds,
        ExposureKind, FieldClassification, GrantEffect, HistoryAvailability, HistoryQueryRequest,
        HistoryWatermarkCheck, KnownUnitDisclosure, LedgerPartition, OverlapEdge, OverlapIndex,
        OverlapIndexSpec, OverlapResolution, PreaggregationMode, PriorExposureModeling,
        PriorExposureRecord, PriorExposureWitness, ProjectedScalar, ProjectionOutcome,
        ProjectionRequest, ProjectionSpec, ProtectedHistoryLedger, ProtectedUnitKey,
        ProtectedWitnessStore, ProtectionUnitSpec, PublicReleaseStatus, PublicationTarget,
        QueryAccessState, RELEASE_BLOCKED_CODE, RELEASE_DECISION_DOMAIN, RELEASE_DECISION_VERSION,
        ReleaseAuthRequest, ReleaseAuthorizer, ReleaseCoverageBinding, ReleaseDecision,
        ReleaseEvaluationError, ReleaseEvaluationRequest, ReleaseGrant, ReleaseMode, ReleasePolicy,
        ReleasePolicySpec, ReleaseVerdict, RendererApproval, RestrictedAggregateRules,
        RestrictedCompositionInput, SeparationEvidence, SessionExportState, SourceFanout,
        StagedCandidateInput, StagedCarrierKind, StagedProjection, StagedPublicationCandidate,
        StagingLimits, StagingOutcome, StagingRequest, StagingTarget, TrustedPolicyRegistry,
        UnitKeyValue, UnitMapping, UnitResolutionOutcome, WitnessAvailability,
        build_bundle_v2_from_staged_projection, build_projected_claim, evaluate_release,
        resolve_cell_contributions, stage_publication,
    };
    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, HtmlCarrierProfile,
        HtmlShellSpec, PortableBundleV2, export_bundle_v2,
    };
    use ken_canon::{ExactInt, canonicalize_value_jcs, domain_digest_hex};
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
    use ken_exec::{
        CheckedDispatchContracts, CheckedDispatchRequest, CheckedExecutionResult, ExecContext,
        ExecutionMetadata, InMemoryCutProvider, Row, Value, execute_checked,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, NumericProfile,
        profile_digest_hex,
    };
    use serde::Deserialize;
    use serde_json::json;

    const ISSUER_ID: &str = "ken.policy-owner.synthetic/v1";
    const PUBLIC_DOMAIN: &str = "domain.public.global";
    const COMP_DOMAIN_V1: &str = "comp.dc05.v1";
    const COMP_DOMAIN_V2: &str = "comp.dc05.v2";
    const EVAL_EPOCH_SECS: i64 = 1_775_000_000;
    const INTERVAL_START: i64 = 1_770_000_000;
    const INTERVAL_END: i64 = 1_790_000_000;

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
    struct AbcCandidateFixture {
        cell_id: String,
        expected_sum: String,
        unit_indices: Vec<usize>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WorkedTraceAbcFixture {
        cut_digest: String,
        measure_name: String,
        time_basis: String,
        unit_domain: String,
        unit_key_fields: Vec<String>,
        min_distinct_units: u64,
        min_minor_units: String,
        max_minor_units: String,
        units: Vec<UnitPairFixture>,
        candidates: BTreeMap<String, AbcCandidateFixture>,
        six_orderings: Vec<Vec<String>>,
        expected_sequential_verdicts: Vec<String>,
        expected_combined_verdict: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PayrollSubtractionFixture {
        cut_digest: String,
        measure_name: String,
        time_basis: String,
        unit_domain: String,
        unit_key_fields: Vec<String>,
        min_distinct_units: u64,
        min_minor_units: String,
        max_minor_units: String,
        employee_count: usize,
        baseline_total_cents: String,
        rehearsal_total_cents: String,
        removed_employee_cents: String,
        remaining_base_cents: String,
        remaining_remainder_cents: String,
        expected_baseline_verdict: String,
        expected_branch_verdict: String,
        expected_combined_verdict: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct RestoredWinnerFixture {
        cut_digest: String,
        measure_name: String,
        time_basis: String,
        unit_domain: String,
        unit_key_fields: Vec<String>,
        min_distinct_units: u64,
        min_minor_units: String,
        max_minor_units: String,
        baseline_units: Vec<UnitPairFixture>,
        restored_winner_units: Vec<UnitPairFixture>,
        expected_verdict: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PrivateDecisionVectorFixture {
        request_id: String,
        principal: String,
        destination: String,
        audience: String,
        purpose: String,
        policy_id: String,
        policy_revision: u64,
        evaluated_at_epoch_secs: i64,
        rule_version: String,
        decision_version: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Dc05FixtureFile {
        worked_trace_abc: WorkedTraceAbcFixture,
        payroll_subtraction: PayrollSubtractionFixture,
        restored_winner_value_basis: RestoredWinnerFixture,
        private_decision_vector: PrivateDecisionVectorFixture,
    }

    fn load_dc05_fixture() -> Dc05FixtureFile {
        let path = repo_root().join("fixtures/publisher/dc05_release_decision_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc05_release_decision_cases.json");
        serde_json::from_str(&raw).expect("parse dc05_release_decision_cases.json")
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

    fn default_analysis_limits() -> AnalysisLimits {
        AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
            max_work_steps: 250_000,
        }
    }

    fn build_policy(
        pair: &CheckedCatalogPair,
        policy_id: &str,
        revision: u64,
        composition_domain: &str,
        min_distinct_units: u64,
        min_minor_units: i64,
        max_minor_units: i64,
    ) -> ReleasePolicy {
        let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
            .expect("catalog pair binding");
        let effective_interval =
            EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
        let bounds =
            ContributionBounds::new(min_minor_units, max_minor_units).expect("contribution bounds");
        let restricted =
            RestrictedAggregateRules::new(min_distinct_units, bounds).expect("restricted rules");

        let public_grant = ReleaseGrant {
            grant_id: "grant.public.allow".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::PublicMaterial,
            principals: BTreeSet::from(["analyst.alice".to_owned()]),
            audience: "audience.public-web".to_owned(),
            purpose: "purpose.public-report".to_owned(),
            destination: "dest.public-cdn".to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            allowed_fields: BTreeSet::from(["display_name".to_owned()]),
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
        };

        let full_grant = ReleaseGrant {
            grant_id: "grant.full.allow".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::FullDisclosure,
            principals: BTreeSet::from(["analyst.alice".to_owned()]),
            audience: "audience.internal-audit".to_owned(),
            purpose: "purpose.internal-audit".to_owned(),
            destination: "dest.audit-vault".to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from(["ClinicRoster".to_owned(), "WorkerDepartment".to_owned()]),
            allowed_fields: BTreeSet::from([
                "display_name".to_owned(),
                "department_code".to_owned(),
                "worker_token".to_owned(),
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
        };

        let restricted_grant = ReleaseGrant {
            grant_id: "grant.restricted.allow".to_owned(),
            effect: GrantEffect::Allow,
            effective_interval,
            mode: ReleaseMode::RestrictedAggregate,
            principals: BTreeSet::from(["analyst.alice".to_owned()]),
            audience: "audience.partner-summary".to_owned(),
            purpose: "purpose.partner-aggregate".to_owned(),
            destination: "dest.partner-sftp".to_owned(),
            operations: BTreeSet::from(["export_bundle".to_owned()]),
            catalog_pair: catalog_pair.clone(),
            scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
            allowed_fields: BTreeSet::from(["display_name".to_owned()]),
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
        };

        let restricted_alt_dest_grant = ReleaseGrant {
            grant_id: "grant.restricted.alt-dest".to_owned(),
            destination: "dest.partner-portal".to_owned(),
            ..restricted_grant.clone()
        };

        ReleasePolicy::from_spec(ReleasePolicySpec {
            version: "ken.release-policy/v1".to_owned(),
            policy_id: policy_id.to_owned(),
            revision,
            issuer: ISSUER_ID.to_owned(),
            effective_interval,
            permitted_principals: BTreeSet::from(["analyst.alice".to_owned()]),
            permitted_audiences: BTreeSet::from([
                "audience.public-web".to_owned(),
                "audience.internal-audit".to_owned(),
                "audience.partner-summary".to_owned(),
                "audience.partner-summary.v2".to_owned(),
            ]),
            permitted_purposes: BTreeSet::from([
                "purpose.public-report".to_owned(),
                "purpose.internal-audit".to_owned(),
                "purpose.partner-aggregate".to_owned(),
            ]),
            permitted_destinations: BTreeSet::from([
                "dest.public-cdn".to_owned(),
                "dest.audit-vault".to_owned(),
                "dest.partner-sftp".to_owned(),
                "dest.partner-portal".to_owned(),
            ]),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            catalog_pair,
            provider_namespaces: BTreeSet::from(["parley.synthetic".to_owned()]),
            permitted_cut_scopes: BTreeSet::from([
                "ClinicRoster".to_owned(),
                "WorkerDepartment".to_owned(),
            ]),
            unit_of_protection: Some("employee_id".to_owned()),
            identity_domains: BTreeSet::from([
                "domain.employee.synthetic".to_owned(),
                "domain.worker".to_owned(),
            ]),
            exportable_fields: BTreeSet::from([
                "display_name".to_owned(),
                "department_code".to_owned(),
                "worker_token".to_owned(),
            ]),
            exportable_relationships: BTreeSet::new(),
            permitted_transformations: BTreeSet::from(["identity".to_owned(), "rename".to_owned()]),
            permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
            permitted_output_shapes: BTreeSet::from([
                "bundle.portable/v2".to_owned(),
                "html.inert/v1".to_owned(),
            ]),
            permitted_templates: BTreeSet::from([
                "template.ken-v2/v1".to_owned(),
                "template.html-inert/v1".to_owned(),
            ]),
            auxiliary_knowledge_assumptions: BTreeSet::new(),
            composition_domain: composition_domain.to_owned(),
            restricted_aggregate: Some(restricted),
            protected_facts: BTreeSet::from(["employee_contribution".to_owned()]),
            review_triggers: BTreeSet::from(["trigger.manual_review".to_owned()]),
            analysis_limits: default_analysis_limits(),
            field_classifications: BTreeMap::from([
                ("display_name".to_owned(), FieldClassification::Public),
                ("department_code".to_owned(), FieldClassification::Protected),
                ("worker_token".to_owned(), FieldClassification::Protected),
            ]),
            grants: vec![
                public_grant,
                full_grant,
                restricted_grant,
                restricted_alt_dest_grant,
            ],
        })
        .expect("build validated release policy")
    }

    fn build_authorizer(policies: Vec<ReleasePolicy>) -> ReleaseAuthorizer {
        let mut registry = TrustedPolicyRegistry::new([ISSUER_ID]);
        for policy in policies {
            registry.register_policy(policy).expect("register policy");
        }
        ReleaseAuthorizer::new(registry)
    }

    fn build_simple_query(dataset_id: &str) -> CandidateQuerySpec {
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
        mode: ReleaseMode,
        audience: &str,
        purpose: &str,
        destination: &str,
        output_shape: &str,
        template: &str,
    ) -> ReleaseAuthRequest {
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
            output_shape: output_shape.to_owned(),
            template: template.to_owned(),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs: EVAL_EPOCH_SECS,
            query_access: QueryAccessState::Established,
            session_export: SessionExportState::Authorized,
            overlap_resolution: OverlapResolution::Resolved,
            history_availability: HistoryAvailability::Available,
            active_review_triggers: BTreeSet::new(),
        }
    }

    fn build_clean_bundle(tag: &str) -> PortableBundleV2 {
        let mk = |v: serde_json::Value| canonicalize_value_jcs(&v).expect("jcs");
        let entries = vec![
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::Query,
                path: "query/public_query.json".to_owned(),
                bytes: mk(json!({ "query": tag })),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::BaseCatalog,
                path: "catalog/base.json".to_owned(),
                bytes: mk(json!({ "base": tag })),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::EvidenceCatalog,
                path: "catalog/evidence.json".to_owned(),
                bytes: mk(json!({ "evidence": tag })),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::NumericProfile,
                path: "profiles/numeric.json".to_owned(),
                bytes: mk(json!({ "numericProfile": "bunny.exact/v1" })),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExecutionProfile,
                path: "profiles/exec.json".to_owned(),
                bytes: mk(json!({ "executionProfile": "ken.exec/v1" })),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::CoverageManifest,
                path: "coverage/manifest.json".to_owned(),
                bytes: mk(json!({ "coverage": tag })),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::PinnedInput,
                path: "cut/summary.json".to_owned(),
                bytes: mk(json!({ "summary": tag })),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedResult,
                path: "expected/result.json".to_owned(),
                bytes: mk(json!({ "result": tag })),
            },
            BundleEntryInputV2::Embedded {
                role: BundleRoleV2::ExpectedLineage,
                path: "expected/lineage.json".to_owned(),
                bytes: mk(json!({ "lineage": tag })),
            },
        ];
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries,
            BundleLimitsV2::default(),
        )
        .expect("export clean v2 bundle")
    }

    fn stage_ken_candidate(
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        query: &CandidateQuerySpec,
        tag: &str,
    ) -> StagedPublicationCandidate {
        let disclosure = DisclosureClassifier::new()
            .evaluate(
                pair,
                authorizer,
                auth_req,
                query,
                &DisclosureContext::default(),
            )
            .expect("classify candidate");
        assert_eq!(
            disclosure.verdict(),
            ReleaseVerdict::Allow,
            "fixture pre-staging disclosure must allow"
        );
        let bundle = build_clean_bundle(tag);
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
        .expect("stage candidate");
        match outcome {
            StagingOutcome::Staged(candidate) => *candidate,
            StagingOutcome::Blocked {
                verdict,
                deny_reasons,
                review_reasons,
            } => panic!(
                "expected Staged candidate, got Blocked({verdict:?}, deny={deny_reasons:?}, review={review_reasons:?})"
            ),
        }
    }

    fn stage_html_inert_candidate(
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
        policy: &ReleasePolicy,
        auth_req: &ReleaseAuthRequest,
        query: &CandidateQuerySpec,
        tag: &str,
        summary_text: &str,
    ) -> StagedPublicationCandidate {
        let disclosure = DisclosureClassifier::new()
            .evaluate(
                pair,
                authorizer,
                auth_req,
                query,
                &DisclosureContext::default(),
            )
            .expect("classify html candidate");
        assert_eq!(disclosure.verdict(), ReleaseVerdict::Allow);
        let bundle = build_clean_bundle(tag);
        let shell = HtmlShellSpec {
            title: format!("Synthetic Report {tag}"),
            shell_version: "ken.shell-inert/v1".to_owned(),
            static_summary: summary_text.to_owned(),
        };
        let renderer = RendererApproval {
            template_id: auth_req.template.clone(),
            output_shape: auth_req.output_shape.clone(),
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
        let target = StagingTarget::HtmlInertV1 {
            profile: HtmlCarrierProfile::V1,
            shell,
        };
        let outcome = stage_publication(&StagingRequest {
            policy,
            disclosure_decision: &disclosure,
            staged_projection: None,
            bundle: &bundle,
            renderer: &renderer,
            target: &target,
            protected_markers: BTreeSet::new(),
            limits: StagingLimits::default(),
        })
        .expect("stage html candidate");
        match outcome {
            StagingOutcome::Staged(candidate) => *candidate,
            StagingOutcome::Blocked {
                verdict,
                deny_reasons,
                review_reasons,
            } => panic!(
                "expected Staged HTML candidate, got Blocked({verdict:?}, deny={deny_reasons:?}, review={review_reasons:?})"
            ),
        }
    }

    fn build_overlap_index() -> OverlapIndex {
        OverlapIndex::from_spec(OverlapIndexSpec {
            generation: 1,
            public_domains: BTreeSet::from([PUBLIC_DOMAIN.to_owned()]),
            audiences: vec![
                AudienceRecord {
                    audience_id: "audience.public-web".to_owned(),
                    aliases: BTreeSet::new(),
                    composition_domains: BTreeSet::from([PUBLIC_DOMAIN.to_owned()]),
                    collusion_groups: BTreeSet::new(),
                    policy_namespaces: BTreeSet::from(["ns.public".to_owned()]),
                    separation: SeparationEvidence::VerifiedDisjoint {
                        attestation_id: "att.public.1".to_owned(),
                        attested_by: ISSUER_ID.to_owned(),
                    },
                },
                AudienceRecord {
                    audience_id: "audience.internal-audit".to_owned(),
                    aliases: BTreeSet::new(),
                    composition_domains: BTreeSet::from([COMP_DOMAIN_V1.to_owned()]),
                    collusion_groups: BTreeSet::new(),
                    policy_namespaces: BTreeSet::from(["ns.audit".to_owned()]),
                    separation: SeparationEvidence::VerifiedDisjoint {
                        attestation_id: "att.audit.1".to_owned(),
                        attested_by: ISSUER_ID.to_owned(),
                    },
                },
                AudienceRecord {
                    audience_id: "audience.partner-summary".to_owned(),
                    aliases: BTreeSet::from(["audience.partner-summary.v2".to_owned()]),
                    composition_domains: BTreeSet::from([
                        COMP_DOMAIN_V1.to_owned(),
                        COMP_DOMAIN_V2.to_owned(),
                    ]),
                    collusion_groups: BTreeSet::new(),
                    policy_namespaces: BTreeSet::from(["ns.partner".to_owned()]),
                    separation: SeparationEvidence::VerifiedDisjoint {
                        attestation_id: "att.partner.1".to_owned(),
                        attested_by: ISSUER_ID.to_owned(),
                    },
                },
            ],
            edges: vec![OverlapEdge::Alias {
                from_audience: "audience.partner-summary".to_owned(),
                to_audience: "audience.partner-summary.v2".to_owned(),
            }],
        })
        .expect("build overlap index")
    }

    fn build_empty_ledger() -> ProtectedHistoryLedger {
        let mut ledger = ProtectedHistoryLedger::new();
        ledger
            .insert_partition(LedgerPartition::empty(PUBLIC_DOMAIN).expect("public partition"))
            .expect("insert public partition");
        ledger
            .insert_partition(LedgerPartition::empty(COMP_DOMAIN_V1).expect("comp v1 partition"))
            .expect("insert comp v1 partition");
        ledger
            .insert_partition(LedgerPartition::empty(COMP_DOMAIN_V2).expect("comp v2 partition"))
            .expect("insert comp v2 partition");
        ledger
    }

    fn resolve_cell(
        cell_id: &str,
        cut_digest: &str,
        measure_name: &str,
        time_basis: &str,
        unit_spec: &ProtectionUnitSpec,
        min_distinct_units: u64,
        bounds: ExactContributionBounds,
        units: &[(String, i128)],
    ) -> CheckedCellContributions {
        let records = units
            .iter()
            .enumerate()
            .map(|(i, (unit, amount))| ContributionRecord {
                grain_id: format!("{cell_id}.grain.{i}"),
                mapping: UnitMapping::Resolved(BTreeMap::from([(
                    unit_spec.key_fields()[0].clone(),
                    Some(UnitKeyValue::String(unit.clone())),
                )])),
                contribution_minor_units: *amount,
                source_fanout: SourceFanout::None,
            })
            .collect();
        let outcome = resolve_cell_contributions(&CellResolutionRequest {
            cell_id: cell_id.to_owned(),
            cut_digest: cut_digest.to_owned(),
            measure_name: measure_name.to_owned(),
            time_basis: time_basis.to_owned(),
            unit_spec: unit_spec.clone(),
            min_distinct_units,
            bounds,
            preaggregation: PreaggregationMode::OneRecordPerUnit,
            limits: default_analysis_limits(),
            records,
        })
        .expect("resolve cell contributions");
        match outcome {
            UnitResolutionOutcome::Checked(checked) => *checked,
            UnitResolutionOutcome::Blocked {
                verdict, reasons, ..
            } => panic!("expected Checked cell {cell_id}, got Blocked({verdict:?}, {reasons:?})"),
        }
    }

    fn record_allowed_restricted_exposure(
        ledger: &mut ProtectedHistoryLedger,
        witness_store: &mut ProtectedWitnessStore,
        domain_id: &str,
        exposure_id: &str,
        decision: &ReleaseDecision,
        candidate: &StagedPublicationCandidate,
        artifact_name: &str,
        cells: Vec<CheckedCellContributions>,
    ) {
        let witness_id = format!("wit.{exposure_id}");
        let witness = PriorExposureWitness::new(
            &witness_id,
            exposure_id,
            PriorExposureModeling::RestrictedCells {
                cells,
                known_units: Vec::new(),
            },
        )
        .expect("build prior exposure witness");
        let partition = ledger
            .partition_mut(domain_id)
            .expect("target ledger partition must exist");
        let next_seq = partition.claimed_head_sequence() + 1;
        partition
            .append(PriorExposureRecord {
                exposure_id: exposure_id.to_owned(),
                domain_id: domain_id.to_owned(),
                sequence: next_seq,
                decision_id: decision.decision_digest().to_owned(),
                audience_id: decision.audience().to_owned(),
                policy_id: decision.policy_id().to_owned(),
                policy_revision: decision.policy_revision(),
                mode: ReleaseMode::RestrictedAggregate,
                kind: ExposureKind::RestrictedAggregate {
                    membership_witness_id: witness_id,
                },
                artifact_name: artifact_name.to_owned(),
                byte_digest: candidate.final_file_sha256().to_owned(),
                witness: WitnessAvailability::Present {
                    witness_digest: witness.witness_digest().to_owned(),
                },
                release_summary: None,
            })
            .expect("append prior exposure");
        witness_store
            .insert(witness)
            .expect("insert exposure witness");
    }

    fn established_coverage() -> ReleaseCoverageBinding {
        ReleaseCoverageBinding {
            query_access: QueryAccessState::Established,
            coverage_decision_digest: Some("1".repeat(64)),
            footprint_digest: Some("2".repeat(64)),
            operation_kind: Some("aggregate_exact_sum".to_owned()),
        }
    }

    /// Independent cohort-matrix oracle implementing RFC 12 §4 from first principles
    /// (shares zero implementation code with `U04` or `U08`).
    fn independent_cohort_matrix_allows(
        cells: &[(bool, &[(String, i128)])],
        known_units: &BTreeSet<String>,
        min_k: usize,
        min_bound: i128,
        max_bound: i128,
    ) -> bool {
        let mut all_values: BTreeMap<String, i128> = BTreeMap::new();
        let mut membership: BTreeMap<String, Vec<bool>> = BTreeMap::new();

        for (cell_idx, &(is_candidate, pairs)) in cells.iter().enumerate() {
            let mut residual_in_cell = 0usize;
            for (unit, amount) in pairs {
                if *amount < min_bound || *amount > max_bound {
                    return false;
                }
                if let Some(&prev) = all_values.get(unit) {
                    if prev != *amount {
                        return false;
                    }
                } else {
                    all_values.insert(unit.clone(), *amount);
                }
                if !known_units.contains(unit) {
                    residual_in_cell += 1;
                    let row = membership
                        .entry(unit.clone())
                        .or_insert_with(|| vec![false; cells.len()]);
                    row[cell_idx] = true;
                }
            }
            if is_candidate && residual_in_cell < min_k {
                return false;
            }
        }

        let mut classes: BTreeMap<Vec<bool>, (usize, i128)> = BTreeMap::new();
        for (unit, vec_bits) in membership {
            if !vec_bits.iter().any(|&b| b) {
                continue;
            }
            let val = all_values[&unit];
            let entry = classes.entry(vec_bits).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += val;
        }

        for (count, sum) in classes.into_values() {
            if count < min_k {
                return false;
            }
            let n = i128::try_from(count).expect("usize fits i128");
            if sum <= n * min_bound || sum >= n * max_bound {
                return false;
            }
        }
        true
    }

    /// Deterministic xorshift64* PRNG for seeded fuzz/stress tests (zero ambient entropy).
    struct SeededRng(u64);

    impl SeededRng {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn next_range(&mut self, upper: usize) -> usize {
            usize::try_from(self.next_u64() % u64::try_from(upper).expect("upper u64"))
                .expect("in range")
        }

        fn shuffle<T>(&mut self, items: &mut [T]) {
            for i in (1..items.len()).rev() {
                let j = self.next_range(i + 1);
                items.swap(i, j);
            }
        }
    }

    mod golden {
        use super::*;

        /// Oracle: RFC 12 §4 worked trace & flyingrobots/ken#113 acceptance:
        /// The third of A = 267, B = 100, and C = 150 fails with Deny in all six orderings.
        #[test]
        fn third_of_abc_fails_in_all_six_orderings() {
            let fixture = load_dc05_fixture();
            let abc = &fixture.worked_trace_abc;
            let pair = load_dc03_catalog_pair();
            let min_bound: i64 = abc.min_minor_units.parse().expect("min bound");
            let max_bound: i64 = abc.max_minor_units.parse().expect("max bound");
            let policy = build_policy(
                &pair,
                "policy.dc05.abc",
                1,
                COMP_DOMAIN_V1,
                abc.min_distinct_units,
                min_bound,
                max_bound,
            );
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let unit_spec = ProtectionUnitSpec::new(&abc.unit_domain, abc.unit_key_fields.clone())
                .expect("unit spec");
            let bounds = ExactContributionBounds::new(i128::from(min_bound), i128::from(max_bound))
                .expect("bounds");

            let all_units: Vec<(String, i128)> = abc
                .units
                .iter()
                .map(|u| (u.unit.clone(), u.contribution.parse::<i128>().expect("val")))
                .collect();

            let build_cell_for = |label: &str| -> CheckedCellContributions {
                let spec = &abc.candidates[label];
                let pairs: Vec<(String, i128)> = spec
                    .unit_indices
                    .iter()
                    .map(|&idx| all_units[idx].clone())
                    .collect();
                let cell = resolve_cell(
                    &spec.cell_id,
                    &abc.cut_digest,
                    &abc.measure_name,
                    &abc.time_basis,
                    &unit_spec,
                    abc.min_distinct_units,
                    bounds,
                    &pairs,
                );
                let expected_sum: i128 = spec.expected_sum.parse().expect("expected sum");
                assert_eq!(cell.cell_total_minor_units(), expected_sum);
                cell
            };

            assert_eq!(abc.six_orderings.len(), 6);
            assert_eq!(
                abc.expected_sequential_verdicts,
                vec!["allow", "allow", "deny"]
            );

            for (order_idx, ordering) in abc.six_orderings.iter().enumerate() {
                let mut ledger = build_empty_ledger();
                let mut witness_store = ProtectedWitnessStore::new();
                let mut observed_verdicts = Vec::new();

                for (step_idx, label) in ordering.iter().enumerate() {
                    let cell = build_cell_for(label);
                    let query = build_simple_query(&format!("dataset.abc.{label}"));
                    let auth_req = build_auth_request(
                        &pair,
                        &policy,
                        ReleaseMode::RestrictedAggregate,
                        "audience.partner-summary",
                        "purpose.partner-aggregate",
                        "dest.partner-sftp",
                        "bundle.portable/v2",
                        "template.ken-v2/v1",
                    );
                    let staged = stage_ken_candidate(
                        &pair,
                        &authorizer,
                        &policy,
                        &auth_req,
                        &query,
                        &format!("abc-{order_idx}-{label}"),
                    );
                    let history_req = HistoryQueryRequest::from_policy(
                        &policy,
                        "audience.partner-summary",
                        format!("abc-{label}.ken"),
                        HistoryWatermarkCheck::LedgerOnly,
                    );
                    let composition = RestrictedCompositionInput {
                        cut_digest: abc.cut_digest.clone(),
                        measure_name: abc.measure_name.clone(),
                        time_basis: abc.time_basis.clone(),
                        unit_spec: unit_spec.clone(),
                        candidate_cells: vec![CandidateCellComponent::from_checked(
                            format!("comp.{label}"),
                            CandidateCellRole::Baseline,
                            BranchValueBasis::FrozenContributions,
                            cell.clone(),
                        )],
                        additional_known_units: Vec::new(),
                    };

                    let outcome = evaluate_release(&ReleaseEvaluationRequest {
                        request_id: format!("req.abc.order{order_idx}.step{step_idx}.{label}"),
                        package_id: None,
                        auth_request: &auth_req,
                        authorizer: &authorizer,
                        catalog_pair: &pair,
                        candidate_queries: std::slice::from_ref(&query),
                        auxiliary_associations: &[],
                        trusted_association_labels: &BTreeMap::new(),
                        coverage: established_coverage(),
                        source_cut_digests: BTreeSet::from([abc.cut_digest.clone()]),
                        parent_artifact_digest: None,
                        scenario_digest: None,
                        overlay_digest: None,
                        branch_receipt_digest: None,
                        staged_projection: None,
                        history_index: &index,
                        history_ledger: &ledger,
                        history_request: &history_req,
                        witness_store: &witness_store,
                        staged_candidate: StagedCandidateInput::Staged(&staged),
                        restricted_composition: Some(&composition),
                        cross_policy_comparison: None,
                    })
                    .expect("evaluate ABC step");

                    let decision = outcome.decision();
                    assert_eq!(decision.version(), RELEASE_DECISION_VERSION);
                    assert_eq!(decision.phase(), DecisionPhase::FullyStagedEvaluation);
                    assert_eq!(
                        decision.delivery_authority(),
                        DeliveryAuthorityState::Uncommitted
                    );
                    assert!(decision.decision_subject_digest().is_some());

                    // Verify canonical ken.release-decision/v1 framing without self-digest.
                    let canonical_json = decision.canonical_record_json();
                    assert!(
                        canonical_json.get("decisionDigest").is_none(),
                        "canonical decision payload must exclude its own digest"
                    );
                    let recomputed = domain_digest_hex(RELEASE_DECISION_DOMAIN, &canonical_json)
                        .expect("recompute canonical decision digest");
                    assert_eq!(decision.decision_digest(), recomputed);

                    observed_verdicts.push(decision.verdict());
                    if decision.verdict() == ReleaseVerdict::Allow {
                        assert_eq!(decision.public_status(), PublicReleaseStatus::Allowed);
                        assert!(decision.residual_partition_digest().is_some());
                        record_allowed_restricted_exposure(
                            &mut ledger,
                            &mut witness_store,
                            COMP_DOMAIN_V1,
                            &format!("exp.abc.{order_idx}.{step_idx}.{label}"),
                            decision,
                            &staged,
                            &format!("abc-{label}.ken"),
                            vec![cell],
                        );
                    } else {
                        assert_eq!(
                            decision.public_status(),
                            PublicReleaseStatus::Blocked {
                                code: RELEASE_BLOCKED_CODE
                            }
                        );
                        assert!(
                            decision.deny_reasons().iter().any(|r| matches!(
                                r,
                                DecisionReason::ResidualClassBelowMinimum {
                                    observed_units: 1,
                                    min_required_units: 5,
                                    ..
                                }
                            )),
                            "ordering {ordering:?} step {step_idx} ({label}) must deny singleton class: {:?}",
                            decision.deny_reasons()
                        );
                    }
                }

                assert_eq!(
                    observed_verdicts,
                    vec![
                        ReleaseVerdict::Allow,
                        ReleaseVerdict::Allow,
                        ReleaseVerdict::Deny
                    ],
                    "ordering {ordering:?} must Allow first two and Deny third"
                );
            }
        }

        /// Oracle: RFC 12 §4 & flyingrobots/ken#113 acceptance:
        /// A single carrier (both .ken and HTML) containing A, B, and C fails immediately with Deny.
        #[test]
        fn single_carrier_containing_all_three_fails_immediately() {
            let fixture = load_dc05_fixture();
            let abc = &fixture.worked_trace_abc;
            let pair = load_dc03_catalog_pair();
            let min_bound: i64 = abc.min_minor_units.parse().expect("min");
            let max_bound: i64 = abc.max_minor_units.parse().expect("max");
            let policy = build_policy(
                &pair,
                "policy.dc05.combined",
                1,
                COMP_DOMAIN_V1,
                abc.min_distinct_units,
                min_bound,
                max_bound,
            );
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let ledger = build_empty_ledger();
            let witness_store = ProtectedWitnessStore::new();
            let unit_spec = ProtectionUnitSpec::new(&abc.unit_domain, abc.unit_key_fields.clone())
                .expect("unit spec");
            let bounds = ExactContributionBounds::new(i128::from(min_bound), i128::from(max_bound))
                .expect("bounds");
            let all_units: Vec<(String, i128)> = abc
                .units
                .iter()
                .map(|u| (u.unit.clone(), u.contribution.parse::<i128>().expect("val")))
                .collect();

            let mut candidate_cells = Vec::new();
            for (label, role) in [
                ("A", CandidateCellRole::Baseline),
                ("B", CandidateCellRole::ComparisonLeft),
                ("C", CandidateCellRole::ComparisonRight),
            ] {
                let spec = &abc.candidates[label];
                let pairs: Vec<(String, i128)> = spec
                    .unit_indices
                    .iter()
                    .map(|&idx| all_units[idx].clone())
                    .collect();
                let cell = resolve_cell(
                    &spec.cell_id,
                    &abc.cut_digest,
                    &abc.measure_name,
                    &abc.time_basis,
                    &unit_spec,
                    abc.min_distinct_units,
                    bounds,
                    &pairs,
                );
                candidate_cells.push(CandidateCellComponent::from_checked(
                    format!("combined.{label}"),
                    role,
                    BranchValueBasis::FrozenContributions,
                    cell,
                ));
            }

            let query = build_simple_query("dataset.abc.combined");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "html.inert/v1",
                "template.html-inert/v1",
            );
            let staged_html = stage_html_inert_candidate(
                &pair,
                &authorizer,
                &policy,
                &auth_req,
                &query,
                "abc-combined-html",
                "Combined A=267, B=100, C=150 synthetic report",
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "combined-abc.html",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let composition = RestrictedCompositionInput {
                cut_digest: abc.cut_digest.clone(),
                measure_name: abc.measure_name.clone(),
                time_basis: abc.time_basis.clone(),
                unit_spec,
                candidate_cells,
                additional_known_units: Vec::new(),
            };

            let outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.dc05.combined.html".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([abc.cut_digest.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged_html),
                restricted_composition: Some(&composition),
                cross_policy_comparison: None,
            })
            .expect("evaluate combined HTML carrier");

            assert_eq!(abc.expected_combined_verdict, "deny");
            assert_eq!(outcome.verdict(), ReleaseVerdict::Deny);
            assert_eq!(
                outcome.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
            assert!(outcome.decision().deny_reasons().iter().any(|r| matches!(
                r,
                DecisionReason::ResidualClassBelowMinimum {
                    observed_units: 1,
                    min_required_units: 5,
                    ..
                }
            )));
        }

        /// Oracle: flyingrobots/ken#113 Scope — private `ken.release-decision/v1` evaluation
        /// works cleanly across `PublicMaterial`, `FullDisclosure`, and `RestrictedAggregate` modes
        /// and produces deterministic canonical framing without resulting ledger heads.
        #[test]
        fn public_full_and_restricted_modes_emit_canonical_private_decisions() {
            let fixture = load_dc05_fixture();
            let vec_cfg = &fixture.private_decision_vector;
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(
                &pair,
                &vec_cfg.policy_id,
                vec_cfg.policy_revision,
                COMP_DOMAIN_V1,
                5,
                0,
                50,
            );
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let ledger = build_empty_ledger();
            let witness_store = ProtectedWitnessStore::new();

            let modes = [
                (
                    ReleaseMode::PublicMaterial,
                    "audience.public-web",
                    "purpose.public-report",
                    "dest.public-cdn",
                    None,
                ),
                (
                    ReleaseMode::FullDisclosure,
                    "audience.internal-audit",
                    "purpose.internal-audit",
                    "dest.audit-vault",
                    None,
                ),
                (
                    ReleaseMode::RestrictedAggregate,
                    vec_cfg.audience.as_str(),
                    vec_cfg.purpose.as_str(),
                    vec_cfg.destination.as_str(),
                    Some(true),
                ),
            ];

            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 50).expect("bounds");
            let restricted_cell = resolve_cell(
                "cell.vec.base",
                &"a".repeat(64),
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                5,
                bounds,
                &(1..=6)
                    .map(|i| (format!("emp.vec-{i:02}"), 20))
                    .collect::<Vec<_>>(),
            );

            for (mode, audience, purpose, destination, needs_restricted) in modes {
                let query = build_simple_query("dataset.vec.mode");
                let mut auth_req = build_auth_request(
                    &pair,
                    &policy,
                    mode,
                    audience,
                    purpose,
                    destination,
                    "bundle.portable/v2",
                    "template.ken-v2/v1",
                );
                auth_req.principal.clone_from(&vec_cfg.principal);
                auth_req.evaluated_at_epoch_secs = vec_cfg.evaluated_at_epoch_secs;
                let staged = stage_ken_candidate(
                    &pair,
                    &authorizer,
                    &policy,
                    &auth_req,
                    &query,
                    "mode-check",
                );
                let history_req = HistoryQueryRequest::from_policy(
                    &policy,
                    audience,
                    "mode-check.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                );
                let composition = needs_restricted.map(|_| RestrictedCompositionInput {
                    cut_digest: "a".repeat(64),
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        restricted_cell.clone(),
                    )],
                    additional_known_units: Vec::new(),
                });

                let outcome = evaluate_release(&ReleaseEvaluationRequest {
                    request_id: vec_cfg.request_id.clone(),
                    package_id: None,
                    auth_request: &auth_req,
                    authorizer: &authorizer,
                    catalog_pair: &pair,
                    candidate_queries: std::slice::from_ref(&query),
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: established_coverage(),
                    source_cut_digests: BTreeSet::from(["a".repeat(64)]),
                    parent_artifact_digest: None,
                    scenario_digest: None,
                    overlay_digest: None,
                    branch_receipt_digest: None,
                    staged_projection: None,
                    history_index: &index,
                    history_ledger: &ledger,
                    history_request: &history_req,
                    witness_store: &witness_store,
                    staged_candidate: StagedCandidateInput::Staged(&staged),
                    restricted_composition: composition.as_ref(),
                    cross_policy_comparison: None,
                })
                .expect("evaluate release mode");

                let dec = outcome.decision();
                assert_eq!(dec.verdict(), ReleaseVerdict::Allow);
                assert_eq!(dec.version(), vec_cfg.decision_version);
                assert_eq!(dec.rule_version(), vec_cfg.rule_version);
                assert_eq!(dec.rule_version(), DISCLOSURE_RULE_VERSION);
                assert_eq!(dec.release_mode(), mode);
                assert_eq!(
                    dec.delivery_authority(),
                    DeliveryAuthorityState::Uncommitted
                );
                assert!(dec.verify_staged_bytes_match(staged.staged_bytes()));

                let heads = dec
                    .ordered_domain_heads_read()
                    .expect("ordered domain heads must be bound");
                assert_ne!(heads, []);
                assert!(
                    heads.windows(2).all(|w| w[0].domain_id < w[1].domain_id),
                    "domain heads must be strictly sorted by domain_id"
                );
                let audit = dec.to_audit_json();
                assert!(audit.get("resultingLedgerHead").is_none());
                assert_eq!(audit["decisionDigest"], dec.decision_digest());
            }
        }
    }

    mod boundary {
        use super::*;

        /// Oracle: RFC 12 opening example & §4 + flyingrobots/ken#113 boundary:
        /// 100-employee payroll ($12,450,000) vs 99-employee rehearsal ($12,265,000)
        /// fails with Deny both sequentially and when combined in one branch/comparison carrier,
        /// AND even when exported under a fresh file name, new policy revision, or new destination.
        #[test]
        fn one_person_payroll_subtraction_fails_sequential_combined_and_fresh_domain_export() {
            let fixture = load_dc05_fixture();
            let pay = &fixture.payroll_subtraction;
            let pair = load_dc03_catalog_pair();
            let min_bound: i64 = pay.min_minor_units.parse().expect("min");
            let max_bound: i64 = pay.max_minor_units.parse().expect("max");
            let policy_v1 = build_policy(
                &pair,
                "policy.payroll",
                1,
                COMP_DOMAIN_V1,
                pay.min_distinct_units,
                min_bound,
                max_bound,
            );
            let policy_v2 = build_policy(
                &pair,
                "policy.payroll",
                2,
                COMP_DOMAIN_V2,
                pay.min_distinct_units,
                min_bound,
                max_bound,
            );
            let authorizer = build_authorizer(vec![policy_v1.clone(), policy_v2.clone()]);
            let index = build_overlap_index();
            let unit_spec = ProtectionUnitSpec::new(&pay.unit_domain, pay.unit_key_fields.clone())
                .expect("unit spec");
            let bounds = ExactContributionBounds::new(i128::from(min_bound), i128::from(max_bound))
                .expect("bounds");

            let base_amt: i128 = pay.remaining_base_cents.parse().expect("base");
            let rem_count: usize = pay.remaining_remainder_cents.parse().expect("rem");
            let removed_amt: i128 = pay.removed_employee_cents.parse().expect("removed");

            let mut all_100: Vec<(String, i128)> = (0..(pay.employee_count - 1))
                .map(|i| {
                    let bump = i128::from(i < rem_count);
                    (format!("emp.pay-{i:03}"), base_amt + bump)
                })
                .collect();
            let remaining_99 = all_100.clone();
            all_100.push(("emp.pay-removed".to_owned(), removed_amt));

            let baseline_cell = resolve_cell(
                "cell.payroll.all100",
                &pay.cut_digest,
                &pay.measure_name,
                &pay.time_basis,
                &unit_spec,
                pay.min_distinct_units,
                bounds,
                &all_100,
            );
            let rehearsal_cell = resolve_cell(
                "cell.payroll.minus1",
                &pay.cut_digest,
                &pay.measure_name,
                &pay.time_basis,
                &unit_spec,
                pay.min_distinct_units,
                bounds,
                &remaining_99,
            );

            assert_eq!(
                baseline_cell.cell_total_minor_units(),
                pay.baseline_total_cents.parse::<i128>().unwrap()
            );
            assert_eq!(
                rehearsal_cell.cell_total_minor_units(),
                pay.rehearsal_total_cents.parse::<i128>().unwrap()
            );
            assert_eq!(
                baseline_cell.cell_total_minor_units() - rehearsal_cell.cell_total_minor_units(),
                removed_amt
            );

            // (a) Sequential release: baseline under v1 -> Allow, then counterfactual branch
            // under a NEW policy revision (v2), NEW composition domain (COMP_DOMAIN_V2),
            // NEW destination, and NEW filename -> MUST STILL DENY (never starts a fresh history!).
            let mut ledger = build_empty_ledger();
            let mut witness_store = ProtectedWitnessStore::new();
            let query = build_simple_query("dataset.payroll.base");
            let auth_v1 = build_auth_request(
                &pair,
                &policy_v1,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged_base = stage_ken_candidate(
                &pair,
                &authorizer,
                &policy_v1,
                &auth_v1,
                &query,
                "payroll-base",
            );
            let base_outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.payroll.base".to_owned(),
                package_id: None,
                auth_request: &auth_v1,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([pay.cut_digest.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &HistoryQueryRequest::from_policy(
                    &policy_v1,
                    "audience.partner-summary",
                    "payroll-q1.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                ),
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged_base),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: pay.cut_digest.clone(),
                    measure_name: pay.measure_name.clone(),
                    time_basis: pay.time_basis.clone(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "payroll.baseline",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        baseline_cell.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate payroll baseline");
            assert_eq!(pay.expected_baseline_verdict, "allow");
            assert_eq!(base_outcome.verdict(), ReleaseVerdict::Allow);

            record_allowed_restricted_exposure(
                &mut ledger,
                &mut witness_store,
                COMP_DOMAIN_V1,
                "exp.payroll.base",
                base_outcome.decision(),
                &staged_base,
                "payroll-q1.ken",
                vec![baseline_cell.clone()],
            );

            // Export branch under policy v2 + COMP_DOMAIN_V2 + alternate destination + renamed file.
            let branch_query = build_simple_query("dataset.payroll.branch");
            let auth_v2 = build_auth_request(
                &pair,
                &policy_v2,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-portal",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged_branch = stage_ken_candidate(
                &pair,
                &authorizer,
                &policy_v2,
                &auth_v2,
                &branch_query,
                "payroll-branch-fresh-name",
            );
            let branch_outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.payroll.branch".to_owned(),
                package_id: None,
                auth_request: &auth_v2,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&branch_query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([pay.cut_digest.clone()]),
                parent_artifact_digest: Some(staged_base.inventory().artifact_digest().to_owned()),
                scenario_digest: Some("d".repeat(64)),
                overlay_digest: Some("e".repeat(64)),
                branch_receipt_digest: Some("f".repeat(64)),
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &HistoryQueryRequest::from_policy(
                    &policy_v2,
                    "audience.partner-summary",
                    "completely-new-branch-file.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                ),
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged_branch),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: pay.cut_digest.clone(),
                    measure_name: pay.measure_name.clone(),
                    time_basis: pay.time_basis.clone(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "payroll.overlay",
                        CandidateCellRole::CounterfactualOverlay,
                        BranchValueBasis::FrozenContributions,
                        rehearsal_cell.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate payroll branch");
            assert_eq!(pay.expected_branch_verdict, "deny");
            assert_eq!(branch_outcome.verdict(), ReleaseVerdict::Deny);
            assert!(branch_outcome.decision().deny_reasons().iter().any(|r| {
                matches!(
                    r,
                    DecisionReason::ResidualClassBelowMinimum {
                        observed_units: 1,
                        min_required_units: 5,
                        ..
                    }
                )
            }));

            // (b) Combined single release containing baseline + counterfactual overlay + 1-person delta.
            let empty_ledger = build_empty_ledger();
            let empty_store = ProtectedWitnessStore::new();
            let delta_resolution = resolve_cell_contributions(&CellResolutionRequest {
                cell_id: "cell.payroll.delta1".to_owned(),
                cut_digest: pay.cut_digest.clone(),
                measure_name: pay.measure_name.clone(),
                time_basis: pay.time_basis.clone(),
                unit_spec: unit_spec.clone(),
                min_distinct_units: pay.min_distinct_units,
                bounds,
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: default_analysis_limits(),
                records: vec![ContributionRecord {
                    grain_id: "delta.g0".to_owned(),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        "employee_id".to_owned(),
                        Some(UnitKeyValue::String("emp.pay-removed".to_owned())),
                    )])),
                    contribution_minor_units: removed_amt,
                    source_fanout: SourceFanout::None,
                }],
            })
            .expect("resolve 1-unit independent delta");
            let combined_outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.payroll.combined".to_owned(),
                package_id: None,
                auth_request: &auth_v1,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([pay.cut_digest.clone()]),
                parent_artifact_digest: None,
                scenario_digest: Some("d".repeat(64)),
                overlay_digest: Some("e".repeat(64)),
                branch_receipt_digest: Some("f".repeat(64)),
                staged_projection: None,
                history_index: &index,
                history_ledger: &empty_ledger,
                history_request: &HistoryQueryRequest::from_policy(
                    &policy_v1,
                    "audience.partner-summary",
                    "payroll-comparison.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                ),
                witness_store: &empty_store,
                staged_candidate: StagedCandidateInput::Staged(&staged_base),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: pay.cut_digest.clone(),
                    measure_name: pay.measure_name.clone(),
                    time_basis: pay.time_basis.clone(),
                    unit_spec,
                    candidate_cells: vec![
                        CandidateCellComponent::from_checked(
                            "payroll.baseline",
                            CandidateCellRole::Baseline,
                            BranchValueBasis::FrozenContributions,
                            baseline_cell,
                        ),
                        CandidateCellComponent::from_checked(
                            "payroll.overlay",
                            CandidateCellRole::CounterfactualOverlay,
                            BranchValueBasis::FrozenContributions,
                            rehearsal_cell,
                        ),
                        CandidateCellComponent::from_resolution_outcome(
                            "payroll.delta",
                            "cell.payroll.delta1",
                            CandidateCellRole::IndependentDelta,
                            BranchValueBasis::FrozenContributions,
                            delta_resolution,
                        ),
                    ],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate combined payroll branch");
            assert_eq!(pay.expected_combined_verdict, "deny");
            assert_eq!(combined_outcome.verdict(), ReleaseVerdict::Deny);
            assert!(
                combined_outcome
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::ResidualClassBelowMinimum { .. }))
            );
            assert!(
                combined_outcome
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(
                        r,
                        DecisionReason::CandidateCellResolutionBlocked {
                            verdict: ReleaseVerdict::Deny,
                            ..
                        }
                    ))
            );
        }

        /// Oracle: RFC 12 §4 & flyingrobots/ken#113 boundary + edge:
        /// A restored earlier winner with a changed value basis (even with full cohort membership >= k
        /// and strictly interior totals) requires Review, both when explicitly tagged AND when a
        /// cohort's contribution changes silently across branches.
        #[test]
        fn restored_winner_and_changed_cohort_value_basis_require_review() {
            let fixture = load_dc05_fixture();
            let rw = &fixture.restored_winner_value_basis;
            let pair = load_dc03_catalog_pair();
            let min_bound: i64 = rw.min_minor_units.parse().expect("min");
            let max_bound: i64 = rw.max_minor_units.parse().expect("max");
            let policy = build_policy(
                &pair,
                "policy.rw",
                1,
                COMP_DOMAIN_V1,
                rw.min_distinct_units,
                min_bound,
                max_bound,
            );
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let ledger = build_empty_ledger();
            let witness_store = ProtectedWitnessStore::new();
            let unit_spec = ProtectionUnitSpec::new(&rw.unit_domain, rw.unit_key_fields.clone())
                .expect("unit spec");
            let bounds = ExactContributionBounds::new(i128::from(min_bound), i128::from(max_bound))
                .expect("bounds");

            let baseline_pairs: Vec<(String, i128)> = rw
                .baseline_units
                .iter()
                .map(|u| (u.unit.clone(), u.contribution.parse().unwrap()))
                .collect();
            let restored_pairs: Vec<(String, i128)> = rw
                .restored_winner_units
                .iter()
                .map(|u| (u.unit.clone(), u.contribution.parse().unwrap()))
                .collect();

            let baseline_cell = resolve_cell(
                "cell.rw.baseline",
                &rw.cut_digest,
                &rw.measure_name,
                &rw.time_basis,
                &unit_spec,
                rw.min_distinct_units,
                bounds,
                &baseline_pairs,
            );
            let restored_cell = resolve_cell(
                "cell.rw.restored",
                &rw.cut_digest,
                &rw.measure_name,
                &rw.time_basis,
                &unit_spec,
                rw.min_distinct_units,
                bounds,
                &restored_pairs,
            );

            let query = build_simple_query("dataset.rw");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged = stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "rw");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "rw-branch.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // (1) Explicitly tagged RestoredEarlierWinner with changed value basis -> Review.
            let outcome_tagged = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.rw.tagged".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([rw.cut_digest.clone()]),
                parent_artifact_digest: Some("1".repeat(64)),
                scenario_digest: Some("2".repeat(64)),
                overlay_digest: Some("3".repeat(64)),
                branch_receipt_digest: Some("4".repeat(64)),
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: rw.cut_digest.clone(),
                    measure_name: rw.measure_name.clone(),
                    time_basis: rw.time_basis.clone(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![
                        CandidateCellComponent::from_checked(
                            "rw.baseline",
                            CandidateCellRole::Baseline,
                            BranchValueBasis::FrozenContributions,
                            baseline_cell.clone(),
                        ),
                        CandidateCellComponent::from_checked(
                            "rw.overlay",
                            CandidateCellRole::CounterfactualOverlay,
                            BranchValueBasis::RestoredEarlierWinner {
                                scenario_id: "scen.restore-prev-winner".to_owned(),
                                detail: "retracted (run-a,2)=25 restoring (run-a,1)=15".to_owned(),
                            },
                            restored_cell.clone(),
                        ),
                    ],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate tagged restored winner");
            assert_eq!(rw.expected_verdict, "review");
            assert_eq!(outcome_tagged.verdict(), ReleaseVerdict::Review);
            assert!(
                outcome_tagged
                    .decision()
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::RestoredWinnerChangedValueBasis { .. }))
            );
            assert!(
                outcome_tagged
                    .decision()
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(
                        r,
                        DecisionReason::ResidualInconsistentUnitContribution { .. }
                    ))
            );
            assert_eq!(outcome_tagged.decision().deny_reasons(), []);

            // (2) Even if untagged (claimed FrozenContributions), changing one cohort's value basis
            // across branches is still caught by exact per-unit value-basis checks -> Review.
            let outcome_untagged = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.rw.untagged".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([rw.cut_digest.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: rw.cut_digest.clone(),
                    measure_name: rw.measure_name.clone(),
                    time_basis: rw.time_basis.clone(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![
                        CandidateCellComponent::from_checked(
                            "rw.baseline",
                            CandidateCellRole::Baseline,
                            BranchValueBasis::FrozenContributions,
                            baseline_cell.clone(),
                        ),
                        CandidateCellComponent::from_checked(
                            "rw.overlay",
                            CandidateCellRole::CounterfactualOverlay,
                            BranchValueBasis::FrozenContributions,
                            restored_cell,
                        ),
                    ],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate untagged changed cohort value basis");
            assert_eq!(outcome_untagged.verdict(), ReleaseVerdict::Review);
            assert!(
                outcome_untagged
                    .decision()
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(
                        r,
                        DecisionReason::ResidualInconsistentUnitContribution { .. }
                    ))
            );

            // (3) Cross-cut comparison without equivalence proof -> Review;
            // with verified equivalence proof and identical contributions -> Allow.
            let other_cut = "d".repeat(64);
            let other_cut_cell = resolve_cell(
                "cell.rw.other_cut",
                &other_cut,
                &rw.measure_name,
                &rw.time_basis,
                &unit_spec,
                rw.min_distinct_units,
                bounds,
                &baseline_pairs,
            );
            let cross_cut_unproven = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.rw.crosscut.unproven".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([rw.cut_digest.clone(), other_cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: rw.cut_digest.clone(),
                    measure_name: rw.measure_name.clone(),
                    time_basis: rw.time_basis.clone(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![
                        CandidateCellComponent::from_checked(
                            "cc.left",
                            CandidateCellRole::ComparisonLeft,
                            BranchValueBasis::FrozenContributions,
                            baseline_cell.clone(),
                        ),
                        CandidateCellComponent::from_checked(
                            "cc.right",
                            CandidateCellRole::ComparisonRight,
                            BranchValueBasis::CrossCutComparison {
                                source_cut_digest: other_cut.clone(),
                                equivalence_proof: None,
                            },
                            other_cut_cell.clone(),
                        ),
                    ],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate unproven cross-cut comparison");
            assert_eq!(cross_cut_unproven.verdict(), ReleaseVerdict::Review);
            assert!(
                cross_cut_unproven
                    .decision()
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::CrossCutComparisonRequiresReview { .. }))
            );

            let cross_cut_proven = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.rw.crosscut.proven".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([rw.cut_digest.clone(), other_cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: rw.cut_digest.clone(),
                    measure_name: rw.measure_name.clone(),
                    time_basis: rw.time_basis.clone(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![
                        CandidateCellComponent::from_checked(
                            "cc.left",
                            CandidateCellRole::ComparisonLeft,
                            BranchValueBasis::FrozenContributions,
                            baseline_cell,
                        ),
                        CandidateCellComponent::from_checked(
                            "cc.right",
                            CandidateCellRole::ComparisonRight,
                            BranchValueBasis::CrossCutComparison {
                                source_cut_digest: other_cut.clone(),
                                equivalence_proof: Some(CrossCutEquivalenceProof {
                                    proof_id: "proof.cut-eq.1".to_owned(),
                                    attested_by: ISSUER_ID.to_owned(),
                                    canonical_cut_digest: rw.cut_digest.clone(),
                                    equivalent_cut_digest: other_cut,
                                    measure_name: rw.measure_name.clone(),
                                    time_basis: rw.time_basis.clone(),
                                    unit_spec,
                                }),
                            },
                            other_cut_cell,
                        ),
                    ],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate proven cross-cut comparison");
            assert_eq!(cross_cut_proven.verdict(), ReleaseVerdict::Allow);
        }

        /// Oracle: flyingrobots/ken#113 boundary + RFC 12 §5:
        /// Altering a single staged byte changes the decision subject digest and decision digest;
        /// verified byte matching rejects any 1-bit mutation; early refusals never fabricate a subject digest.
        #[test]
        fn altering_staged_byte_changes_decision_subject_and_early_refusal_omits_subject() {
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.bytes", 1, COMP_DOMAIN_V1, 5, 0, 50);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let ledger = build_empty_ledger();
            let witness_store = ProtectedWitnessStore::new();
            let query = build_simple_query("dataset.bytes");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::PublicMaterial,
                "audience.public-web",
                "purpose.public-report",
                "dest.public-cdn",
                "html.inert/v1",
                "template.html-inert/v1",
            );

            let staged_a = stage_html_inert_candidate(
                &pair,
                &authorizer,
                &policy,
                &auth_req,
                &query,
                "bytes-subject",
                "Summary version A",
            );
            let staged_b = stage_html_inert_candidate(
                &pair,
                &authorizer,
                &policy,
                &auth_req,
                &query,
                "bytes-subject",
                "Summary version B",
            );
            assert_eq!(staged_a.staged_bytes().len(), staged_b.staged_bytes().len());
            assert_ne!(staged_a.staged_bytes(), staged_b.staged_bytes());

            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.public-web",
                "report-a.html",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let eval_for = |staged: &StagedPublicationCandidate, hreq: &HistoryQueryRequest| {
                evaluate_release(&ReleaseEvaluationRequest {
                    request_id: "req.bytes.1".to_owned(),
                    package_id: None,
                    auth_request: &auth_req,
                    authorizer: &authorizer,
                    catalog_pair: &pair,
                    candidate_queries: std::slice::from_ref(&query),
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: established_coverage(),
                    source_cut_digests: BTreeSet::from(["1".repeat(64)]),
                    parent_artifact_digest: None,
                    scenario_digest: None,
                    overlay_digest: None,
                    branch_receipt_digest: None,
                    staged_projection: None,
                    history_index: &index,
                    history_ledger: &ledger,
                    history_request: hreq,
                    witness_store: &witness_store,
                    staged_candidate: StagedCandidateInput::Staged(staged),
                    restricted_composition: None,
                    cross_policy_comparison: None,
                })
                .expect("evaluate staged bytes")
            };

            let dec_a = eval_for(&staged_a, &history_req);
            let dec_b = eval_for(&staged_b, &history_req);
            assert_eq!(dec_a.verdict(), ReleaseVerdict::Allow);
            assert_eq!(dec_b.verdict(), ReleaseVerdict::Allow);
            assert_ne!(
                dec_a.decision().decision_subject_digest(),
                dec_b.decision().decision_subject_digest(),
                "altering a staged byte MUST change decision_subject_digest"
            );
            assert_ne!(
                dec_a.decision().decision_digest(),
                dec_b.decision().decision_digest(),
                "altering a staged byte MUST change decision_digest"
            );
            assert_ne!(
                dec_a.decision().staged_subject().unwrap().final_byte_digest,
                dec_b.decision().staged_subject().unwrap().final_byte_digest
            );

            // Flip 1 bit in a clone of staged_a bytes -> verify_staged_bytes_match MUST fail.
            let mut mutated = staged_a.staged_bytes().to_vec();
            mutated[0] ^= 0x01;
            assert!(
                dec_a
                    .decision()
                    .verify_staged_bytes_match(staged_a.staged_bytes())
            );
            assert!(!dec_a.decision().verify_staged_bytes_match(&mutated));

            // File rename invariance (Risks: "Review any release whose decision changes after a file rename").
            let renamed_history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.public-web",
                "completely-renamed-report.html",
                HistoryWatermarkCheck::LedgerOnly,
            );
            let dec_a_renamed = eval_for(&staged_a, &renamed_history_req);
            assert_eq!(dec_a.verdict(), dec_a_renamed.verdict());
            assert_eq!(
                dec_a.decision().decision_subject_digest(),
                dec_a_renamed.decision().decision_subject_digest()
            );
            assert_eq!(
                dec_a.decision().decision_digest(),
                dec_a_renamed.decision().decision_digest()
            );

            // Early refusal (staging never completed) -> phase != FullyStagedEvaluation,
            // zero fabricated subject digest, zero staged_subject.
            let early = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.early.refusal".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from(["1".repeat(64)]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::NotReached,
                restricted_composition: None,
                cross_policy_comparison: None,
            })
            .expect("evaluate early refusal");
            assert_ne!(early.verdict(), ReleaseVerdict::Allow);
            assert_eq!(early.decision().phase(), DecisionPhase::PrivateStaging);
            assert!(early.decision().decision_subject_digest().is_none());
            assert!(early.decision().staged_subject().is_none());
            assert_eq!(
                early.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
        }

        /// Oracle: RFC 12 §2, §4 + flyingrobots/ken#113 Contracts touched:
        /// Cross-policy comparison permission never grants release permission,
        /// prior `FullDisclosure` known units are removed from residual classes, and
        /// unauthorized cross-release linkage rechecked against history denies publication.
        #[test]
        fn cross_policy_comparison_and_prior_full_disclosure_and_linkage_recheck_block() {
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.cross", 1, COMP_DOMAIN_V1, 5, 0, 50);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let mut ledger = build_empty_ledger();
            let mut witness_store = ProtectedWitnessStore::new();
            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 50).expect("bounds");
            let cut = "e".repeat(64);
            let cell_6 = resolve_cell(
                "cell.six",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                5,
                bounds,
                &(1..=6)
                    .map(|i| (format!("emp.x-{i:02}"), 20))
                    .collect::<Vec<_>>(),
            );

            let query = build_simple_query("dataset.cross");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "cross");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "cross.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // (1) Cross-policy comparison against a different policy NEVER grants release permission -> Deny.
            let cross_pol = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cross.policy".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.six",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_6.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: Some(&CrossPolicyComparisonContext {
                    compared_policy_id: "policy.other.external".to_owned(),
                    compared_policy_revision: 1,
                    comparison_permission_id: "cmp-perm.allow-compare-only".to_owned(),
                }),
            })
            .expect("evaluate cross-policy comparison");
            assert_eq!(cross_pol.verdict(), ReleaseVerdict::Deny);
            assert!(
                cross_pol.decision().deny_reasons().iter().any(|r| matches!(
                    r,
                    DecisionReason::CrossPolicyComparisonNotAuthorized { .. }
                ))
            );

            // (2) Prior FullDisclosure in history exposing 2 of the 6 units drops residual units to 4 < 5 -> Deny.
            let known_witness = PriorExposureWitness::new(
                "wit.full.1",
                "exp.full.1",
                PriorExposureModeling::DisclosedKnownUnits {
                    known_units: vec![
                        KnownUnitDisclosure::with_value(
                            ProtectedUnitKey::new(
                                "domain.employee.synthetic",
                                vec![UnitKeyValue::String("emp.x-01".to_owned())],
                            )
                            .unwrap(),
                            20,
                        ),
                        KnownUnitDisclosure::with_value(
                            ProtectedUnitKey::new(
                                "domain.employee.synthetic",
                                vec![UnitKeyValue::String("emp.x-02".to_owned())],
                            )
                            .unwrap(),
                            20,
                        ),
                    ],
                    auxiliary_cells: Vec::new(),
                },
            )
            .expect("build known-unit witness");
            ledger
                .partition_mut(COMP_DOMAIN_V1)
                .unwrap()
                .append(PriorExposureRecord {
                    exposure_id: "exp.full.1".to_owned(),
                    domain_id: COMP_DOMAIN_V1.to_owned(),
                    sequence: 1,
                    decision_id: "dec.full.1".to_owned(),
                    audience_id: "audience.partner-summary".to_owned(),
                    policy_id: "policy.cross".to_owned(),
                    policy_revision: 1,
                    mode: ReleaseMode::FullDisclosure,
                    kind: ExposureKind::FullDisclosure,
                    artifact_name: "prior-full.ken".to_owned(),
                    byte_digest: "9".repeat(64),
                    witness: WitnessAvailability::Present {
                        witness_digest: known_witness.witness_digest().to_owned(),
                    },
                    release_summary: None,
                })
                .expect("append prior full disclosure");
            witness_store
                .insert(known_witness)
                .expect("insert known-unit witness");

            let after_full = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.after.full".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec,
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.six",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_6,
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate restricted after prior full disclosure");
            assert_eq!(after_full.verdict(), ReleaseVerdict::Deny);
            assert!(
                after_full
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(
                        r,
                        DecisionReason::ResidualClassUndersizedCell {
                            residual_unit_count: 4,
                            min_required_units: 5,
                            ..
                        }
                    ))
            );

            // (3) Unauthorized cross-release auxiliary linkage rechecked against prior history -> Deny.
            ledger
                .partition_mut(PUBLIC_DOMAIN)
                .unwrap()
                .append(PriorExposureRecord {
                    exposure_id: "exp.pub.roster".to_owned(),
                    domain_id: PUBLIC_DOMAIN.to_owned(),
                    sequence: 1,
                    decision_id: "dec.pub.roster".to_owned(),
                    audience_id: "audience.public-web".to_owned(),
                    policy_id: "policy.cross".to_owned(),
                    policy_revision: 1,
                    mode: ReleaseMode::PublicMaterial,
                    kind: ExposureKind::PublicDisclosure,
                    artifact_name: "prior-roster.ken".to_owned(),
                    byte_digest: "8".repeat(64),
                    witness: WitnessAvailability::NotRequired,
                    release_summary: Some(ken_bundle::publisher::PriorReleaseSummary {
                        release_id: "rel.prior.roster".to_owned(),
                        dataset_id: "ExternalRoster".to_owned(),
                        exposed_fields: BTreeSet::new(),
                        exposed_quasi_fields: BTreeSet::new(),
                        exposed_domains: BTreeSet::from(["domain.external_roster".to_owned()]),
                        stable_references: BTreeSet::new(),
                    }),
                })
                .expect("append prior public exposure with release summary");
            let aux = AuxiliaryAssociation {
                association_id: "aux.clinic.link".to_owned(),
                left_domains: BTreeSet::new(),
                right_domains: BTreeSet::from(["domain.external_roster".to_owned()]),
                left_fields: BTreeSet::from([ken_bundle::publisher::SourceFieldRef::new(
                    "ClinicRoster",
                    "display_name",
                )]),
                right_fields: BTreeSet::new(),
                roles: BTreeSet::from([ken_catalog::EvidenceRole::Direct]),
                policy_relationship_label: Some("ungranted_aux_link".to_owned()),
            };
            let pub_auth = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::PublicMaterial,
                "audience.public-web",
                "purpose.public-report",
                "dest.public-cdn",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged_pub =
                stage_ken_candidate(&pair, &authorizer, &policy, &pub_auth, &query, "pub-aux");
            let aux_outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.aux.linkage".to_owned(),
                package_id: None,
                auth_request: &pub_auth,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: std::slice::from_ref(&aux),
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &HistoryQueryRequest::from_policy(
                    &policy,
                    "audience.public-web",
                    "pub-aux.ken",
                    HistoryWatermarkCheck::LedgerOnly,
                ),
                witness_store: &witness_store,
                staged_candidate: StagedCandidateInput::Staged(&staged_pub),
                restricted_composition: None,
                cross_policy_comparison: None,
            })
            .expect("evaluate unauthorized auxiliary linkage");
            assert_eq!(aux_outcome.verdict(), ReleaseVerdict::Deny);
            assert!(
                aux_outcome
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::Disclosure(_)))
            );
        }

        /// Oracle: RFC 12 §2 & §5 — Missing or tampered exposure witnesses require Review;
        /// missing history, staging blocks, non-established coverage, and spoofed history domains
        /// fail closed without fabricating a subject digest; Deny always prevails over Review.
        #[test]
        fn witnesses_coverage_history_blocks_and_deny_precedence_fail_closed() {
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.failclosed", 1, COMP_DOMAIN_V1, 5, 0, 50);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 50).expect("bounds");
            let cut = "4".repeat(64);
            let base_units: Vec<(String, i128)> =
                (1..=6).map(|i| (format!("emp.fc-{i:02}"), 20)).collect();
            let cell_base = resolve_cell(
                "cell.fc.base",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                5,
                bounds,
                &base_units,
            );
            let cell_minus1 = resolve_cell(
                "cell.fc.minus1",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                5,
                bounds,
                &base_units[..5],
            );

            let query = build_simple_query("dataset.fc");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "fc-stage");
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "fc.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // (1) Missing exposure witness in ProtectedWitnessStore -> Review.
            let mut ledger_missing_wit = build_empty_ledger();
            ledger_missing_wit
                .partition_mut(COMP_DOMAIN_V1)
                .unwrap()
                .append(PriorExposureRecord {
                    exposure_id: "exp.missing.wit".to_owned(),
                    domain_id: COMP_DOMAIN_V1.to_owned(),
                    sequence: 1,
                    decision_id: "dec.prior".to_owned(),
                    audience_id: "audience.partner-summary".to_owned(),
                    policy_id: "policy.failclosed".to_owned(),
                    policy_revision: 1,
                    mode: ReleaseMode::RestrictedAggregate,
                    kind: ExposureKind::RestrictedAggregate {
                        membership_witness_id: "wit.absent".to_owned(),
                    },
                    artifact_name: "prior.ken".to_owned(),
                    byte_digest: "5".repeat(64),
                    witness: WitnessAvailability::Present {
                        witness_digest: "6".repeat(64),
                    },
                    release_summary: None,
                })
                .unwrap();
            let empty_store = ProtectedWitnessStore::new();
            let missing_wit = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.fc.missing_wit".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger_missing_wit,
                history_request: &history_req,
                witness_store: &empty_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "fc.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_base.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate missing witness");
            assert_eq!(missing_wit.verdict(), ReleaseVerdict::Review);
            assert!(
                missing_wit
                    .decision()
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::MissingExposureWitness { .. }))
            );

            // (2) Non-established coverage -> Deny even when staged candidate and policy allow.
            let empty_ledger = build_empty_ledger();
            let uncov = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.fc.uncov".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: ReleaseCoverageBinding {
                    query_access: QueryAccessState::RequiresEvidence,
                    coverage_decision_digest: None,
                    footprint_digest: None,
                    operation_kind: None,
                },
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &empty_ledger,
                history_request: &history_req,
                witness_store: &empty_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "fc.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_base.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate non-established coverage");
            assert_eq!(uncov.verdict(), ReleaseVerdict::Deny);
            assert!(
                uncov
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::CoverageNotEstablished { .. }))
            );

            // (3) Spoofed history composition domain (attempting to treat branch as fresh domain) -> Deny.
            let mut spoofed_hreq = history_req.clone();
            spoofed_hreq.candidate_composition_domain = COMP_DOMAIN_V2.to_owned();
            let spoofed = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.fc.spoofed".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &empty_ledger,
                history_request: &spoofed_hreq,
                witness_store: &empty_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "fc.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_base.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate spoofed history domain");
            assert_eq!(spoofed.verdict(), ReleaseVerdict::Deny);
            assert!(
                spoofed
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::HistoryQueryBindingMismatch { .. }))
            );

            // (4) Missing ledger partition -> early refusal at HistoryResolution without fabricated subject digest.
            let mut missing_part_ledger = build_empty_ledger();
            missing_part_ledger.remove_partition(COMP_DOMAIN_V1);
            let hist_blocked = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.fc.missing_part".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &missing_part_ledger,
                history_request: &history_req,
                witness_store: &empty_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "fc.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_base.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate missing ledger partition");
            assert_eq!(hist_blocked.verdict(), ReleaseVerdict::Review);
            assert_eq!(
                hist_blocked.decision().phase(),
                DecisionPhase::HistoryResolution
            );
            assert!(hist_blocked.decision().decision_subject_digest().is_none());
            assert!(hist_blocked.decision().staged_subject().is_none());
            assert!(
                hist_blocked
                    .decision()
                    .ordered_domain_heads_read()
                    .is_none()
            );

            // (5) Deny (singleton subtraction) combined with Review (restored winner) -> Deny prevails.
            let deny_over_review = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.fc.deny_wins".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &empty_ledger,
                history_request: &history_req,
                witness_store: &empty_store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut,
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec,
                    candidate_cells: vec![
                        CandidateCellComponent::from_checked(
                            "fc.base",
                            CandidateCellRole::Baseline,
                            BranchValueBasis::FrozenContributions,
                            cell_base,
                        ),
                        CandidateCellComponent::from_checked(
                            "fc.minus1",
                            CandidateCellRole::CounterfactualOverlay,
                            BranchValueBasis::RestoredEarlierWinner {
                                scenario_id: "scen.combined".to_owned(),
                                detail: "restored winner plus removed unit".to_owned(),
                            },
                            cell_minus1,
                        ),
                    ],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate deny over review precedence");
            assert_eq!(deny_over_review.verdict(), ReleaseVerdict::Deny);
            assert!(
                !deny_over_review.decision().deny_reasons().is_empty()
                    && !deny_over_review.decision().review_reasons().is_empty()
            );
        }

        /// Oracle: flyingrobots/ken#113 Test plan (Fuzz and stress):
        /// Compare shuffled batch and sequential evaluations against an independently enumerated
        /// cohort matrix across 48 deterministic seeded scenarios.
        #[test]
        fn fuzz_shuffled_batch_and_sequential_match_independent_cohort_matrix() {
            const SEED: u64 = 0xDC05_0008_2026_1230;
            const CASE_COUNT: usize = 48;

            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.fuzz", 1, COMP_DOMAIN_V1, 3, 0, 100);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");
            let cut = "7".repeat(64);
            let query = build_simple_query("dataset.fuzz");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "fuzz-base");

            let mut rng = SeededRng::new(SEED);
            let mut allow_cases = 0usize;
            let mut deny_cases = 0usize;

            for case_idx in 0..CASE_COUNT {
                let n_units = 8 + rng.next_range(9); // 8..=16 units
                let n_cells = 2 + rng.next_range(4); // 2..=5 cells
                let population: Vec<(String, i128)> = (0..n_units)
                    .map(|u| {
                        let val = match case_idx % 4 {
                            0 => i128::try_from(10 + rng.next_range(80)).unwrap(),
                            1 if u % 3 == 0 => 0,
                            2 if u % 3 == 0 => 100,
                            _ => i128::try_from(rng.next_range(101)).unwrap(),
                        };
                        (format!("emp.f{case_idx:02}-{u:02}"), val)
                    })
                    .collect();

                let mut raw_cells: Vec<(String, Vec<(String, i128)>)> = Vec::new();
                for c in 0..n_cells {
                    let mut chosen = Vec::new();
                    for unit_pair in &population {
                        if rng.next_range(100) < 60 {
                            chosen.push(unit_pair.clone());
                        }
                    }
                    // Ensure each individual cell meets k=3 so U03 succeeds and U08/U04 joint partition is exercised.
                    while chosen.len() < 3 {
                        let candidate = &population[rng.next_range(n_units)];
                        if !chosen.iter().any(|(id, _)| id == &candidate.0) {
                            chosen.push(candidate.clone());
                        }
                    }
                    raw_cells.push((format!("cell.f{case_idx:02}.{c}"), chosen));
                }

                let checked_cells: Vec<CheckedCellContributions> = raw_cells
                    .iter()
                    .map(|(cid, pairs)| {
                        resolve_cell(
                            cid,
                            &cut,
                            "bonus_minor_units",
                            "EVENT_TIME",
                            &unit_spec,
                            3,
                            bounds,
                            pairs,
                        )
                    })
                    .collect();

                // Independent cohort-matrix oracle for the full set of cells.
                let oracle_refs: Vec<(bool, &[(String, i128)])> = raw_cells
                    .iter()
                    .map(|(_, pairs)| (true, pairs.as_slice()))
                    .collect();
                let oracle_allows_batch =
                    independent_cohort_matrix_allows(&oracle_refs, &BTreeSet::new(), 3, 0, 100);

                // 1) Batch evaluation in original order.
                let empty_ledger = build_empty_ledger();
                let empty_store = ProtectedWitnessStore::new();
                let history_req = HistoryQueryRequest::from_policy(
                    &policy,
                    "audience.partner-summary",
                    format!("fuzz-{case_idx}.ken"),
                    HistoryWatermarkCheck::LedgerOnly,
                );
                let components: Vec<CandidateCellComponent> = checked_cells
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        CandidateCellComponent::from_checked(
                            format!("comp.{i}"),
                            CandidateCellRole::Baseline,
                            BranchValueBasis::FrozenContributions,
                            c.clone(),
                        )
                    })
                    .collect();
                let batch_outcome = evaluate_release(&ReleaseEvaluationRequest {
                    request_id: format!("req.fuzz.batch.{case_idx}"),
                    package_id: None,
                    auth_request: &auth_req,
                    authorizer: &authorizer,
                    catalog_pair: &pair,
                    candidate_queries: std::slice::from_ref(&query),
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: established_coverage(),
                    source_cut_digests: BTreeSet::from([cut.clone()]),
                    parent_artifact_digest: None,
                    scenario_digest: None,
                    overlay_digest: None,
                    branch_receipt_digest: None,
                    staged_projection: None,
                    history_index: &index,
                    history_ledger: &empty_ledger,
                    history_request: &history_req,
                    witness_store: &empty_store,
                    staged_candidate: StagedCandidateInput::Staged(&staged),
                    restricted_composition: Some(&RestrictedCompositionInput {
                        cut_digest: cut.clone(),
                        measure_name: "bonus_minor_units".to_owned(),
                        time_basis: "EVENT_TIME".to_owned(),
                        unit_spec: unit_spec.clone(),
                        candidate_cells: components.clone(),
                        additional_known_units: Vec::new(),
                    }),
                    cross_policy_comparison: None,
                })
                .expect("evaluate fuzz batch");

                let expected_batch_verdict = if oracle_allows_batch {
                    allow_cases += 1;
                    ReleaseVerdict::Allow
                } else {
                    deny_cases += 1;
                    ReleaseVerdict::Deny
                };
                assert_eq!(
                    batch_outcome.verdict(),
                    expected_batch_verdict,
                    "seed={SEED:#x} case={case_idx}: batch verdict disagreed with independent cohort matrix"
                );

                // 2) Shuffled batch evaluation must match verdict and partition digest identically.
                let mut shuffled_components = components;
                rng.shuffle(&mut shuffled_components);
                let shuffled_outcome = evaluate_release(&ReleaseEvaluationRequest {
                    request_id: format!("req.fuzz.batch.{case_idx}"),
                    package_id: None,
                    auth_request: &auth_req,
                    authorizer: &authorizer,
                    catalog_pair: &pair,
                    candidate_queries: std::slice::from_ref(&query),
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: established_coverage(),
                    source_cut_digests: BTreeSet::from([cut.clone()]),
                    parent_artifact_digest: None,
                    scenario_digest: None,
                    overlay_digest: None,
                    branch_receipt_digest: None,
                    staged_projection: None,
                    history_index: &index,
                    history_ledger: &empty_ledger,
                    history_request: &history_req,
                    witness_store: &empty_store,
                    staged_candidate: StagedCandidateInput::Staged(&staged),
                    restricted_composition: Some(&RestrictedCompositionInput {
                        cut_digest: cut.clone(),
                        measure_name: "bonus_minor_units".to_owned(),
                        time_basis: "EVENT_TIME".to_owned(),
                        unit_spec: unit_spec.clone(),
                        candidate_cells: shuffled_components,
                        additional_known_units: Vec::new(),
                    }),
                    cross_policy_comparison: None,
                })
                .expect("evaluate shuffled fuzz batch");
                assert_eq!(
                    shuffled_outcome.verdict(),
                    batch_outcome.verdict(),
                    "seed={SEED:#x} case={case_idx}: shuffled batch verdict drifted"
                );
                assert_eq!(
                    shuffled_outcome.decision().residual_partition_digest(),
                    batch_outcome.decision().residual_partition_digest(),
                    "seed={SEED:#x} case={case_idx}: shuffled partition digest drifted"
                );

                // 3) Sequential evaluation step-by-step must match the independent oracle at EVERY step.
                let mut seq_ledger = build_empty_ledger();
                let mut seq_store = ProtectedWitnessStore::new();
                let mut accepted_indices: Vec<usize> = Vec::new();
                for (step_idx, cell) in checked_cells.iter().enumerate() {
                    let mut step_oracle_input: Vec<(bool, &[(String, i128)])> = accepted_indices
                        .iter()
                        .map(|&idx| (false, raw_cells[idx].1.as_slice()))
                        .collect();
                    step_oracle_input.push((true, raw_cells[step_idx].1.as_slice()));
                    let oracle_step_allows = independent_cohort_matrix_allows(
                        &step_oracle_input,
                        &BTreeSet::new(),
                        3,
                        0,
                        100,
                    );

                    let seq_outcome = evaluate_release(&ReleaseEvaluationRequest {
                        request_id: format!("req.fuzz.seq.{case_idx}.{step_idx}"),
                        package_id: None,
                        auth_request: &auth_req,
                        authorizer: &authorizer,
                        catalog_pair: &pair,
                        candidate_queries: std::slice::from_ref(&query),
                        auxiliary_associations: &[],
                        trusted_association_labels: &BTreeMap::new(),
                        coverage: established_coverage(),
                        source_cut_digests: BTreeSet::from([cut.clone()]),
                        parent_artifact_digest: None,
                        scenario_digest: None,
                        overlay_digest: None,
                        branch_receipt_digest: None,
                        staged_projection: None,
                        history_index: &index,
                        history_ledger: &seq_ledger,
                        history_request: &history_req,
                        witness_store: &seq_store,
                        staged_candidate: StagedCandidateInput::Staged(&staged),
                        restricted_composition: Some(&RestrictedCompositionInput {
                            cut_digest: cut.clone(),
                            measure_name: "bonus_minor_units".to_owned(),
                            time_basis: "EVENT_TIME".to_owned(),
                            unit_spec: unit_spec.clone(),
                            candidate_cells: vec![CandidateCellComponent::from_checked(
                                format!("seq.{step_idx}"),
                                CandidateCellRole::Baseline,
                                BranchValueBasis::FrozenContributions,
                                cell.clone(),
                            )],
                            additional_known_units: Vec::new(),
                        }),
                        cross_policy_comparison: None,
                    })
                    .expect("evaluate sequential fuzz step");

                    let expected_step = if oracle_step_allows {
                        ReleaseVerdict::Allow
                    } else {
                        ReleaseVerdict::Deny
                    };
                    assert_eq!(
                        seq_outcome.verdict(),
                        expected_step,
                        "seed={SEED:#x} case={case_idx} step={step_idx}: sequential verdict disagreed with independent oracle"
                    );
                    if seq_outcome.verdict() == ReleaseVerdict::Allow {
                        accepted_indices.push(step_idx);
                        record_allowed_restricted_exposure(
                            &mut seq_ledger,
                            &mut seq_store,
                            COMP_DOMAIN_V1,
                            &format!("exp.fuzz.{case_idx}.{step_idx}"),
                            seq_outcome.decision(),
                            &staged,
                            &format!("fuzz-{case_idx}-{step_idx}.ken"),
                            vec![cell.clone()],
                        );
                    }
                }
            }

            // Classify generated corpus so tests never degenerate to 100% Allow or 100% Deny.
            assert!(
                allow_cases > 0 && deny_cases > 0,
                "seed={SEED:#x} generated degenerate corpus: allow={allow_cases}, deny={deny_cases}"
            );
        }

        fn build_clinic_projection_policy(
            pair: &CheckedCatalogPair,
            policy_id: &str,
        ) -> ReleasePolicy {
            let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair binding");
            let effective_interval =
                EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
            let bounds = ContributionBounds::new(0, 100).expect("contribution bounds");
            let restricted = RestrictedAggregateRules::new(3, bounds).expect("restricted rules");

            let restricted_grant = ReleaseGrant {
                grant_id: "grant.clinic.proj.allow".to_owned(),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::RestrictedAggregate,
                principals: BTreeSet::from(["analyst.alice".to_owned()]),
                audience: "audience.partner-summary".to_owned(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: "dest.partner-sftp".to_owned(),
                operations: BTreeSet::from(["export_bundle".to_owned()]),
                catalog_pair: catalog_pair.clone(),
                scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                allowed_fields: BTreeSet::from([
                    "display_name".to_owned(),
                    "visit_count".to_owned(),
                ]),
                allowed_relationships: BTreeSet::new(),
                allowed_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                allowed_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            };

            ReleasePolicy::from_spec(ReleasePolicySpec {
                version: "ken.release-policy/v1".to_owned(),
                policy_id: policy_id.to_owned(),
                revision: 1,
                issuer: ISSUER_ID.to_owned(),
                effective_interval,
                permitted_principals: BTreeSet::from(["analyst.alice".to_owned()]),
                permitted_audiences: BTreeSet::from(["audience.partner-summary".to_owned()]),
                permitted_purposes: BTreeSet::from(["purpose.partner-aggregate".to_owned()]),
                permitted_destinations: BTreeSet::from(["dest.partner-sftp".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
                catalog_pair,
                provider_namespaces: BTreeSet::from(["parley.synthetic".to_owned()]),
                permitted_cut_scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                unit_of_protection: Some("employee_id".to_owned()),
                identity_domains: BTreeSet::from(["domain.employee.synthetic".to_owned()]),
                exportable_fields: BTreeSet::from([
                    "display_name".to_owned(),
                    "visit_count".to_owned(),
                ]),
                exportable_relationships: BTreeSet::new(),
                permitted_transformations: BTreeSet::from([
                    "identity".to_owned(),
                    "group_key".to_owned(),
                    "agg_sum".to_owned(),
                ]),
                permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
                permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                auxiliary_knowledge_assumptions: BTreeSet::new(),
                composition_domain: COMP_DOMAIN_V1.to_owned(),
                restricted_aggregate: Some(restricted),
                protected_facts: BTreeSet::from(["visit_count".to_owned()]),
                review_triggers: BTreeSet::new(),
                analysis_limits: default_analysis_limits(),
                field_classifications: BTreeMap::from([
                    ("display_name".to_owned(), FieldClassification::Public),
                    ("visit_count".to_owned(), FieldClassification::Protected),
                ]),
                grants: vec![restricted_grant],
            })
            .expect("build clinic projection policy")
        }

        fn build_clinic_agg_query(dataset_id: &str) -> CandidateQuerySpec {
            CandidateQuerySpec {
                dataset_id: dataset_id.to_owned(),
                query: QueryIr {
                    version: DATA_QUERY_IR_VERSION.to_owned(),
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    parameters: BTreeMap::new(),
                    root: QueryNode::Group {
                        input: Box::new(QueryNode::Scan {
                            relation: RelationRef {
                                layer: Layer::Silver,
                                name: "ClinicRoster".to_owned(),
                                schema_digest: None,
                            },
                        }),
                        keys: vec![GroupKey {
                            alias: "display_name".to_owned(),
                            expr: Expr::Field {
                                field_id: "display_name".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        }],
                        measures: vec![Measure {
                            alias: "total_visits".to_owned(),
                            op: AggregateOp::Sum,
                            expr: Some(Expr::Field {
                                field_id: "visit_count".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactInt,
                        }],
                    },
                },
                hidden_joins: Vec::new(),
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            }
        }

        fn execute_clinic_checked(
            pair: &CheckedCatalogPair,
            cut_digest: &str,
            ir: &QueryIr,
        ) -> CheckedExecutionResult {
            const PROVIDER_KIND: &str = "parley-vous";
            const NAMESPACE: &str = "parley.synthetic";
            const RESOLVER_VERSION: &str = "ken.resolver/v1";
            const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
            const ADMISSION_POLICY_DIGEST: &str =
                "6666666666666666666666666666666666666666666666666666666666666666";
            const POPULATION_SCOPE: &str = "relation=ClinicRoster;layer=silver";
            const VALID_FROM: &str = "2026-01-01T00:00:00Z";
            const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";
            const KEY_ID: &str = "key.u08.clinic.1";
            const SECRET_HEX: &str =
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

            let catalog_pair =
                PinnedCatalogPair::new(pair.base_digest(), pair.companion_digest()).expect("pair");
            let scope =
                ScopeBinding::new("audience.partner-summary", POPULATION_SCOPE).expect("scope");
            let exact_profile_digest =
                profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");
            let subject = EvidenceSubject {
                provider_kind: PROVIDER_KIND.to_owned(),
                namespace: NAMESPACE.to_owned(),
                native_cut_digest: cut_digest.to_owned(),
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
                snapshot_id: "snap.u08.clinic".to_owned(),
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
                        allowed_providers: vec![PROVIDER_KIND.to_owned()],
                        allowed_namespaces: vec![NAMESPACE.to_owned()],
                        allowed_audiences: vec!["audience.partner-summary".to_owned()],
                        allowed_layers: vec![Layer::Silver],
                        allowed_relations: vec!["ClinicRoster".to_owned()],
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

            let seg_id = "seg.u08.clinic.complete".to_owned();
            let mut store =
                CutBoundSegmentStore::new(PROVIDER_KIND, NAMESPACE, cut_digest).expect("store");
            let seg_rows = vec![
                SegmentRow {
                    values: BTreeMap::from([
                        (
                            "display_name".to_owned(),
                            CanonicalValue::String("Clinic North".to_owned()),
                        ),
                        (
                            "visit_count".to_owned(),
                            CanonicalValue::ExactInt(ExactInt::parse("12").expect("exact int")),
                        ),
                    ]),
                },
                SegmentRow {
                    values: BTreeMap::from([
                        (
                            "display_name".to_owned(),
                            CanonicalValue::String("Clinic North".to_owned()),
                        ),
                        (
                            "visit_count".to_owned(),
                            CanonicalValue::ExactInt(ExactInt::parse("18").expect("exact int")),
                        ),
                    ]),
                },
            ];
            let (content_digest, byte_length) = store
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
                witness_id: "wit.u08.clinic".to_owned(),
                subject: subject.clone(),
                layer: Layer::Silver,
                relation: "ClinicRoster".to_owned(),
                claim_kind: CompletenessKind::CompleteRelation,
                domain: domain.clone(),
                check_result: WitnessCheckResult::Verified,
                covered_content_digests: vec![content_digest.clone()],
                check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
                authority_ref: AuthorityRef {
                    authority_kind: AuthorityKind::Attested,
                    issuer_id: ISSUER_ID.to_owned(),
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
                "audience.partner-summary",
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

            let claim_id = "claim.u08.clinic".to_owned();
            let mut manifest = CoverageManifest {
                format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
                subject: subject.clone(),
                issuer_id: ISSUER_ID.to_owned(),
                verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
                segments: vec![SegmentDescriptor {
                    segment_id: seg_id.clone(),
                    layer: Layer::Silver,
                    relation: "ClinicRoster".to_owned(),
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
                audience: "audience.partner-summary".to_owned(),
                population_scope: POPULATION_SCOPE.to_owned(),
                grant: AudienceGrant::Entitled,
                authorized_relations: BTreeSet::from(["ClinicRoster".to_owned()]),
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
                "ClinicRoster".to_owned(),
                RelationMeta {
                    name: "ClinicRoster".to_owned(),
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
                    ("ClinicRoster".to_owned(), "record_id".to_owned()),
                    SemanticType::String,
                ),
                (
                    ("ClinicRoster".to_owned(), "display_name".to_owned()),
                    SemanticType::String,
                ),
                (
                    ("ClinicRoster".to_owned(), "visit_count".to_owned()),
                    SemanticType::ExactInt,
                ),
            ]);
            let admission = admit_checked_query(
                &CheckedAdmissionRequest {
                    ir,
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
                &store,
            );
            let CheckedAdmissionOutcome::Admitted(checked_ctx) = admission else {
                panic!("expected Admitted clinic query, got {admission:?}");
            };

            let tracker = ExactTracker::new(ExactBudget::default());
            let mut provider = InMemoryCutProvider::new();
            provider.insert(
                cut_digest,
                "ClinicRoster",
                vec![
                    Row::with_evidence(
                        BTreeMap::from([
                            ("record_id".to_owned(), Value::String("rec.1".to_owned())),
                            (
                                "display_name".to_owned(),
                                Value::String("Clinic North".to_owned()),
                            ),
                            (
                                "visit_count".to_owned(),
                                Value::ExactInt(
                                    ExactBigInt::from_i128(12, &tracker).expect("exact int"),
                                ),
                            ),
                        ]),
                        vec!["ev.clinic.1".to_owned()],
                    ),
                    Row::with_evidence(
                        BTreeMap::from([
                            ("record_id".to_owned(), Value::String("rec.2".to_owned())),
                            (
                                "display_name".to_owned(),
                                Value::String("Clinic North".to_owned()),
                            ),
                            (
                                "visit_count".to_owned(),
                                Value::ExactInt(
                                    ExactBigInt::from_i128(18, &tracker).expect("exact int"),
                                ),
                            ),
                        ]),
                        vec!["ev.clinic.2".to_owned()],
                    ),
                ],
            );

            let contracts = CheckedDispatchContracts {
                provider_kind: PROVIDER_KIND,
                namespace: NAMESPACE,
                active_cut_digest: cut_digest,
                resolver_version: RESOLVER_VERSION,
                catalog_pair: &catalog_pair,
                trust_snapshot_digest: &trust_snapshot_digest,
                admission_policy_digest: ADMISSION_POLICY_DIGEST,
                authorization: &auth,
                dispatch_time: dispatched_at,
            };
            let exec_ctx = ExecContext::with_scopes(["ClinicRoster"]);
            let metadata = ExecutionMetadata {
                invocation_id: "inv.u08.clinic.1".to_owned(),
                physical_plan_id: "plan.u08.clinic.1".to_owned(),
                elapsed_ms: 1,
                cache_hit: false,
            };
            let dispatch_req = CheckedDispatchRequest::with_default_budget(
                &checked_ctx,
                ir,
                &contracts,
                &exec_ctx,
                metadata,
            );
            execute_checked(&dispatch_req, &provider).expect("execute_checked clinic")
        }

        fn build_clinic_projected_stage(
            pair: &CheckedCatalogPair,
            authorizer: &ReleaseAuthorizer,
            policy: &ReleasePolicy,
            auth_req: &ReleaseAuthRequest,
            query: &CandidateQuerySpec,
            cut_digest: &str,
            checked_cell_anchors: BTreeMap<BTreeMap<String, ProjectedScalar>, CheckedCellAnchor>,
        ) -> (StagedProjection, StagedPublicationCandidate) {
            let checked = execute_clinic_checked(pair, cut_digest, &query.query);
            let disclosure = DisclosureClassifier::new()
                .evaluate(
                    pair,
                    authorizer,
                    auth_req,
                    query,
                    &DisclosureContext::default(),
                )
                .expect("classify clinic projection query");
            assert_eq!(
                disclosure.verdict(),
                ReleaseVerdict::Allow,
                "clinic projection disclosure must allow: deny={:?} review={:?}",
                disclosure.deny_reasons(),
                disclosure.review_reasons()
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
                                layer: Layer::Silver,
                                name: "ClinicSummaryPublic".to_owned(),
                                schema_digest: None,
                            },
                        }),
                        fields: vec![
                            ProjectedField {
                                alias: "display_name".to_owned(),
                                expr: Expr::Field {
                                    field_id: "display_name".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                semantic_type: SemanticType::String,
                            },
                            ProjectedField {
                                alias: "total_visits".to_owned(),
                                expr: Expr::Field {
                                    field_id: "total_visits".to_owned(),
                                    semantic_type: SemanticType::ExactInt,
                                },
                                semantic_type: SemanticType::ExactInt,
                            },
                        ],
                    }),
                    keys: vec![SortKey {
                        expr: Expr::Field {
                            field_id: "display_name".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    }],
                },
            };

            let proj_outcome = build_projected_claim(&ProjectionRequest {
                private_source: &checked,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: ProjectionSpec {
                    public_relation: "ClinicSummaryPublic".to_owned(),
                    approved_labels: vec![ApprovedColumnSpec {
                        source_field: "display_name".to_owned(),
                        public_label: "display_name".to_owned(),
                        semantic_type: SemanticType::String,
                    }],
                    approved_measures: vec![ApprovedColumnSpec {
                        source_field: "total_visits".to_owned(),
                        public_label: "total_visits".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }],
                    approved_cell_keys: None,
                    require_all_approved_cells: false,
                    checked_cell_anchors,
                    public_query,
                },
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_analysis_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("build_projected_claim");

            let staged_proj = match proj_outcome {
                ProjectionOutcome::Staged(s) => *s,
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    review_reasons,
                    ..
                } => panic!(
                    "expected Staged projection, got Blocked({verdict:?}, deny={deny_reasons:?}, review={review_reasons:?})"
                ),
            };

            let bundle =
                build_bundle_v2_from_staged_projection(&staged_proj, BundleLimitsV2::default())
                    .expect("build bundle from staged projection");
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
            let stage_outcome = stage_publication(&StagingRequest {
                policy,
                disclosure_decision: &disclosure,
                staged_projection: Some(&staged_proj),
                bundle: &bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage projected candidate");
            let candidate = match stage_outcome {
                StagingOutcome::Staged(c) => *c,
                StagingOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    review_reasons,
                } => panic!(
                    "expected Staged projected candidate, got Blocked({verdict:?}, deny={deny_reasons:?}, review={review_reasons:?})"
                ),
            };
            (staged_proj, candidate)
        }

        /// Oracle: Baker Street F-1 / R-1 (`RFC 12` §2, §6, `U08` `verify_staged_candidate_bindings`):
        /// Staging `C1` for query `Q1`, then calling `evaluate_release` with a different query `Q2`
        /// under the identical `ReleaseAuthRequest` must return `ReleaseVerdict::Deny` with
        /// `DecisionReason::StagedCandidateBindingMismatch`.
        #[test]
        fn staged_candidate_from_different_query_denied_by_disclosure_inventory_mismatch() {
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.f1.query", 1, PUBLIC_DOMAIN, 3, 0, 100);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let ledger = build_empty_ledger();
            let store = ProtectedWitnessStore::new();
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::PublicMaterial,
                "audience.public-web",
                "purpose.public-report",
                "dest.public-cdn",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.public-web",
                "f1-query-swap.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let q1 = build_simple_query("dataset.q1");
            let q2 = build_simple_query("dataset.q2");
            let c1 = stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &q1, "c1-q1");

            // Control: evaluating Q1 with C1 under auth_req succeeds.
            let matching_outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.f1.matching".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&q1),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from(["1".repeat(64)]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&c1),
                restricted_composition: None,
                cross_policy_comparison: None,
            })
            .expect("evaluate matching Q1 + C1");
            assert_eq!(matching_outcome.verdict(), ReleaseVerdict::Allow);

            // Attack: evaluate Q2 while presenting C1 staged for Q1 under the same ReleaseAuthRequest.
            let swapped_outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.f1.swapped".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&q2),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from(["1".repeat(64)]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&c1),
                restricted_composition: None,
                cross_policy_comparison: None,
            })
            .expect("evaluate swapped Q2 + C1");
            assert_eq!(swapped_outcome.verdict(), ReleaseVerdict::Deny);
            assert_eq!(
                swapped_outcome.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
            assert!(
                swapped_outcome
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::StagedCandidateBindingMismatch { .. })),
                "expected StagedCandidateBindingMismatch, got deny={:?} review={:?}",
                swapped_outcome.decision().deny_reasons(),
                swapped_outcome.decision().review_reasons()
            );
        }

        /// Oracle: Baker Street F-1 / R-1 (`RFC 12` §2, §3, `U08` symmetric `staged_projection`):
        /// Passing `staged_projection: None` when the staged candidate binds a
        /// `projected_claim_digest` or `private_derivation_mapping_digest` must return
        /// `ReleaseVerdict::Deny` with `DecisionReason::StagedCandidateBindingMismatch`.
        #[test]
        fn staged_candidate_with_bound_projection_denied_when_request_omits_staged_projection() {
            let pair = load_dc03_catalog_pair();
            let policy = build_clinic_projection_policy(&pair, "policy.f1.projection");
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let ledger = build_empty_ledger();
            let store = ProtectedWitnessStore::new();
            let cut = "8".repeat(64);
            let query = build_clinic_agg_query("dataset.clinic.proj");
            let auth_req = ReleaseAuthRequest {
                policy_id: policy.policy_id().to_owned(),
                policy_revision: policy.revision(),
                principal: "analyst.alice".to_owned(),
                audience: "audience.partner-summary".to_owned(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: "dest.partner-sftp".to_owned(),
                operation: "export_bundle".to_owned(),
                catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                    .expect("catalog pair"),
                provider_namespace: "parley.synthetic".to_owned(),
                scope: "ClinicRoster".to_owned(),
                mode: ReleaseMode::RestrictedAggregate,
                requested_fields: BTreeSet::from([
                    "display_name".to_owned(),
                    "visit_count".to_owned(),
                ]),
                requested_relationships: BTreeSet::new(),
                requested_transformations: BTreeSet::from([
                    "identity".to_owned(),
                    "group_key".to_owned(),
                    "agg_sum".to_owned(),
                ]),
                output_shape: "bundle.portable/v2".to_owned(),
                template: "template.ken-v2/v1".to_owned(),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
                evaluated_at_epoch_secs: EVAL_EPOCH_SECS,
                query_access: QueryAccessState::Established,
                session_export: SessionExportState::Authorized,
                overlap_resolution: OverlapResolution::Resolved,
                history_availability: HistoryAvailability::Available,
                active_review_triggers: BTreeSet::new(),
            };
            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");
            let cell = resolve_cell(
                "cell.clinic.visits",
                &cut,
                "total_visits",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.p-1".to_owned(), 10),
                    ("emp.p-2".to_owned(), 10),
                    ("emp.p-3".to_owned(), 10),
                ],
            );
            let anchors = BTreeMap::from([(
                BTreeMap::from([(
                    "display_name".to_owned(),
                    ProjectedScalar::String("Clinic North".to_owned()),
                )]),
                CheckedCellAnchor::from_checked_cell(&cell),
            )]);
            let (staged_proj, candidate) = build_clinic_projected_stage(
                &pair,
                &authorizer,
                &policy,
                &auth_req,
                &query,
                &cut,
                anchors,
            );
            assert!(candidate.inventory().projected_claim_digest().is_some());
            assert!(candidate.private_derivation_mapping_digest().is_some());
            let comp_input = RestrictedCompositionInput {
                cut_digest: cut.clone(),
                measure_name: "total_visits".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec,
                candidate_cells: vec![CandidateCellComponent::from_checked(
                    "comp.visits",
                    CandidateCellRole::Baseline,
                    BranchValueBasis::FrozenContributions,
                    cell,
                )],
                additional_known_units: Vec::new(),
            };
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "f1-proj-omit.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // Control: providing the matching StagedProjection allows the release.
            let with_proj = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.f1.proj.present".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: Some(&staged_proj),
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&candidate),
                restricted_composition: Some(&comp_input),
                cross_policy_comparison: None,
            })
            .expect("evaluate with staged_projection present");
            assert_eq!(with_proj.verdict(), ReleaseVerdict::Allow);
            assert!(with_proj.decision().projected_identities().is_some());

            // Regression: omitting staged_projection when candidate binds a projection must Deny.
            let omitted_proj = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.f1.proj.omitted".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&candidate),
                restricted_composition: Some(&comp_input),
                cross_policy_comparison: None,
            })
            .expect("evaluate with staged_projection omitted");
            assert_eq!(omitted_proj.verdict(), ReleaseVerdict::Deny);
            assert_eq!(
                omitted_proj.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
            assert!(
                omitted_proj
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::StagedCandidateBindingMismatch { .. })),
                "expected StagedCandidateBindingMismatch when staged_projection omitted, got deny={:?} review={:?}",
                omitted_proj.decision().deny_reasons(),
                omitted_proj.decision().review_reasons()
            );
        }

        /// Oracle: Baker Street F-2 / R-2 (`RFC 12` §4–§5, `U08` `ingest_prior_exposure_witnesses`):
        /// `PriorExposureModeling::UnrelatedToMeasure` attested by an untrusted issuer must
        /// block with `ReleaseVerdict::Review` (`DecisionReason::ExposureWitnessMismatch`).
        #[test]
        fn unrelated_to_measure_witness_with_untrusted_issuer_blocks_with_review() {
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.f2.untrusted", 1, COMP_DOMAIN_V1, 3, 0, 100);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let mut ledger = build_empty_ledger();
            let mut store = ProtectedWitnessStore::new();
            let cut = "a".repeat(64);
            let query = build_simple_query("dataset.f2.untrusted");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "f2-untrust");

            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let untrusted_witness = PriorExposureWitness::new(
                "wit.unrel.untrusted",
                "exp.unrel.untrusted",
                PriorExposureModeling::UnrelatedToMeasure {
                    attestation_id: "att.self.claimed.1".to_owned(),
                    attested_by: "untrusted.self-attested/v1".to_owned(),
                    measure_name: "bonus_minor_units".to_owned(),
                    unit_spec: unit_spec.clone(),
                    time_basis: "EVENT_TIME".to_owned(),
                    cut_digest: cut.clone(),
                },
            )
            .expect("build untrusted unrelated witness");
            ledger
                .partition_mut(COMP_DOMAIN_V1)
                .expect("comp v1 partition")
                .append(PriorExposureRecord {
                    exposure_id: "exp.unrel.untrusted".to_owned(),
                    domain_id: COMP_DOMAIN_V1.to_owned(),
                    sequence: 1,
                    decision_id: "dec.prior.untrusted".to_owned(),
                    audience_id: "audience.partner-summary".to_owned(),
                    policy_id: "policy.f2.untrusted".to_owned(),
                    policy_revision: 1,
                    mode: ReleaseMode::FullDisclosure,
                    kind: ExposureKind::FullDisclosure,
                    artifact_name: "prior-unrelated-untrusted.ken".to_owned(),
                    byte_digest: "b".repeat(64),
                    witness: WitnessAvailability::Present {
                        witness_digest: untrusted_witness.witness_digest().to_owned(),
                    },
                    release_summary: None,
                })
                .expect("append prior exposure");
            store
                .insert(untrusted_witness)
                .expect("insert untrusted witness");

            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");
            let cell = resolve_cell(
                "cell.f2.base",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.f2-1".to_owned(), 20),
                    ("emp.f2-2".to_owned(), 25),
                    ("emp.f2-3".to_owned(), 30),
                ],
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "f2-untrusted-eval.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.f2.untrusted".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut,
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec,
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.f2.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell,
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate untrusted unrelated witness");
            assert_eq!(outcome.verdict(), ReleaseVerdict::Review);
            assert_eq!(
                outcome.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
            assert!(
                outcome.decision().review_reasons().iter().any(|r| matches!(
                    r,
                    DecisionReason::ExposureWitnessMismatch { exposure_id, .. }
                        if exposure_id == "exp.unrel.untrusted"
                )),
                "expected ExposureWitnessMismatch for untrusted issuer, got deny={:?} review={:?}",
                outcome.decision().deny_reasons(),
                outcome.decision().review_reasons()
            );
        }

        /// Oracle: Baker Street F-2 / R-2 (`RFC 12` §4–§5, `U08` `ingest_prior_exposure_witnesses`):
        /// `PriorExposureModeling::UnrelatedToMeasure` attested by a trusted policy issuer with a
        /// non-blank attestation ID allows release, while a blank `attestation_id` is rejected.
        #[test]
        fn unrelated_to_measure_witness_with_trusted_issuer_allows_and_blank_attestation_rejected()
        {
            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let cut = "c".repeat(64);

            // Blank attestation_id is rejected at witness construction.
            for blank in ["", "   "] {
                let err = PriorExposureWitness::new(
                    "wit.unrel.blank",
                    "exp.unrel.blank",
                    PriorExposureModeling::UnrelatedToMeasure {
                        attestation_id: blank.to_owned(),
                        attested_by: ISSUER_ID.to_owned(),
                        measure_name: "bonus_minor_units".to_owned(),
                        unit_spec: unit_spec.clone(),
                        time_basis: "EVENT_TIME".to_owned(),
                        cut_digest: cut.clone(),
                    },
                )
                .expect_err("blank attestation_id must be rejected");
                assert!(
                    matches!(
                        err,
                        ReleaseEvaluationError::InvalidIdentifier {
                            field: "attestationId",
                            ..
                        }
                    ),
                    "expected InvalidIdentifier for attestationId, got {err:?}"
                );
            }

            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.f2.trusted", 1, COMP_DOMAIN_V1, 3, 0, 100);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let mut ledger = build_empty_ledger();
            let mut store = ProtectedWitnessStore::new();
            let query = build_simple_query("dataset.f2.trusted");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "f2-trust");

            let trusted_witness = PriorExposureWitness::new(
                "wit.unrel.trusted",
                "exp.unrel.trusted",
                PriorExposureModeling::UnrelatedToMeasure {
                    attestation_id: "att.trusted.policy.1".to_owned(),
                    attested_by: ISSUER_ID.to_owned(),
                    measure_name: "bonus_minor_units".to_owned(),
                    unit_spec: unit_spec.clone(),
                    time_basis: "EVENT_TIME".to_owned(),
                    cut_digest: cut.clone(),
                },
            )
            .expect("build trusted unrelated witness");
            ledger
                .partition_mut(COMP_DOMAIN_V1)
                .expect("comp v1 partition")
                .append(PriorExposureRecord {
                    exposure_id: "exp.unrel.trusted".to_owned(),
                    domain_id: COMP_DOMAIN_V1.to_owned(),
                    sequence: 1,
                    decision_id: "dec.prior.trusted".to_owned(),
                    audience_id: "audience.partner-summary".to_owned(),
                    policy_id: "policy.f2.trusted".to_owned(),
                    policy_revision: 1,
                    mode: ReleaseMode::FullDisclosure,
                    kind: ExposureKind::FullDisclosure,
                    artifact_name: "prior-unrelated-trusted.ken".to_owned(),
                    byte_digest: "d".repeat(64),
                    witness: WitnessAvailability::Present {
                        witness_digest: trusted_witness.witness_digest().to_owned(),
                    },
                    release_summary: None,
                })
                .expect("append prior exposure");
            store
                .insert(trusted_witness)
                .expect("insert trusted witness");

            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");
            let cell = resolve_cell(
                "cell.f2.trusted.base",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.f2t-1".to_owned(), 20),
                    ("emp.f2t-2".to_owned(), 25),
                    ("emp.f2t-3".to_owned(), 30),
                ],
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "f2-trusted-eval.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.f2.trusted".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut,
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec,
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.f2t.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell,
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate trusted unrelated witness");
            assert_eq!(outcome.verdict(), ReleaseVerdict::Allow);
            assert_eq!(outcome.decision().deny_reasons(), []);
            assert_eq!(outcome.decision().review_reasons(), []);
        }

        /// Oracle: Baker Street F-5 (`RFC 12` §4–§5, `U08` `ingest_prior_exposure_witnesses`):
        /// A prior `ExposureKind::RestrictedAggregate` exposure must not be modeled as
        /// `PriorExposureModeling::DisclosedKnownUnits`; evaluation must block with
        /// `ReleaseVerdict::Review` (`DecisionReason::ExposureWitnessMismatch`), symmetrical
        /// with `UnrelatedToMeasure`.
        #[test]
        fn disclosed_known_units_witness_for_restricted_aggregate_exposure_blocks_with_review() {
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.f5.dku", 1, COMP_DOMAIN_V1, 3, 0, 100);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let mut ledger = build_empty_ledger();
            let mut store = ProtectedWitnessStore::new();
            let cut = "a".repeat(64);
            let query = build_simple_query("dataset.f5.dku");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "f5-dku");

            let mismatched_witness = PriorExposureWitness::new(
                "wit.f5.dku.1",
                "exp.f5.restricted.as.dku",
                PriorExposureModeling::DisclosedKnownUnits {
                    known_units: vec![KnownUnitDisclosure::with_value(
                        ProtectedUnitKey::new(
                            "domain.employee.synthetic",
                            vec![UnitKeyValue::String("emp.f5-other".to_owned())],
                        )
                        .expect("unit key"),
                        10,
                    )],
                    auxiliary_cells: Vec::new(),
                },
            )
            .expect("build DisclosedKnownUnits witness");
            ledger
                .partition_mut(COMP_DOMAIN_V1)
                .expect("comp v1 partition")
                .append(PriorExposureRecord {
                    exposure_id: "exp.f5.restricted.as.dku".to_owned(),
                    domain_id: COMP_DOMAIN_V1.to_owned(),
                    sequence: 1,
                    decision_id: "dec.prior.f5.dku".to_owned(),
                    audience_id: "audience.partner-summary".to_owned(),
                    policy_id: "policy.f5.dku".to_owned(),
                    policy_revision: 1,
                    mode: ReleaseMode::RestrictedAggregate,
                    kind: ExposureKind::RestrictedAggregate {
                        membership_witness_id: "wit.f5.dku.1".to_owned(),
                    },
                    artifact_name: "prior-restricted-as-dku.ken".to_owned(),
                    byte_digest: "e".repeat(64),
                    witness: WitnessAvailability::Present {
                        witness_digest: mismatched_witness.witness_digest().to_owned(),
                    },
                    release_summary: None,
                })
                .expect("append prior restricted aggregate exposure");
            store
                .insert(mismatched_witness)
                .expect("insert mismatched witness");

            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");
            let cell = resolve_cell(
                "cell.f5.dku.base",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.f5-1".to_owned(), 20),
                    ("emp.f5-2".to_owned(), 25),
                    ("emp.f5-3".to_owned(), 30),
                ],
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "f5-dku-eval.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.f5.dku".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut,
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec,
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.f5.dku.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell,
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate mismatched DisclosedKnownUnits witness");
            assert_eq!(outcome.verdict(), ReleaseVerdict::Review);
            assert_eq!(
                outcome.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
            assert!(
                outcome.decision().review_reasons().iter().any(|r| matches!(
                    r,
                    DecisionReason::ExposureWitnessMismatch { exposure_id, .. }
                        if exposure_id == "exp.f5.restricted.as.dku"
                )),
                "expected ExposureWitnessMismatch for RestrictedAggregate modeled as DisclosedKnownUnits, got deny={:?} review={:?}",
                outcome.decision().deny_reasons(),
                outcome.decision().review_reasons()
            );
        }

        /// Oracle: Baker Street F-5 (`RFC 12` §5, `U08` `PriorExposureWitness::new`):
        /// Constructing a `PriorExposureWitness` with duplicate `cell_id`s in either
        /// `RestrictedCells::cells` or `DisclosedKnownUnits::auxiliary_cells` must fail closed
        /// at construction time instead of silently collapsing entries in a `BTreeMap`.
        #[test]
        fn prior_exposure_witness_rejects_duplicate_cell_ids_at_construction() {
            let cut = "f".repeat(64);
            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");

            let cell_a = resolve_cell(
                "cell.dup",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.dup-1".to_owned(), 10),
                    ("emp.dup-2".to_owned(), 20),
                    ("emp.dup-3".to_owned(), 30),
                ],
            );
            let cell_b_same_id = resolve_cell(
                "cell.dup",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.dup-4".to_owned(), 15),
                    ("emp.dup-5".to_owned(), 25),
                    ("emp.dup-6".to_owned(), 35),
                ],
            );
            let cell_distinct = resolve_cell(
                "cell.other",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.dup-4".to_owned(), 15),
                    ("emp.dup-5".to_owned(), 25),
                    ("emp.dup-6".to_owned(), 35),
                ],
            );

            let err_restricted = PriorExposureWitness::new(
                "wit.dup.restricted",
                "exp.dup.restricted",
                PriorExposureModeling::RestrictedCells {
                    cells: vec![cell_a.clone(), cell_b_same_id.clone()],
                    known_units: Vec::new(),
                },
            )
            .expect_err("duplicate cell_id in RestrictedCells must be rejected");
            assert!(
                matches!(
                    &err_restricted,
                    ReleaseEvaluationError::DuplicateCandidateCell { scoped_id }
                        if scoped_id == "prior:exp.dup.restricted:cell.dup"
                ),
                "expected DuplicateCandidateCell for RestrictedCells, got {err_restricted:?}"
            );

            let err_aux = PriorExposureWitness::new(
                "wit.dup.aux",
                "exp.dup.aux",
                PriorExposureModeling::DisclosedKnownUnits {
                    known_units: Vec::new(),
                    auxiliary_cells: vec![cell_a.clone(), cell_b_same_id],
                },
            )
            .expect_err(
                "duplicate cell_id in DisclosedKnownUnits auxiliary_cells must be rejected",
            );
            assert!(
                matches!(
                    &err_aux,
                    ReleaseEvaluationError::DuplicateCandidateCell { scoped_id }
                        if scoped_id == "prior_aux:exp.dup.aux:cell.dup"
                ),
                "expected DuplicateCandidateCell for DisclosedKnownUnits auxiliary_cells, got {err_aux:?}"
            );

            // Distinct cell_ids continue to succeed in both variants.
            let ok_restricted = PriorExposureWitness::new(
                "wit.ok.restricted",
                "exp.ok.restricted",
                PriorExposureModeling::RestrictedCells {
                    cells: vec![cell_a.clone(), cell_distinct.clone()],
                    known_units: Vec::new(),
                },
            );
            assert!(
                ok_restricted.is_ok(),
                "distinct RestrictedCells cell_ids must succeed, got {ok_restricted:?}"
            );

            let ok_aux = PriorExposureWitness::new(
                "wit.ok.aux",
                "exp.ok.aux",
                PriorExposureModeling::DisclosedKnownUnits {
                    known_units: Vec::new(),
                    auxiliary_cells: vec![cell_a, cell_distinct],
                },
            );
            assert!(
                ok_aux.is_ok(),
                "distinct DisclosedKnownUnits auxiliary_cells cell_ids must succeed, got {ok_aux:?}"
            );
        }

        /// Oracle: `CodeRabbit` CR-6 (`RFC 12` §4–§5, `U08` `ingest_prior_exposure_witnesses`):
        /// A `PriorExposureModeling::DisclosedKnownUnits` witness with BOTH empty `known_units`
        /// and empty `auxiliary_cells` must block with `ReleaseVerdict::Review`
        /// (`DecisionReason::ExposureWitnessMismatch`), even for a non-`RestrictedAggregate`
        /// prior exposure (such as `ExposureKind::FullDisclosure`).
        #[test]
        fn empty_disclosed_known_units_witness_for_full_disclosure_blocks_with_review() {
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.cr6.empty", 1, COMP_DOMAIN_V1, 3, 0, 100);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let mut ledger = build_empty_ledger();
            let mut store = ProtectedWitnessStore::new();
            let cut = "a".repeat(64);
            let query = build_simple_query("dataset.cr6.empty");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "cr6-empty");

            let empty_dku_witness = PriorExposureWitness::new(
                "wit.cr6.empty.dku",
                "exp.cr6.empty.dku",
                PriorExposureModeling::DisclosedKnownUnits {
                    known_units: Vec::new(),
                    auxiliary_cells: Vec::new(),
                },
            )
            .expect("build empty DisclosedKnownUnits witness");
            ledger
                .partition_mut(COMP_DOMAIN_V1)
                .expect("comp v1 partition")
                .append(PriorExposureRecord {
                    exposure_id: "exp.cr6.empty.dku".to_owned(),
                    domain_id: COMP_DOMAIN_V1.to_owned(),
                    sequence: 1,
                    decision_id: "dec.prior.cr6.empty".to_owned(),
                    audience_id: "audience.partner-summary".to_owned(),
                    policy_id: "policy.cr6.empty".to_owned(),
                    policy_revision: 1,
                    mode: ReleaseMode::FullDisclosure,
                    kind: ExposureKind::FullDisclosure,
                    artifact_name: "prior-empty-dku.ken".to_owned(),
                    byte_digest: "c".repeat(64),
                    witness: WitnessAvailability::Present {
                        witness_digest: empty_dku_witness.witness_digest().to_owned(),
                    },
                    release_summary: None,
                })
                .expect("append prior full disclosure exposure");
            store
                .insert(empty_dku_witness)
                .expect("insert empty DisclosedKnownUnits witness");

            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");
            let cell = resolve_cell(
                "cell.cr6.base",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.cr6-1".to_owned(), 20),
                    ("emp.cr6-2".to_owned(), 25),
                    ("emp.cr6-3".to_owned(), 30),
                ],
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "cr6-empty-eval.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cr6.empty".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&staged),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut,
                    measure_name: "bonus_minor_units".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec,
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.cr6.base",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell,
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate empty DisclosedKnownUnits witness");
            assert_eq!(outcome.verdict(), ReleaseVerdict::Review);
            assert_eq!(
                outcome.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
            assert!(
                outcome.decision().review_reasons().iter().any(|r| matches!(
                    r,
                    DecisionReason::ExposureWitnessMismatch { exposure_id, .. }
                        if exposure_id == "exp.cr6.empty.dku"
                )),
                "expected ExposureWitnessMismatch for empty DisclosedKnownUnits witness, got deny={:?} review={:?}",
                outcome.decision().deny_reasons(),
                outcome.decision().review_reasons()
            );
        }

        /// Oracle: `CodeRabbit` CR-7 (`RFC 12` §2, §6, `U08` `verify_staged_candidate_bindings`):
        /// Staging `C1` for `Q1` (`ORDER BY display_name ASC LIMIT 1`) and evaluating `Q2`
        /// (`ORDER BY display_name DESC LIMIT 1`) on the exact same dataset (identical
        /// `disclosure_inventory_digest` but distinct `query_ir_digest`) must return
        /// `ReleaseVerdict::Deny` with `DecisionReason::StagedCandidateBindingMismatch`.
        #[test]
        fn staged_candidate_from_different_sort_direction_same_inventory_denied_by_query_ir_digest()
        {
            let pair = load_dc03_catalog_pair();
            let catalog_pair = CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair");
            let effective_interval =
                EffectiveInterval::new(INTERVAL_START, INTERVAL_END).expect("effective interval");
            let public_grant = ReleaseGrant {
                grant_id: "grant.cr7.public.allow".to_owned(),
                effect: GrantEffect::Allow,
                effective_interval,
                mode: ReleaseMode::PublicMaterial,
                principals: BTreeSet::from(["analyst.alice".to_owned()]),
                audience: "audience.public-web".to_owned(),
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
            };
            let policy = ReleasePolicy::from_spec(ReleasePolicySpec {
                version: "ken.release-policy/v1".to_owned(),
                policy_id: "policy.cr7.sort".to_owned(),
                revision: 1,
                issuer: ISSUER_ID.to_owned(),
                effective_interval,
                permitted_principals: BTreeSet::from(["analyst.alice".to_owned()]),
                permitted_audiences: BTreeSet::from(["audience.public-web".to_owned()]),
                permitted_purposes: BTreeSet::from(["purpose.public-report".to_owned()]),
                permitted_destinations: BTreeSet::from(["dest.public-cdn".to_owned()]),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
                catalog_pair,
                provider_namespaces: BTreeSet::from(["parley.synthetic".to_owned()]),
                permitted_cut_scopes: BTreeSet::from(["ClinicRoster".to_owned()]),
                unit_of_protection: None,
                identity_domains: BTreeSet::new(),
                exportable_fields: BTreeSet::from(["display_name".to_owned()]),
                exportable_relationships: BTreeSet::new(),
                permitted_transformations: BTreeSet::from([
                    "identity".to_owned(),
                    "rename".to_owned(),
                    "sort".to_owned(),
                    "limit".to_owned(),
                ]),
                permitted_operations: BTreeSet::from(["export_bundle".to_owned()]),
                permitted_output_shapes: BTreeSet::from(["bundle.portable/v2".to_owned()]),
                permitted_templates: BTreeSet::from(["template.ken-v2/v1".to_owned()]),
                auxiliary_knowledge_assumptions: BTreeSet::new(),
                composition_domain: PUBLIC_DOMAIN.to_owned(),
                restricted_aggregate: None,
                protected_facts: BTreeSet::new(),
                review_triggers: BTreeSet::new(),
                analysis_limits: default_analysis_limits(),
                field_classifications: BTreeMap::from([(
                    "display_name".to_owned(),
                    FieldClassification::Public,
                )]),
                grants: vec![public_grant],
            })
            .expect("build CR-7 policy");
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let ledger = build_empty_ledger();
            let store = ProtectedWitnessStore::new();
            let mut auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::PublicMaterial,
                "audience.public-web",
                "purpose.public-report",
                "dest.public-cdn",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            auth_req.requested_transformations = BTreeSet::from([
                "identity".to_owned(),
                "rename".to_owned(),
                "sort".to_owned(),
                "limit".to_owned(),
            ]);
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.public-web",
                "cr7-sort-swap.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let build_sorted_limit_query = |direction: SortDirection| CandidateQuerySpec {
                dataset_id: "dataset.cr7.shared".to_owned(),
                query: QueryIr {
                    version: DATA_QUERY_IR_VERSION.to_owned(),
                    numeric_profile: EXACT_PROFILE_ID.to_owned(),
                    execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                    parameters: BTreeMap::new(),
                    root: QueryNode::Limit {
                        input: Box::new(QueryNode::Sort {
                            input: Box::new(QueryNode::Project {
                                input: Box::new(QueryNode::Scan {
                                    relation: RelationRef {
                                        layer: Layer::Silver,
                                        name: "ClinicRoster".to_owned(),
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
                            }),
                            keys: vec![SortKey {
                                expr: Expr::Field {
                                    field_id: "display_name".to_owned(),
                                    semantic_type: SemanticType::String,
                                },
                                direction,
                                nulls: NullsOrder::Last,
                            }],
                        }),
                        count: 1,
                    },
                },
                hidden_joins: Vec::new(),
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };

            let q_asc = build_sorted_limit_query(SortDirection::Asc);
            let q_desc = build_sorted_limit_query(SortDirection::Desc);

            // Confirm the two queries genuinely share the exact same disclosure inventory digest
            // while carrying distinct query_ir_digests (making inventory-only checks insufficient).
            let classifier = DisclosureClassifier::new();
            let d_asc = classifier
                .evaluate(
                    &pair,
                    &authorizer,
                    &auth_req,
                    &q_asc,
                    &DisclosureContext::default(),
                )
                .expect("classify ASC query");
            let d_desc = classifier
                .evaluate(
                    &pair,
                    &authorizer,
                    &auth_req,
                    &q_desc,
                    &DisclosureContext::default(),
                )
                .expect("classify DESC query");
            assert_eq!(
                d_asc.inventory().inventory_digest(),
                d_desc.inventory().inventory_digest(),
                "ASC and DESC queries on identical dataset must collide on disclosure_inventory_digest"
            );
            assert_ne!(
                d_asc.query_ir_digest(),
                d_desc.query_ir_digest(),
                "ASC and DESC queries must have distinct query_ir_digests"
            );

            let c_asc =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &q_asc, "cr7-asc");

            // Control: evaluating Q_ASC with C_ASC allows release.
            let ok_outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cr7.match".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&q_asc),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from(["1".repeat(64)]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&c_asc),
                restricted_composition: None,
                cross_policy_comparison: None,
            })
            .expect("evaluate matching ASC query");
            assert_eq!(ok_outcome.verdict(), ReleaseVerdict::Allow);

            // Attack: evaluate Q_DESC while presenting C_ASC staged for Q_ASC.
            let swapped_outcome = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cr7.swap".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&q_desc),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from(["1".repeat(64)]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: None,
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&c_asc),
                restricted_composition: None,
                cross_policy_comparison: None,
            })
            .expect("evaluate swapped DESC query with ASC candidate");
            assert_eq!(swapped_outcome.verdict(), ReleaseVerdict::Deny);
            assert_eq!(
                swapped_outcome.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE
                }
            );
            assert!(
                swapped_outcome
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::StagedCandidateBindingMismatch { .. })),
                "expected StagedCandidateBindingMismatch for ASC vs DESC query swap, got deny={:?} review={:?}",
                swapped_outcome.decision().deny_reasons(),
                swapped_outcome.decision().review_reasons()
            );
        }

        /// Oracle: `CodeRabbit` CR-8 (`RFC 12` §2, §4, `U08` `evaluate_mode_composition`):
        /// Staged projected output cells must correspond 1-to-1 with composed checked maps
        /// in `restricted_composition` BEFORE residual analysis. Staging a clinic projection
        /// with total `30` while supplying a composed `comp_input` cell summing to `60`
        /// (whether unanchored or anchored to a different cell), or passing extra/missing
        /// cells, must fail closed with `ReleaseVerdict::Deny`
        /// (`DecisionReason::StagedCandidateBindingMismatch`) and emit no residual report.
        #[test]
        fn staged_projection_mismatched_composed_cell_total_and_missing_extra_cells_denied() {
            let pair = load_dc03_catalog_pair();
            let policy = build_clinic_projection_policy(&pair, "policy.cr8.cellbind");
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let ledger = build_empty_ledger();
            let store = ProtectedWitnessStore::new();
            let cut = "8".repeat(64);
            let query = build_clinic_agg_query("dataset.cr8.clinic");
            let auth_req = ReleaseAuthRequest {
                policy_id: policy.policy_id().to_owned(),
                policy_revision: policy.revision(),
                principal: "analyst.alice".to_owned(),
                audience: "audience.partner-summary".to_owned(),
                purpose: "purpose.partner-aggregate".to_owned(),
                destination: "dest.partner-sftp".to_owned(),
                operation: "export_bundle".to_owned(),
                catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                    .expect("catalog pair"),
                provider_namespace: "parley.synthetic".to_owned(),
                scope: "ClinicRoster".to_owned(),
                mode: ReleaseMode::RestrictedAggregate,
                requested_fields: BTreeSet::from([
                    "display_name".to_owned(),
                    "visit_count".to_owned(),
                ]),
                requested_relationships: BTreeSet::new(),
                requested_transformations: BTreeSet::from([
                    "identity".to_owned(),
                    "group_key".to_owned(),
                    "agg_sum".to_owned(),
                ]),
                output_shape: "bundle.portable/v2".to_owned(),
                template: "template.ken-v2/v1".to_owned(),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
                evaluated_at_epoch_secs: EVAL_EPOCH_SECS,
                query_access: QueryAccessState::Established,
                session_export: SessionExportState::Authorized,
                overlap_resolution: OverlapResolution::Resolved,
                history_availability: HistoryAvailability::Available,
                active_review_triggers: BTreeSet::new(),
            };

            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");
            // Cell matching the staged Clinic North total = 30 (10 + 10 + 10).
            let cell_30 = resolve_cell(
                "cell.cr8.clinic.30",
                &cut,
                "total_visits",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.c8-1".to_owned(), 10),
                    ("emp.c8-2".to_owned(), 10),
                    ("emp.c8-3".to_owned(), 10),
                ],
            );
            // Tampered cell summing to 60 (20 + 20 + 20) instead of staged total 30.
            let cell_60 = resolve_cell(
                "cell.cr8.clinic.60",
                &cut,
                "total_visits",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.c8-1".to_owned(), 20),
                    ("emp.c8-2".to_owned(), 20),
                    ("emp.c8-3".to_owned(), 20),
                ],
            );

            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "cr8-cellbind.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            // (1) Unanchored clinic projection (total 30) paired with comp_input total 60 -> Deny.
            let (unanchored_proj, unanchored_cand) = build_clinic_projected_stage(
                &pair,
                &authorizer,
                &policy,
                &auth_req,
                &query,
                &cut,
                BTreeMap::new(),
            );
            let unanchored_res = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cr8.unanchored.60".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: Some(&unanchored_proj),
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&unanchored_cand),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "total_visits".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.cr8.60",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_60.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate unanchored projection with tampered total 60");
            assert_eq!(unanchored_res.verdict(), ReleaseVerdict::Deny);
            assert!(
                unanchored_res.residual_report().is_none(),
                "mismatched staged projection must short-circuit BEFORE residual analysis"
            );
            assert!(
                unanchored_res
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::StagedCandidateBindingMismatch { .. })),
                "expected StagedCandidateBindingMismatch for unanchored total-30 vs composed-60, got deny={:?} review={:?}",
                unanchored_res.decision().deny_reasons(),
                unanchored_res.decision().review_reasons()
            );

            // (2) Anchored clinic projection (total 30, anchored to cell_30) paired with:
            //     (a) tampered cell_60 -> Deny
            //     (b) extra cell (cell_30 + cell_60) -> Deny
            //     (c) matching cell_30 -> Allow
            let anchors = BTreeMap::from([(
                BTreeMap::from([(
                    "display_name".to_owned(),
                    ProjectedScalar::String("Clinic North".to_owned()),
                )]),
                CheckedCellAnchor::from_checked_cell(&cell_30),
            )]);
            let checked = execute_clinic_checked(&pair, &cut, &query.query);
            let disclosure = DisclosureClassifier::new()
                .evaluate(
                    &pair,
                    &authorizer,
                    &auth_req,
                    &query,
                    &DisclosureContext::default(),
                )
                .expect("classify anchored clinic query");
            let public_query = unanchored_proj.projected_claim().public_query.clone();
            let ProjectionOutcome::Staged(anchored_proj) =
                build_projected_claim(&ProjectionRequest {
                    private_source: &checked,
                    disclosure_decision: &disclosure,
                    release_mode: ReleaseMode::RestrictedAggregate,
                    spec: ProjectionSpec {
                        public_relation: "ClinicSummaryPublic".to_owned(),
                        approved_labels: vec![ApprovedColumnSpec {
                            source_field: "display_name".to_owned(),
                            public_label: "display_name".to_owned(),
                            semantic_type: SemanticType::String,
                        }],
                        approved_measures: vec![ApprovedColumnSpec {
                            source_field: "total_visits".to_owned(),
                            public_label: "total_visits".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }],
                        approved_cell_keys: None,
                        require_all_approved_cells: false,
                        checked_cell_anchors: anchors,
                        public_query,
                    },
                    target: PublicationTarget::RestrictedAggregateReport,
                    branch_provenance: None,
                    limits: default_analysis_limits(),
                    exec_budget: ExactBudget::default(),
                })
                .expect("build anchored projection")
            else {
                panic!("expected Staged anchored clinic projection");
            };
            let anchored_bundle =
                build_bundle_v2_from_staged_projection(&anchored_proj, BundleLimitsV2::default())
                    .expect("build anchored bundle");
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
            let StagingOutcome::Staged(anchored_cand) = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &disclosure,
                staged_projection: Some(&anchored_proj),
                bundle: &anchored_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage anchored projection") else {
                panic!("expected Staged anchored candidate");
            };

            // (2a) Anchored total 30 vs composed total 60 -> Deny before residual analysis.
            let tampered_60 = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cr8.anchored.60".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: Some(&anchored_proj),
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&anchored_cand),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "total_visits".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.cr8.tampered.60",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_60.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate anchored projection with tampered cell_60");
            assert_eq!(tampered_60.verdict(), ReleaseVerdict::Deny);
            assert!(tampered_60.residual_report().is_none());
            assert!(
                tampered_60
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::StagedCandidateBindingMismatch { .. }))
            );

            // (2b) Extra un-staged cell in comp_input -> Deny before residual analysis.
            let extra_cell = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cr8.anchored.extra".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: Some(&anchored_proj),
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&anchored_cand),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "total_visits".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![
                        CandidateCellComponent::from_checked(
                            "comp.cr8.30",
                            CandidateCellRole::Baseline,
                            BranchValueBasis::FrozenContributions,
                            cell_30.clone(),
                        ),
                        CandidateCellComponent::from_checked(
                            "comp.cr8.extra",
                            CandidateCellRole::ComparisonRight,
                            BranchValueBasis::FrozenContributions,
                            cell_60,
                        ),
                    ],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate anchored projection with extra composed cell");
            assert_eq!(extra_cell.verdict(), ReleaseVerdict::Deny);
            assert!(extra_cell.residual_report().is_none());
            assert!(
                extra_cell
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::StagedCandidateBindingMismatch { .. }))
            );

            // (2c) Missing cell: anchored projection has 1 cell, comp_input supplies only an AuxiliaryTotal
            // (0 non-auxiliary candidate cells matching the staged output cell) -> Deny before residual analysis.
            let missing_cell = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cr8.anchored.missing".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: Some(&anchored_proj),
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&anchored_cand),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut.clone(),
                    measure_name: "total_visits".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec: unit_spec.clone(),
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.cr8.aux.only",
                        CandidateCellRole::AuxiliaryTotal,
                        BranchValueBasis::FrozenContributions,
                        cell_30.clone(),
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate anchored projection with missing output cell");
            assert_eq!(missing_cell.verdict(), ReleaseVerdict::Deny);
            assert!(missing_cell.residual_report().is_none());
            assert!(
                missing_cell
                    .decision()
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, DecisionReason::StagedCandidateBindingMismatch { .. }))
            );

            // (2d) Positive control: exact 1-to-1 anchored cell_30 matches staged total 30 -> Allow.
            let matched = evaluate_release(&ReleaseEvaluationRequest {
                request_id: "req.cr8.anchored.ok".to_owned(),
                package_id: None,
                auth_request: &auth_req,
                authorizer: &authorizer,
                catalog_pair: &pair,
                candidate_queries: std::slice::from_ref(&query),
                auxiliary_associations: &[],
                trusted_association_labels: &BTreeMap::new(),
                coverage: established_coverage(),
                source_cut_digests: BTreeSet::from([cut.clone()]),
                parent_artifact_digest: None,
                scenario_digest: None,
                overlay_digest: None,
                branch_receipt_digest: None,
                staged_projection: Some(&anchored_proj),
                history_index: &index,
                history_ledger: &ledger,
                history_request: &history_req,
                witness_store: &store,
                staged_candidate: StagedCandidateInput::Staged(&anchored_cand),
                restricted_composition: Some(&RestrictedCompositionInput {
                    cut_digest: cut,
                    measure_name: "total_visits".to_owned(),
                    time_basis: "EVENT_TIME".to_owned(),
                    unit_spec,
                    candidate_cells: vec![CandidateCellComponent::from_checked(
                        "comp.cr8.match.30",
                        CandidateCellRole::Baseline,
                        BranchValueBasis::FrozenContributions,
                        cell_30,
                    )],
                    additional_known_units: Vec::new(),
                }),
                cross_policy_comparison: None,
            })
            .expect("evaluate matching anchored projection");
            assert_eq!(matched.verdict(), ReleaseVerdict::Allow);
            assert!(matched.residual_report().is_some());
        }

        /// Oracle: `CodeRabbit` CR-5 (`RFC 12` §4–§5, `U08` `ingest_prior_exposure_witnesses`):
        /// A `PriorExposureModeling::UnrelatedToMeasure` attestation issued by a trusted policy
        /// issuer must bind the assessed `measure_name`, `unit_spec`, `time_basis`, and
        /// `cut_digest`; an attestation scoped to a different measure, protection unit, time
        /// basis, or population cut must NOT exempt the exposure and must block with
        /// `ReleaseVerdict::Review` (`DecisionReason::ExposureWitnessMismatch`).
        #[test]
        fn unrelated_to_measure_witness_mismatched_scope_blocks_with_review() {
            let pair = load_dc03_catalog_pair();
            let policy = build_policy(&pair, "policy.cr5.scope", 1, COMP_DOMAIN_V1, 3, 0, 100);
            let authorizer = build_authorizer(vec![policy.clone()]);
            let index = build_overlap_index();
            let cut = "c".repeat(64);
            let other_cut = "9".repeat(64);
            let query = build_simple_query("dataset.cr5.scope");
            let auth_req = build_auth_request(
                &pair,
                &policy,
                ReleaseMode::RestrictedAggregate,
                "audience.partner-summary",
                "purpose.partner-aggregate",
                "dest.partner-sftp",
                "bundle.portable/v2",
                "template.ken-v2/v1",
            );
            let staged =
                stage_ken_candidate(&pair, &authorizer, &policy, &auth_req, &query, "cr5-scope");
            let unit_spec = ProtectionUnitSpec::new(
                "domain.employee.synthetic",
                vec!["employee_id".to_owned()],
            )
            .expect("unit spec");
            let other_unit_spec =
                ProtectionUnitSpec::new("domain.worker", vec!["worker_id".to_owned()])
                    .expect("other unit spec");
            let bounds = ExactContributionBounds::new(0, 100).expect("bounds");
            let cell = resolve_cell(
                "cell.cr5.base",
                &cut,
                "bonus_minor_units",
                "EVENT_TIME",
                &unit_spec,
                3,
                bounds,
                &[
                    ("emp.c5-1".to_owned(), 20),
                    ("emp.c5-2".to_owned(), 25),
                    ("emp.c5-3".to_owned(), 30),
                ],
            );
            let history_req = HistoryQueryRequest::from_policy(
                &policy,
                "audience.partner-summary",
                "cr5-scope-eval.ken",
                HistoryWatermarkCheck::LedgerOnly,
            );

            let mismatched_cases = [
                (
                    "different-measure",
                    "salary_minor_units",
                    unit_spec.clone(),
                    "EVENT_TIME",
                    cut.clone(),
                ),
                (
                    "different-unit",
                    "bonus_minor_units",
                    other_unit_spec,
                    "EVENT_TIME",
                    cut.clone(),
                ),
                (
                    "different-time-basis",
                    "bonus_minor_units",
                    unit_spec.clone(),
                    "POSTING_TIME",
                    cut.clone(),
                ),
                (
                    "different-population-cut",
                    "bonus_minor_units",
                    unit_spec.clone(),
                    "EVENT_TIME",
                    other_cut,
                ),
            ];

            for (label, att_measure, att_unit, att_time, att_cut) in mismatched_cases {
                let mut ledger = build_empty_ledger();
                let mut store = ProtectedWitnessStore::new();
                let exp_id = format!("exp.cr5.{label}");
                let witness = PriorExposureWitness::new(
                    format!("wit.cr5.{label}"),
                    exp_id.clone(),
                    PriorExposureModeling::UnrelatedToMeasure {
                        attestation_id: format!("att.cr5.{label}"),
                        attested_by: ISSUER_ID.to_owned(),
                        measure_name: att_measure.to_owned(),
                        unit_spec: att_unit,
                        time_basis: att_time.to_owned(),
                        cut_digest: att_cut,
                    },
                )
                .expect("build mismatched-scope UnrelatedToMeasure witness");
                ledger
                    .partition_mut(COMP_DOMAIN_V1)
                    .expect("comp v1 partition")
                    .append(PriorExposureRecord {
                        exposure_id: exp_id.clone(),
                        domain_id: COMP_DOMAIN_V1.to_owned(),
                        sequence: 1,
                        decision_id: format!("dec.prior.cr5.{label}"),
                        audience_id: "audience.partner-summary".to_owned(),
                        policy_id: "policy.cr5.scope".to_owned(),
                        policy_revision: 1,
                        mode: ReleaseMode::FullDisclosure,
                        kind: ExposureKind::FullDisclosure,
                        artifact_name: format!("prior-cr5-{label}.ken"),
                        byte_digest: "d".repeat(64),
                        witness: WitnessAvailability::Present {
                            witness_digest: witness.witness_digest().to_owned(),
                        },
                        release_summary: None,
                    })
                    .expect("append prior exposure");
                store.insert(witness).expect("insert witness");

                let outcome = evaluate_release(&ReleaseEvaluationRequest {
                    request_id: format!("req.cr5.{label}"),
                    package_id: None,
                    auth_request: &auth_req,
                    authorizer: &authorizer,
                    catalog_pair: &pair,
                    candidate_queries: std::slice::from_ref(&query),
                    auxiliary_associations: &[],
                    trusted_association_labels: &BTreeMap::new(),
                    coverage: established_coverage(),
                    source_cut_digests: BTreeSet::from([cut.clone()]),
                    parent_artifact_digest: None,
                    scenario_digest: None,
                    overlay_digest: None,
                    branch_receipt_digest: None,
                    staged_projection: None,
                    history_index: &index,
                    history_ledger: &ledger,
                    history_request: &history_req,
                    witness_store: &store,
                    staged_candidate: StagedCandidateInput::Staged(&staged),
                    restricted_composition: Some(&RestrictedCompositionInput {
                        cut_digest: cut.clone(),
                        measure_name: "bonus_minor_units".to_owned(),
                        time_basis: "EVENT_TIME".to_owned(),
                        unit_spec: unit_spec.clone(),
                        candidate_cells: vec![CandidateCellComponent::from_checked(
                            "comp.cr5.base",
                            CandidateCellRole::Baseline,
                            BranchValueBasis::FrozenContributions,
                            cell.clone(),
                        )],
                        additional_known_units: Vec::new(),
                    }),
                    cross_policy_comparison: None,
                })
                .expect("evaluate mismatched-scope UnrelatedToMeasure");
                assert_eq!(
                    outcome.verdict(),
                    ReleaseVerdict::Review,
                    "case {label}: mismatched UnrelatedToMeasure scope must block with Review"
                );
                assert!(
                    outcome.decision().review_reasons().iter().any(|r| matches!(
                        r,
                        DecisionReason::ExposureWitnessMismatch { exposure_id, .. }
                            if exposure_id == &exp_id
                    )),
                    "case {label}: expected ExposureWitnessMismatch, got deny={:?} review={:?}",
                    outcome.decision().deny_reasons(),
                    outcome.decision().review_reasons()
                );
            }
        }
    }
}
