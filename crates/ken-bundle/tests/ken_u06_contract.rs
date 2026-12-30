//! Contract tests for `U06` — Rebuild a distributable claim from approved cells
//! (`RFC 12` §3, `ADR 0003`, `ADR 0004`, `DC02`).
//!
//! Structured into `ken_u06_contract::golden` and `ken_u06_contract::boundary` so
//! `cargo test --test ken_u06_contract`, `cargo test ken_u06_contract::golden`, and
//! `cargo test ken_u06_contract::boundary` execute the exact acceptance probes for
//! `flyingrobots/ken#111`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_u06_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_bundle::publisher::{
        AnalysisLimits, ApprovedColumnSpec, AuthorizedPublicParentRef, AuxiliaryAssociation,
        CandidateQuerySpec, CatalogPairBinding, CellResolutionRequest, CheckedCellAnchor,
        ContributionRecord, DisclosureClassifier, DisclosureContext, DisclosureDecision,
        ExactContributionBounds, HistoryAvailability, IndependentSummaryAssessment,
        OverlapResolution, ParentLinkDisposition, PreaggregationMode, PrivateBranchProvenance,
        ProjectedAggregateCut, ProjectedCell, ProjectedClaim, ProjectedPublicationKind,
        ProjectedScalar, ProjectionError, ProjectionOutcome, ProjectionReason, ProjectionRequest,
        ProjectionSpec, ProtectionUnitSpec, PublicColumnRole, PublicColumnSchema,
        PublicReleaseStatus, PublicationTarget, QueryAccessState, RELEASE_BLOCKED_CODE,
        ReleaseAuthRequest, ReleaseAuthorizer, ReleaseMode, ReleaseVerdict, SessionExportState,
        SourceFanout, SourceFieldRef, StableReference, StableReferenceKind, SurfaceAttachment,
        SurfaceKind, TrustedPolicyRegistry, UnitKeyValue, UnitMapping, UnitResolutionOutcome,
        build_projected_claim, parse_release_policy_json, replay_projected_claim,
        replay_projected_claim_bytes, resolve_cell_contributions,
    };
    use ken_canon::{ExactInt, canonicalize_value_jcs};
    use ken_catalog::{CheckedCatalogPair, EvidenceRole, load_checked_catalog_pair_json};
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
        CheckedDispatchContracts, CheckedDispatchRequest, CheckedExecutionResult,
        CounterfactualOverlay, ExecContext, ExecutionMetadata, InMemoryCutProvider, Row, Value,
        execute_checked, rehearse_counterfactual,
    };
    use ken_numeric::{
        EXACT_PROFILE_ID, ExactBigInt, ExactBudget, ExactTracker, NumericProfile,
        profile_digest_hex,
    };
    use serde::Deserialize;
    use serde_json::{Value as JsonValue, json};

    const PROVIDER_KIND: &str = "parley-vous";
    const NAMESPACE: &str = "parley.synthetic";
    const RESOLVER_VERSION: &str = "ken.resolver/v1";
    const ISSUER_ID: &str = "ken.trusted-attester/v1";
    const VERIFIER_PROFILE_ID: &str = "ken.verifier/v1";
    const ADMISSION_POLICY_DIGEST: &str =
        "6666666666666666666666666666666666666666666666666666666666666666";
    const POPULATION_SCOPE: &str = "relation=PrivatePayroll;layer=silver";
    const VALID_FROM: &str = "2026-01-01T00:00:00Z";
    const VALID_UNTIL: &str = "2026-12-31T23:59:59Z";
    const AUDIENCE_RESTRICTED: &str = "audience.partner-summary";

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
    struct FixtureFile {
        public_inputs: FixturePublicInputs,
        paired_histories: FixturePairedHistories,
        branch_boundary: FixtureBranchBoundary,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixturePublicInputs {
        public_relation: String,
        numeric_profile: String,
        execution_profile: String,
        approved_labels: Vec<FixtureColumn>,
        approved_measures: Vec<FixtureColumn>,
        expected_grand_total_cents: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureColumn {
        source_field: String,
        public_label: String,
        semantic_type: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixturePairedHistories {
        history_alpha: FixturePrivateHistory,
        history_beta: FixturePrivateHistory,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixturePrivateHistory {
        label: String,
        cut_digest: String,
        witness_segment_prefix: String,
        issuer_key_id: String,
        issuer_secret_hex: String,
        invocation_id: String,
        physical_plan_id: String,
        elapsed_ms: u64,
        cache_hit: bool,
        admitted_at: String,
        dispatched_at: String,
        private_note: String,
        records: Vec<FixturePrivateRecord>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixturePrivateRecord {
        grain_id: String,
        employee_id: String,
        department: String,
        quarter: String,
        amount_cents: i128,
        evidence_ref: String,
        internal_code: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureBranchBoundary {
        private_parent_cut_digest: String,
        private_parent_derivation_digest: String,
        private_overlay_digest: String,
        private_scenario_id: String,
        private_branch_note: String,
        parent_reference_domain: String,
    }

    fn load_fixture() -> FixtureFile {
        let path = repo_root().join("fixtures/publisher/dc02_projected_claim_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc02_projected_claim_cases.json");
        serde_json::from_str(&raw).expect("parse dc02_projected_claim_cases.json")
    }

    fn default_limits() -> AnalysisLimits {
        AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 1_048_576,
            max_work_steps: 200_000,
        }
    }

    fn parse_semantic_type(s: &str) -> SemanticType {
        match s {
            "string" => SemanticType::String,
            "exact_int" => SemanticType::ExactInt,
            "bool" => SemanticType::Bool,
            other => panic!("unexpected semantic type in fixture: {other}"),
        }
    }

    fn synthetic_payroll_catalog_pair() -> CheckedCatalogPair {
        let base = json!({
            "format": "wesley-data-catalog/v2",
            "semanticProfile": "ken.semantic/v1",
            "numericProfiles": ["bunny.exact/v1", "ken.binary64.finite/v1"],
            "lawIds": ["D01", "D02", "D03", "D04", "D05", "D06", "S01"],
            "relations": [
                {
                    "name": "PrivatePayroll",
                    "layer": "silver",
                    "grain": ["grain_id", "department", "quarter"],
                    "fields": [
                        {
                            "id": "grain_id",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "Identifier",
                                "unit": "unitless",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "employee_id",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "Identifier",
                                "unit": "unitless",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "department",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "Dimension",
                                "unit": "unitless",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "quarter",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "Dimension",
                                "unit": "unitless",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "payroll_total_cents",
                            "physicalType": "Int64",
                            "semanticType": {
                                "quantityKind": "Money",
                                "unit": "USD_CENTS",
                                "currency": "USD",
                                "temporalRole": null,
                                "law": "SUM",
                                "additiveAcross": ["grain_id", "department", "quarter"],
                                "zeroDenominator": null
                            }
                        },
                        {
                            "id": "internal_code",
                            "physicalType": "String",
                            "semanticType": {
                                "quantityKind": "Identifier",
                                "unit": "unitless",
                                "currency": null,
                                "temporalRole": null,
                                "law": "NON_ADDITIVE",
                                "additiveAcross": [],
                                "zeroDenominator": null
                            }
                        }
                    ]
                }
            ]
        });
        let base_str = serde_json::to_string(&base).expect("serialize base catalog");
        let parsed_base = ken_catalog::load_catalog_v2_json(&base_str).expect("parse base catalog");
        let base_digest =
            ken_catalog::catalog_digest_hex(&parsed_base).expect("digest base catalog");

        let companion = json!({
            "format": "ken.evidence-catalog/v1",
            "baseCatalogDigest": base_digest,
            "relations": {
                "PrivatePayroll": {
                    "privacyUnit": {
                        "domain": "domain.employee.synthetic",
                        "key": ["employee_id"]
                    },
                    "fields": {
                        "grain_id": {
                            "nullable": false,
                            "domain": "domain.grain.synthetic",
                            "roles": ["direct"]
                        },
                        "employee_id": {
                            "nullable": false,
                            "domain": "domain.employee.synthetic",
                            "roles": ["direct"]
                        },
                        "department": {
                            "nullable": false,
                            "domain": null,
                            "roles": ["public"]
                        },
                        "quarter": {
                            "nullable": false,
                            "domain": null,
                            "roles": ["public"]
                        },
                        "payroll_total_cents": {
                            "nullable": false,
                            "domain": null,
                            "roles": ["sensitive"]
                        },
                        "internal_code": {
                            "nullable": false,
                            "domain": "domain.internal-code.synthetic",
                            "roles": ["direct"]
                        }
                    }
                }
            },
            "relationships": {}
        });
        let companion_str = serde_json::to_string(&companion).expect("serialize companion");
        load_checked_catalog_pair_json(&base_str, &companion_str).expect("load catalog pair")
    }

    fn payroll_relation_metas() -> BTreeMap<String, RelationMeta> {
        let mut fields = BTreeMap::new();
        for id in [
            "grain_id",
            "employee_id",
            "department",
            "quarter",
            "internal_code",
        ] {
            fields.insert(
                id.to_owned(),
                FieldMeta {
                    field_id: id.to_owned(),
                    quantity_kind: "dimension".to_owned(),
                    unit: "unitless".to_owned(),
                    currency: None,
                    temporal_role: None,
                    law: MeasureLaw::NonAdditive,
                    additive_across: BTreeSet::new(),
                },
            );
        }
        fields.insert(
            "payroll_total_cents".to_owned(),
            FieldMeta {
                field_id: "payroll_total_cents".to_owned(),
                quantity_kind: "money".to_owned(),
                unit: "USD_CENTS".to_owned(),
                currency: Some("USD".to_owned()),
                temporal_role: None,
                law: MeasureLaw::Sum,
                additive_across: BTreeSet::from([
                    "grain_id".to_owned(),
                    "department".to_owned(),
                    "quarter".to_owned(),
                ]),
            },
        );
        BTreeMap::from([(
            "PrivatePayroll".to_owned(),
            RelationMeta {
                name: "PrivatePayroll".to_owned(),
                grain: vec![
                    "grain_id".to_owned(),
                    "department".to_owned(),
                    "quarter".to_owned(),
                ],
                fields,
            },
        )])
    }

    fn synthetic_policy_with_options(
        pair: &CheckedCatalogPair,
        audience: &str,
        mode_wire: &str,
        department_class: &str,
        allowed_fields: &[&str],
    ) -> ReleaseAuthorizer {
        let grant_json = json!({
            "grantId": format!("grant-{mode_wire}-{audience}"),
            "effect": "allow",
            "effectiveInterval": {
                "notBeforeEpochSecs": 1_767_225_600,
                "notAfterEpochSecs": 1_798_761_600
            },
            "mode": mode_wire,
            "principals": ["analyst.alice"],
            "audience": audience,
            "purpose": "purpose.restricted-summary",
            "destination": "dest.partner-drop",
            "operations": ["export_summary"],
            "catalogPair": {
                "baseCatalogDigest": pair.base_digest(),
                "sidecarDigest": pair.companion_digest()
            },
            "scopes": ["PrivatePayroll"],
            "allowedFields": allowed_fields,
            "allowedRelationships": [],
            "allowedOutputShapes": ["claim.projected/v1"],
            "allowedTemplates": ["template.restricted-sum/v1"],
            "distributionConditions": ["cond.no-redistribution"]
        });
        let classifications_json = json!({
            "department": department_class,
            "quarter": "public",
            "payroll_total_cents": "protected",
            "employee_id": "forbidden",
            "grain_id": "forbidden",
            "internal_code": "forbidden"
        });
        let limits_json = json!({
            "maxUnits": 10000,
            "maxCells": 128,
            "maxBytes": 1_048_576,
            "maxWorkSteps": 200_000
        });
        let policy_json = json!({
            "version": "ken.release-policy/v1",
            "policyId": "policy.dc02.u06.synthetic",
            "revision": 1,
            "issuer": "ken.policy-owner.synthetic/v1",
            "effectiveInterval": {
                "notBeforeEpochSecs": 1_767_225_600,
                "notAfterEpochSecs": 1_798_761_600
            },
            "permittedPrincipals": ["analyst.alice"],
            "permittedAudiences": [audience],
            "permittedPurposes": ["purpose.restricted-summary"],
            "permittedDestinations": ["dest.partner-drop"],
            "distributionConditions": ["cond.no-redistribution"],
            "catalogPair": {
                "baseCatalogDigest": pair.base_digest(),
                "sidecarDigest": pair.companion_digest()
            },
            "providerNamespaces": [NAMESPACE],
            "permittedCutScopes": ["PrivatePayroll"],
            "unitOfProtection": "employee_id",
            "identityDomains": ["domain.employee.synthetic"],
            "exportableFields": allowed_fields,
            "exportableRelationships": [],
            "permittedTransformations": ["identity", "group_key", "agg_sum", "surface_attachment"],
            "permittedOperations": ["export_summary"],
            "permittedOutputShapes": ["claim.projected/v1"],
            "permittedTemplates": ["template.restricted-sum/v1"],
            "auxiliaryKnowledgeAssumptions": ["aux.none-declared"],
            "compositionDomain": "domain.synthetic.payroll-2026",
            "restrictedAggregate": {
                "minDistinctUnits": 5,
                "contributionBounds": {
                    "minMinorUnits": 0,
                    "maxMinorUnits": 50000
                }
            },
            "protectedFacts": ["fact.individual-salary"],
            "reviewTriggers": [],
            "analysisLimits": limits_json,
            "fieldClassifications": classifications_json,
            "grants": [grant_json]
        });
        let policy = parse_release_policy_json(&policy_json.to_string()).expect("parse U06 policy");
        let mut registry = TrustedPolicyRegistry::new(["ken.policy-owner.synthetic/v1"]);
        registry.register_policy(policy).expect("register policy");
        ReleaseAuthorizer::new(registry)
    }

    fn synthetic_restricted_policy(pair: &CheckedCatalogPair) -> ReleaseAuthorizer {
        synthetic_policy_with_options(
            pair,
            AUDIENCE_RESTRICTED,
            "restricted_aggregate",
            "public",
            &["department", "quarter", "payroll_total_cents"],
        )
    }

    fn private_aggregate_query() -> QueryIr {
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Group {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "PrivatePayroll".to_owned(),
                        schema_digest: None,
                    },
                }),
                keys: vec![
                    GroupKey {
                        alias: "department".to_owned(),
                        expr: Expr::Field {
                            field_id: "department".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    },
                    GroupKey {
                        alias: "quarter".to_owned(),
                        expr: Expr::Field {
                            field_id: "quarter".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    },
                ],
                measures: vec![Measure {
                    alias: "payroll_total_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(Expr::Field {
                        field_id: "payroll_total_cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        }
    }

    fn public_replay_query(public_relation: &str) -> QueryIr {
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Sort {
                input: Box::new(QueryNode::Project {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: public_relation.to_owned(),
                            schema_digest: None,
                        },
                    }),
                    fields: vec![
                        ProjectedField {
                            alias: "department".to_owned(),
                            expr: Expr::Field {
                                field_id: "department".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedField {
                            alias: "quarter".to_owned(),
                            expr: Expr::Field {
                                field_id: "quarter".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedField {
                            alias: "total_comp_cents".to_owned(),
                            expr: Expr::Field {
                                field_id: "total_comp_cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                }),
                keys: vec![
                    SortKey {
                        expr: Expr::Field {
                            field_id: "department".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    },
                    SortKey {
                        expr: Expr::Field {
                            field_id: "quarter".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                        direction: SortDirection::Asc,
                        nulls: NullsOrder::Last,
                    },
                ],
            },
        }
    }

    fn public_grand_total_query(public_relation: &str) -> QueryIr {
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Group {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: public_relation.to_owned(),
                        schema_digest: None,
                    },
                }),
                keys: vec![GroupKey {
                    alias: "quarter".to_owned(),
                    expr: Expr::Field {
                        field_id: "quarter".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                }],
                measures: vec![Measure {
                    alias: "grand_total_cents".to_owned(),
                    op: AggregateOp::Sum,
                    expr: Some(Expr::Field {
                        field_id: "total_comp_cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    }),
                    semantic_type: SemanticType::ExactInt,
                }],
            },
        }
    }

    struct DisclosureEvalOpts<'a> {
        query: QueryIr,
        audience: &'a str,
        mode: ReleaseMode,
        requested_fields: BTreeSet<String>,
        extra_surfaces: Vec<SurfaceAttachment>,
        stable_references: Vec<StableReference>,
        principal: &'a str,
    }

    fn evaluate_u02_disclosure_with_options(
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
        opts: DisclosureEvalOpts<'_>,
    ) -> DisclosureDecision {
        let candidate = CandidateQuerySpec {
            dataset_id: "PrivatePayrollSummary".to_owned(),
            query: opts.query,
            hidden_joins: Vec::new(),
            extra_surfaces: opts.extra_surfaces,
            stable_references: opts.stable_references,
        };
        let req = ReleaseAuthRequest {
            policy_id: "policy.dc02.u06.synthetic".to_owned(),
            policy_revision: 1,
            principal: opts.principal.to_owned(),
            audience: opts.audience.to_owned(),
            purpose: "purpose.restricted-summary".to_owned(),
            destination: "dest.partner-drop".to_owned(),
            operation: "export_summary".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair binding"),
            provider_namespace: NAMESPACE.to_owned(),
            scope: "PrivatePayroll".to_owned(),
            mode: opts.mode,
            requested_fields: opts.requested_fields,
            requested_relationships: BTreeSet::new(),
            requested_transformations: BTreeSet::from([
                "identity".to_owned(),
                "group_key".to_owned(),
                "agg_sum".to_owned(),
            ]),
            output_shape: "claim.projected/v1".to_owned(),
            template: "template.restricted-sum/v1".to_owned(),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs: 1_775_000_000,
            query_access: QueryAccessState::Established,
            session_export: SessionExportState::Authorized,
            overlap_resolution: OverlapResolution::Resolved,
            history_availability: HistoryAvailability::Available,
            active_review_triggers: BTreeSet::new(),
        };
        DisclosureClassifier::new()
            .evaluate(
                pair,
                authorizer,
                &req,
                &candidate,
                &DisclosureContext::default(),
            )
            .expect("evaluate U02 disclosure")
    }

    fn evaluate_u02_disclosure(
        pair: &CheckedCatalogPair,
        authorizer: &ReleaseAuthorizer,
        extra_surfaces: Vec<SurfaceAttachment>,
        stable_references: Vec<StableReference>,
        principal: &str,
    ) -> DisclosureDecision {
        evaluate_u02_disclosure_with_options(
            pair,
            authorizer,
            DisclosureEvalOpts {
                query: private_aggregate_query(),
                audience: AUDIENCE_RESTRICTED,
                mode: ReleaseMode::RestrictedAggregate,
                requested_fields: BTreeSet::from([
                    "department".to_owned(),
                    "quarter".to_owned(),
                    "payroll_total_cents".to_owned(),
                ]),
                extra_surfaces,
                stable_references,
                principal,
            },
        )
    }

    fn payroll_field_types() -> BTreeMap<(String, String), SemanticType> {
        BTreeMap::from([
            (
                ("PrivatePayroll".to_owned(), "grain_id".to_owned()),
                SemanticType::String,
            ),
            (
                ("PrivatePayroll".to_owned(), "employee_id".to_owned()),
                SemanticType::String,
            ),
            (
                ("PrivatePayroll".to_owned(), "department".to_owned()),
                SemanticType::String,
            ),
            (
                ("PrivatePayroll".to_owned(), "quarter".to_owned()),
                SemanticType::String,
            ),
            (
                (
                    "PrivatePayroll".to_owned(),
                    "payroll_total_cents".to_owned(),
                ),
                SemanticType::ExactInt,
            ),
            (
                ("PrivatePayroll".to_owned(), "internal_code".to_owned()),
                SemanticType::String,
            ),
        ])
    }

    fn payroll_typed_fields() -> Vec<TypedFieldRef> {
        vec![
            TypedFieldRef {
                field_id: "department".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("unitless".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "employee_id".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("unitless".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "grain_id".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("unitless".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "internal_code".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("unitless".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "payroll_total_cents".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("USD_CENTS".to_owned()),
                currency: Some("USD".to_owned()),
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "quarter".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("unitless".to_owned()),
                currency: None,
                temporal_role: None,
            },
        ]
    }

    fn execute_private_history_checked(
        pair: &CheckedCatalogPair,
        history: &FixturePrivateHistory,
    ) -> CheckedExecutionResult {
        execute_private_history_checked_for_audience(pair, history, AUDIENCE_RESTRICTED)
    }

    fn execute_private_history_checked_for_audience(
        pair: &CheckedCatalogPair,
        history: &FixturePrivateHistory,
        audience: &str,
    ) -> CheckedExecutionResult {
        execute_private_history_checked_custom(pair, history, audience, &private_aggregate_query())
    }

    fn execute_private_history_checked_custom(
        pair: &CheckedCatalogPair,
        history: &FixturePrivateHistory,
        audience: &str,
        ir: &QueryIr,
    ) -> CheckedExecutionResult {
        let catalog_pair =
            PinnedCatalogPair::new(pair.base_digest(), pair.companion_digest()).expect("pair");
        let scope = ScopeBinding::new(audience, POPULATION_SCOPE).expect("scope");
        let exact_profile_digest =
            profile_digest_hex(NumericProfile::ExactV1).expect("exact profile digest");
        let subject = EvidenceSubject {
            provider_kind: PROVIDER_KIND.to_owned(),
            namespace: NAMESPACE.to_owned(),
            native_cut_digest: history.cut_digest.clone(),
            resolver_version: RESOLVER_VERSION.to_owned(),
            catalog_digest: pair.base_digest().to_owned(),
            evidence_catalog_digest: Some(pair.companion_digest().to_owned()),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: exact_profile_digest,
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope.scope_digest().to_owned(),
        };

        let admitted_at = UtcTimestamp::parse(&history.admitted_at).expect("admitted_at");
        let dispatched_at = UtcTimestamp::parse(&history.dispatched_at).expect("dispatched_at");

        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(
                &history.issuer_key_id,
                KEN_HMAC_SHA256_ALG,
                &history.issuer_secret_hex,
            )
            .expect("register key");

        let authority_scope = AuthorityScope {
            allowed_authority_kinds: vec![AuthorityKind::Attested, AuthorityKind::Reconstructed],
            allowed_verifier_profiles: vec![VERIFIER_PROFILE_ID.to_owned()],
            allowed_providers: vec![PROVIDER_KIND.to_owned()],
            allowed_namespaces: vec![NAMESPACE.to_owned()],
            allowed_audiences: vec![audience.to_owned()],
            allowed_layers: vec![Layer::Silver],
            allowed_relations: vec!["PrivatePayroll".to_owned()],
            allowed_claim_kinds: vec![CompletenessKind::CompleteRelation],
            allowed_scope_digests: Vec::new(),
        };
        let mut snapshot = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: format!("snap.{}", history.label),
            valid_from: VALID_FROM.to_owned(),
            valid_until: VALID_UNTIL.to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: ISSUER_ID.to_owned(),
                scope: authority_scope,
                pinned_keys: vec![TrustedKey {
                    key_id: history.issuer_key_id.clone(),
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

        let seg_id = format!("{}.complete", history.witness_segment_prefix);
        let mut store = CutBoundSegmentStore::new(PROVIDER_KIND, NAMESPACE, &history.cut_digest)
            .expect("segment store");
        let seg_rows: Vec<SegmentRow> = history
            .records
            .iter()
            .map(|r| SegmentRow {
                values: BTreeMap::from([
                    (
                        "department".to_owned(),
                        CanonicalValue::String(r.department.clone()),
                    ),
                    (
                        "quarter".to_owned(),
                        CanonicalValue::String(r.quarter.clone()),
                    ),
                    (
                        "payroll_total_cents".to_owned(),
                        CanonicalValue::ExactInt(
                            ExactInt::parse(&r.amount_cents.to_string()).expect("exact int"),
                        ),
                    ),
                ]),
            })
            .collect();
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
            witness_id: format!("wit.{}", history.label),
            subject: subject.clone(),
            layer: Layer::Silver,
            relation: "PrivatePayroll".to_owned(),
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
            audience,
            &history.issuer_key_id,
            KEN_HMAC_SHA256_ALG,
            &history.issuer_secret_hex,
        )
        .expect("sign attestation");

        let claim_id = format!("claim.{}", history.label);
        let mut manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            issuer_id: ISSUER_ID.to_owned(),
            verifier_profile_id: VERIFIER_PROFILE_ID.to_owned(),
            segments: vec![SegmentDescriptor {
                segment_id: seg_id.clone(),
                layer: Layer::Silver,
                relation: "PrivatePayroll".to_owned(),
                grain: vec![
                    "grain_id".to_owned(),
                    "department".to_owned(),
                    "quarter".to_owned(),
                ],
                fields: payroll_typed_fields(),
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
        let m_digest = manifest_digest_hex(&manifest).expect("manifest digest");
        manifest.manifest_digest = Some(m_digest);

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
            authorized_relations: BTreeSet::from(["PrivatePayroll".to_owned()]),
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
        let catalog_metas = payroll_relation_metas();
        let field_types = payroll_field_types();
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
            panic!(
                "expected checked admission to succeed for {}: {admission:?}",
                history.label
            );
        };

        let tracker = ExactTracker::new(ExactBudget::default());
        let mut provider = InMemoryCutProvider::new();
        let private_rows: Vec<Row> = history
            .records
            .iter()
            .map(|r| {
                Row::with_evidence(
                    BTreeMap::from([
                        ("grain_id".to_owned(), Value::String(r.grain_id.clone())),
                        (
                            "employee_id".to_owned(),
                            Value::String(r.employee_id.clone()),
                        ),
                        ("department".to_owned(), Value::String(r.department.clone())),
                        ("quarter".to_owned(), Value::String(r.quarter.clone())),
                        (
                            "payroll_total_cents".to_owned(),
                            Value::ExactInt(
                                ExactBigInt::from_i128(r.amount_cents, &tracker)
                                    .expect("exact int"),
                            ),
                        ),
                        (
                            "internal_code".to_owned(),
                            Value::String(r.internal_code.clone()),
                        ),
                    ]),
                    vec![r.evidence_ref.clone()],
                )
            })
            .collect();
        provider.insert(&history.cut_digest, "PrivatePayroll", private_rows);

        let contracts = CheckedDispatchContracts {
            provider_kind: PROVIDER_KIND,
            namespace: NAMESPACE,
            active_cut_digest: &history.cut_digest,
            resolver_version: RESOLVER_VERSION,
            catalog_pair: &catalog_pair,
            trust_snapshot_digest: &trust_snapshot_digest,
            admission_policy_digest: ADMISSION_POLICY_DIGEST,
            authorization: &auth,
            dispatch_time: dispatched_at,
        };
        let exec_ctx = ExecContext::with_scopes(["PrivatePayroll"]);
        let metadata = ExecutionMetadata {
            invocation_id: history.invocation_id.clone(),
            physical_plan_id: history.physical_plan_id.clone(),
            elapsed_ms: history.elapsed_ms,
            cache_hit: history.cache_hit,
        };
        let dispatch_req = CheckedDispatchRequest::with_default_budget(
            &checked_ctx,
            ir,
            &contracts,
            &exec_ctx,
            metadata,
        );
        execute_checked(&dispatch_req, &provider).expect("checked execution succeeds")
    }

    fn resolve_u03_anchors(
        history: &FixturePrivateHistory,
    ) -> Vec<(BTreeMap<String, ProjectedScalar>, CheckedCellAnchor)> {
        let unit_spec =
            ProtectionUnitSpec::new("domain.employee.synthetic", vec!["employee_id".to_owned()])
                .expect("unit spec");
        let bounds = ExactContributionBounds::new(0, 50_000).expect("bounds");
        let mut by_dept: BTreeMap<(String, String), Vec<ContributionRecord>> = BTreeMap::new();
        for rec in &history.records {
            by_dept
                .entry((rec.department.clone(), rec.quarter.clone()))
                .or_default()
                .push(ContributionRecord {
                    grain_id: rec.grain_id.clone(),
                    mapping: UnitMapping::Resolved(BTreeMap::from([(
                        "employee_id".to_owned(),
                        Some(UnitKeyValue::String(rec.employee_id.clone())),
                    )])),
                    contribution_minor_units: rec.amount_cents,
                    source_fanout: SourceFanout::None,
                });
        }
        let mut anchors = Vec::new();
        for ((dept, quarter), records) in by_dept {
            let outcome = resolve_cell_contributions(&CellResolutionRequest {
                cell_id: format!("cell.{dept}.{quarter}"),
                cut_digest: history.cut_digest.clone(),
                measure_name: "payroll_total_cents".to_owned(),
                time_basis: "EVENT_TIME".to_owned(),
                unit_spec: unit_spec.clone(),
                min_distinct_units: 5,
                bounds,
                preaggregation: PreaggregationMode::OneRecordPerUnit,
                limits: default_limits(),
                records,
            })
            .expect("resolve U03 cell");
            let UnitResolutionOutcome::Checked(checked) = outcome else {
                panic!("expected U03 cell {dept}/{quarter} to resolve cleanly");
            };
            let labels = BTreeMap::from([
                ("department".to_owned(), ProjectedScalar::String(dept)),
                ("quarter".to_owned(), ProjectedScalar::String(quarter)),
            ]);
            anchors.push((labels, CheckedCellAnchor::from_checked_cell(&checked)));
        }
        anchors
    }

    fn build_spec(
        fixture: &FixtureFile,
        public_query: QueryIr,
        anchors: Vec<(BTreeMap<String, ProjectedScalar>, CheckedCellAnchor)>,
    ) -> ProjectionSpec {
        let approved_labels = fixture
            .public_inputs
            .approved_labels
            .iter()
            .map(|c| ApprovedColumnSpec {
                source_field: c.source_field.clone(),
                public_label: c.public_label.clone(),
                semantic_type: parse_semantic_type(&c.semantic_type),
            })
            .collect();
        let approved_measures = fixture
            .public_inputs
            .approved_measures
            .iter()
            .map(|c| ApprovedColumnSpec {
                source_field: c.source_field.clone(),
                public_label: c.public_label.clone(),
                semantic_type: parse_semantic_type(&c.semantic_type),
            })
            .collect();
        let checked_cell_anchors = anchors.into_iter().collect();
        ProjectionSpec {
            public_relation: fixture.public_inputs.public_relation.clone(),
            approved_labels,
            approved_measures,
            approved_cell_keys: None,
            require_all_approved_cells: false,
            checked_cell_anchors,
            public_query,
        }
    }

    fn harvest_json_strings(val: &JsonValue, out: &mut Vec<String>) {
        match val {
            JsonValue::String(s) => out.push(s.clone()),
            JsonValue::Array(items) => {
                for item in items {
                    harvest_json_strings(item, out);
                }
            }
            JsonValue::Object(map) => {
                for (k, v) in map {
                    out.push(k.clone());
                    harvest_json_strings(v, out);
                }
            }
            _ => {}
        }
    }

    mod golden {
        use super::*;

        /// Acceptance probe `ken_u06_contract::golden` (`flyingrobots/ken#111`, `RFC 12` §3 DC02):
        /// Two private histories with completely distinct records, IDs, cuts, receipts, witnesses,
        /// notes, and individual splits — but identical permitted aggregate cells — yield
        /// byte-for-byte identical projected bytes and identical independent replay outputs under
        /// fixed public inputs, while original private receipts remain immutable on the trusted side.
        #[test]
        fn paired_private_histories_with_identical_permitted_cells_yield_identical_projected_bytes()
        {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            assert_eq!(disclosure.verdict(), ReleaseVerdict::Allow);

            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let exec_beta =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_beta);

            // Confirm the two private histories genuinely differ across every private identity.
            assert_ne!(
                exec_alpha.receipt.derivation_receipt.cut_digest,
                exec_beta.receipt.derivation_receipt.cut_digest
            );
            assert_ne!(
                exec_alpha.receipt.derivation_receipt.derivation_digest,
                exec_beta.receipt.derivation_receipt.derivation_digest
            );
            assert_ne!(
                exec_alpha.receipt.checked_receipt_digest,
                exec_beta.receipt.checked_receipt_digest
            );
            assert_ne!(
                exec_alpha.receipt.derivation_receipt.lineage_refs,
                exec_beta.receipt.derivation_receipt.lineage_refs
            );

            let alpha_receipt_snapshot = exec_alpha.receipt.clone();
            let beta_receipt_snapshot = exec_beta.receipt.clone();

            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );
            let spec_alpha = build_spec(
                &fixture,
                public_query.clone(),
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );
            let spec_beta = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_beta),
            );

            let outcome_alpha = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec_alpha,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("build projection for history alpha");

            let outcome_beta = build_projected_claim(&ProjectionRequest {
                private_source: &exec_beta,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec_beta,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("build projection for history beta");

            let ProjectionOutcome::Staged(staged_alpha) = outcome_alpha else {
                panic!("expected history alpha to stage cleanly: {outcome_alpha:?}");
            };
            let ProjectionOutcome::Staged(staged_beta) = outcome_beta else {
                panic!("expected history beta to stage cleanly: {outcome_beta:?}");
            };

            // Core DC02 golden oracle: identical projected bytes under fixed public inputs.
            assert_eq!(
                staged_alpha.projected_bytes(),
                staged_beta.projected_bytes(),
                "paired private histories with identical permitted cells must yield identical projected bytes"
            );
            assert_eq!(
                staged_alpha.projected_bytes_digest(),
                staged_beta.projected_bytes_digest()
            );
            assert_eq!(
                staged_alpha.projected_claim(),
                staged_beta.projected_claim()
            );
            assert_eq!(staged_alpha.byte_inventory(), staged_beta.byte_inventory());

            // Original private receipts remain immutable and retained only on the trusted side.
            assert_eq!(exec_alpha.receipt, alpha_receipt_snapshot);
            assert_eq!(exec_beta.receipt, beta_receipt_snapshot);
            assert_eq!(
                staged_alpha.private_mapping().original_checked_receipt(),
                &alpha_receipt_snapshot
            );
            assert_eq!(
                staged_beta.private_mapping().original_checked_receipt(),
                &beta_receipt_snapshot
            );
            assert_ne!(
                staged_alpha.private_mapping().mapping_digest(),
                staged_beta.private_mapping().mapping_digest()
            );
            assert_ne!(
                staged_alpha.private_mapping().original_cut_digest(),
                staged_beta.private_mapping().original_cut_digest()
            );

            // Independent replay over ONLY projected_bytes (zero private state).
            let replay_alpha = replay_projected_claim_bytes(
                staged_alpha.projected_bytes(),
                default_limits(),
                ExactBudget::default(),
            )
            .expect("independent replay alpha");
            let replay_beta = replay_projected_claim_bytes(
                staged_beta.projected_bytes(),
                default_limits(),
                ExactBudget::default(),
            )
            .expect("independent replay beta");
            assert_eq!(replay_alpha, replay_beta);
            assert!(!replay_alpha.has_parent_reference);
            assert_eq!(replay_alpha.replayed_rows.len(), 2);
            assert_eq!(
                replay_alpha.replayed_rows[0].fields.get("department"),
                Some(&ProjectedScalar::String("engineering".to_owned()))
            );
            assert_eq!(
                replay_alpha.replayed_rows[0].fields.get("total_comp_cents"),
                Some(&ProjectedScalar::ExactInt("100000".to_owned()))
            );
            assert_eq!(
                replay_alpha.replayed_rows[1].fields.get("department"),
                Some(&ProjectedScalar::String("operations".to_owned()))
            );
            assert_eq!(
                replay_alpha.replayed_rows[1].fields.get("total_comp_cents"),
                Some(&ProjectedScalar::ExactInt("150000".to_owned()))
            );
            assert!(
                replay_alpha
                    .lineage_refs
                    .iter()
                    .all(|r| r.starts_with("pubcell:")),
                "replayed public lineage must reference only fresh public cell IDs"
            );

            // Universal harvest check: zero private identifiers or digests anywhere in projected bytes.
            let parsed_json: JsonValue =
                serde_json::from_slice(staged_alpha.projected_bytes()).expect("valid JSON");
            let mut harvested = Vec::new();
            harvest_json_strings(&parsed_json, &mut harvested);
            assert!(
                harvested.len() >= 10,
                "expected non-zero harvested witness count, got {}",
                harvested.len()
            );
            let forbidden_markers = [
                fixture.paired_histories.history_alpha.cut_digest.as_str(),
                fixture.paired_histories.history_beta.cut_digest.as_str(),
                exec_alpha
                    .receipt
                    .derivation_receipt
                    .derivation_digest
                    .as_str(),
                exec_beta
                    .receipt
                    .derivation_receipt
                    .derivation_digest
                    .as_str(),
                exec_alpha.receipt.checked_receipt_digest.as_str(),
                exec_beta.receipt.checked_receipt_digest.as_str(),
                pair.base_digest(),
                pair.companion_digest(),
                "PrivatePayroll",
                "emp.alpha",
                "worker.beta",
                "ev://private/",
                "CC-ALPHA",
                "CC-BETA",
                "inv-alpha",
                "inv-beta",
                "alpha-only",
                "beta-only",
            ];
            let utf8 = std::str::from_utf8(staged_alpha.projected_bytes()).expect("UTF-8");
            for marker in forbidden_markers {
                assert!(
                    !utf8.contains(marker),
                    "forbidden private marker {marker:?} leaked into projected bytes"
                );
            }
        }

        /// Edge probe (`#111` Test plan — Edges):
        /// Replacing every private identifier and reversing input row order preserves exact projected bytes.
        #[test]
        fn replacing_every_private_identifier_and_reversing_row_order_preserves_projected_bytes() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );

            let original = fixture.paired_histories.history_alpha.clone();
            let mut replaced = original.clone();
            replaced.label = "private-history-replaced".to_owned();
            replaced.cut_digest = "9".repeat(64);
            replaced.witness_segment_prefix = "seg.replaced.99".to_owned();
            replaced.issuer_key_id = "key-replaced-99".to_owned();
            replaced.issuer_secret_hex =
                "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100".to_owned();
            replaced.invocation_id = "inv-replaced-000".to_owned();
            replaced.physical_plan_id = "plan-replaced-000".to_owned();
            replaced.elapsed_ms = 9999;
            replaced.cache_hit = !original.cache_hit;
            replaced.private_note = "completely replaced confidential note".to_owned();
            replaced.records.reverse();
            for (idx, rec) in replaced.records.iter_mut().enumerate() {
                rec.grain_id = format!("replaced.grain.{idx:04}");
                rec.employee_id = format!("replaced.person.{idx:04}");
                rec.evidence_ref = format!("ev://private/replaced/{idx:04}");
                rec.internal_code = format!("REPLACED-CODE-{idx}");
            }

            let exec_orig = execute_private_history_checked(&pair, &original);
            let exec_repl = execute_private_history_checked(&pair, &replaced);

            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );
            let ProjectionOutcome::Staged(s1) = build_projected_claim(&ProjectionRequest {
                private_source: &exec_orig,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: build_spec(
                    &fixture,
                    public_query.clone(),
                    resolve_u03_anchors(&original),
                ),
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("stage original") else {
                panic!("expected original to stage");
            };

            let ProjectionOutcome::Staged(s2) = build_projected_claim(&ProjectionRequest {
                private_source: &exec_repl,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: build_spec(&fixture, public_query, resolve_u03_anchors(&replaced)),
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("stage replaced") else {
                panic!("expected replaced to stage");
            };

            assert_eq!(s1.projected_bytes(), s2.projected_bytes());
        }

        /// Recomputes a `Group` grand-total claim strictly over the freshly published aggregate cut.
        #[test]
        fn public_query_recomputes_group_grand_total_over_published_cut_only() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );

            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let exec_beta =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_beta);

            let public_query = public_grand_total_query(&fixture.public_inputs.public_relation);

            let ProjectionOutcome::Staged(s_alpha) = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: build_spec(
                    &fixture,
                    public_query.clone(),
                    resolve_u03_anchors(&fixture.paired_histories.history_alpha),
                ),
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("stage grand total alpha") else {
                panic!("expected alpha grand total to stage");
            };

            let ProjectionOutcome::Staged(s_beta) = build_projected_claim(&ProjectionRequest {
                private_source: &exec_beta,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: build_spec(
                    &fixture,
                    public_query,
                    resolve_u03_anchors(&fixture.paired_histories.history_beta),
                ),
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("stage grand total beta") else {
                panic!("expected beta grand total to stage");
            };

            assert_eq!(s_alpha.projected_bytes(), s_beta.projected_bytes());
            let replay = replay_projected_claim_bytes(
                s_alpha.projected_bytes(),
                default_limits(),
                ExactBudget::default(),
            )
            .expect("independent replay grand total");
            assert_eq!(replay.replayed_rows.len(), 1);
            assert_eq!(
                replay.replayed_rows[0].fields.get("grand_total_cents"),
                Some(&ProjectedScalar::ExactInt(
                    fixture.public_inputs.expected_grand_total_cents.clone()
                ))
            );
            assert_eq!(replay.lineage_refs.len(), 2);
            assert!(
                replay
                    .lineage_refs
                    .iter()
                    .all(|r| r.starts_with("pubcell:"))
            );
        }
    }

    mod boundary {
        use super::*;

        /// Acceptance probe `ken_u06_contract::boundary` (part 1 — `flyingrobots/ken#111`, `RFC 12` §3):
        /// A required forbidden parent link blocks full branch publication (`Deny`, zero staged bytes).
        #[test]
        fn required_forbidden_parent_link_blocks_full_branch_publication() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);

            // Create a genuine counterfactual rehearsal over the private derivation receipt.
            let overlay = CounterfactualOverlay::new(&fixture.branch_boundary.private_scenario_id)
                .with_note(&fixture.branch_boundary.private_branch_note);
            let rehearsal = rehearse_counterfactual(
                &exec_alpha.receipt.derivation_receipt,
                &exec_alpha.rows,
                &overlay,
                ExecutionMetadata {
                    invocation_id: "inv-rehearsal-priv".to_owned(),
                    physical_plan_id: "plan-rehearsal".to_owned(),
                    elapsed_ms: 5,
                    cache_hit: false,
                },
            )
            .expect("rehearse counterfactual");

            let branch_provenance = PrivateBranchProvenance {
                parent_cut_digest: fixture.branch_boundary.private_parent_cut_digest.clone(),
                parent_derivation_digest: fixture
                    .branch_boundary
                    .private_parent_derivation_digest
                    .clone(),
                overlay_digest: Some(rehearsal.receipt.overlay_digest.clone()),
                rehearsal_digest: Some(rehearsal.receipt.rehearsal_digest.clone()),
                scenario_id: fixture.branch_boundary.private_scenario_id.clone(),
                branch_note: Some(fixture.branch_boundary.private_branch_note.clone()),
                parent_reference_domain: fixture.branch_boundary.parent_reference_domain.clone(),
                parent_link_required_for_full_replay: true,
            };

            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            // 1. Attempt full branch publication without authorized parent link -> Deny.
            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec.clone(),
                target: PublicationTarget::ReplayableBranch {
                    authorized_parent: None,
                },
                branch_provenance: Some(branch_provenance.clone()),
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate blocked branch publication");

            match outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    public_status,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert_eq!(
                        public_status,
                        PublicReleaseStatus::Blocked {
                            code: RELEASE_BLOCKED_CODE
                        }
                    );
                    assert!(
                        deny_reasons
                            .iter()
                            .any(|r| matches!(r, ProjectionReason::ForbiddenParentLink { .. })),
                        "expected ForbiddenParentLink deny reason, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!("required forbidden parent link MUST block full branch publication");
                }
            }

            // 2. Attempting to smuggle the private parent digest inside AuthorizedPublicParentRef
            // in RestrictedAggregate mode MUST ALSO be Denied.
            let smuggled_outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec.clone(),
                target: PublicationTarget::ReplayableBranch {
                    authorized_parent: Some(AuthorizedPublicParentRef {
                        parent_projected_cut_digest: fixture
                            .branch_boundary
                            .private_parent_cut_digest
                            .clone(),
                        parent_claim_digest: fixture
                            .branch_boundary
                            .private_parent_derivation_digest
                            .clone(),
                        public_branch_label: "branch-public-attempt".to_owned(),
                        authorized_relationship: "rel.parent_link".to_owned(),
                    }),
                },
                branch_provenance: Some(branch_provenance.clone()),
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate smuggled parent link");

            assert!(matches!(
                smuggled_outcome,
                ProjectionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ..
                }
            ));

            // 3. Attempting to bypass branch checks by requesting RestrictedAggregateReport
            // while branch_provenance requires a parent link MUST ALSO be Denied.
            let bypass_outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: Some(branch_provenance),
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate bypass attempt");

            assert!(matches!(
                bypass_outcome,
                ProjectionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ..
                }
            ));
        }

        /// Acceptance probe `ken_u06_contract::boundary` (part 2 — `flyingrobots/ken#111`, `RFC 12` §3):
        /// An independently assessed summary carries NO private parent digest anywhere in its
        /// projected claim or bytes, replays cleanly over its own fresh cut, and retains the
        /// private branch mapping solely on the trusted side.
        #[test]
        fn independently_assessed_summary_carries_no_private_parent_digest() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let summary_disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);

            let branch_provenance = PrivateBranchProvenance {
                parent_cut_digest: fixture.branch_boundary.private_parent_cut_digest.clone(),
                parent_derivation_digest: fixture
                    .branch_boundary
                    .private_parent_derivation_digest
                    .clone(),
                overlay_digest: Some(fixture.branch_boundary.private_overlay_digest.clone()),
                rehearsal_digest: Some("f".repeat(64)),
                scenario_id: fixture.branch_boundary.private_scenario_id.clone(),
                branch_note: Some(fixture.branch_boundary.private_branch_note.clone()),
                parent_reference_domain: fixture.branch_boundary.parent_reference_domain.clone(),
                parent_link_required_for_full_replay: true,
            };

            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::IndependentSummary {
                    assessment: IndependentSummaryAssessment {
                        assessment_id: "assess.u06.independent-summary.01".to_owned(),
                        summary_disclosure_decision: &summary_disclosure,
                        residual_partition_digest: None,
                    },
                },
                branch_provenance: Some(branch_provenance),
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("build independently assessed summary");

            let ProjectionOutcome::Staged(staged) = outcome else {
                panic!("expected independently assessed summary to stage cleanly: {outcome:?}");
            };

            assert_eq!(
                staged.projected_claim().publication_kind,
                ProjectedPublicationKind::IndependentSummary
            );
            assert!(
                staged
                    .projected_claim()
                    .projected_cut
                    .authorized_parent
                    .is_none(),
                "independent summary MUST NOT carry any parent reference"
            );

            let utf8 = std::str::from_utf8(staged.projected_bytes()).expect("UTF-8");
            for forbidden in [
                "authorizedParent",
                fixture.branch_boundary.private_parent_cut_digest.as_str(),
                fixture
                    .branch_boundary
                    .private_parent_derivation_digest
                    .as_str(),
                fixture.branch_boundary.private_overlay_digest.as_str(),
                &"f".repeat(64),
                fixture.branch_boundary.private_scenario_id.as_str(),
                fixture.branch_boundary.private_branch_note.as_str(),
                fixture.branch_boundary.parent_reference_domain.as_str(),
            ] {
                assert!(
                    !utf8.contains(forbidden),
                    "private branch marker {forbidden:?} must not appear in independent summary bytes"
                );
            }

            // Trusted-side private mapping still retains the full private branch mapping.
            let branch_map = staged
                .private_mapping()
                .branch_mapping()
                .expect("trusted-side private branch mapping retained");
            assert_eq!(
                branch_map.private_parent_cut_digest(),
                fixture.branch_boundary.private_parent_cut_digest
            );
            assert_eq!(
                branch_map.private_parent_derivation_digest(),
                fixture.branch_boundary.private_parent_derivation_digest
            );
            assert_eq!(
                branch_map.parent_link_disposition(),
                &ParentLinkDisposition::OmittedInIndependentSummary
            );

            // Independent replay confirms zero parent reference and valid fresh-cut replay.
            let replay = replay_projected_claim_bytes(
                staged.projected_bytes(),
                default_limits(),
                ExactBudget::default(),
            )
            .expect("independent summary replay");
            assert!(!replay.has_parent_reference);
            assert_eq!(
                replay.publication_kind,
                ProjectedPublicationKind::IndependentSummary
            );
            assert_eq!(replay.replayed_rows.len(), 2);
        }

        /// Known failure mode (`#111`): a copied private receipt exposing original lineage or
        /// original private cut digest is rejected on independent replay.
        #[test]
        fn copied_private_receipt_exposing_original_lineage_is_rejected_on_replay() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            let ProjectionOutcome::Staged(staged) = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("stage valid claim") else {
                panic!("expected valid claim to stage");
            };

            // Tamper 1: swap public_receipt with the original private DerivationReceipt.
            let mut tampered_claim: ProjectedClaim = staged.projected_claim().clone();
            tampered_claim.public_receipt = exec_alpha.receipt.derivation_receipt.clone();
            let tampered_val = serde_json::to_value(&tampered_claim).expect("to json");
            let tampered_bytes = canonicalize_value_jcs(&tampered_val).expect("jcs");
            let err = replay_projected_claim_bytes(
                &tampered_bytes,
                default_limits(),
                ExactBudget::default(),
            )
            .expect_err("copied private receipt must fail independent replay");
            assert!(
                err.to_string().contains("cutDigest") || err.to_string().contains("does not match"),
                "unexpected replay error: {err}"
            );

            // Tamper 1b: keep matching cut/catalog/query/scope on public_receipt, but inject a
            // private lineage ref into lineage_refs -> MUST fail independent replay.
            let mut tampered_lineage: ProjectedClaim = staged.projected_claim().clone();
            tampered_lineage.public_receipt.lineage_refs =
                vec!["ev://private/alpha/obs-01".to_owned()];
            let tampered_lineage_val = serde_json::to_value(&tampered_lineage).expect("to json");
            let tampered_lineage_bytes =
                canonicalize_value_jcs(&tampered_lineage_val).expect("jcs");
            let lineage_err = replay_projected_claim_bytes(
                &tampered_lineage_bytes,
                default_limits(),
                ExactBudget::default(),
            )
            .expect_err("private lineage ref in public receipt must fail independent replay");
            assert!(
                lineage_err.to_string().contains("lineageRefs"),
                "unexpected lineage replay error: {lineage_err}"
            );

            // Tamper 2: inject a parent reference into an IndependentSummary JSON payload.
            let mut raw_val: JsonValue =
                serde_json::from_slice(staged.projected_bytes()).expect("parse json");
            raw_val["publicationKind"] = JsonValue::String("independent_summary".to_owned());
            raw_val["projectedCut"]["publicationKind"] =
                JsonValue::String("independent_summary".to_owned());
            raw_val["projectedCut"]["authorizedParent"] = json!({
                "parentProjectedCutDigest": "c".repeat(64),
                "parentClaimDigest": "d".repeat(64),
                "publicBranchLabel": "smuggled",
                "authorizedRelationship": "none"
            });
            let smuggled_bytes = canonicalize_value_jcs(&raw_val).expect("jcs");
            assert!(
                replay_projected_claim_bytes(
                    &smuggled_bytes,
                    default_limits(),
                    ExactBudget::default(),
                )
                .is_err(),
                "independent summary carrying a parent digest MUST fail replay verification"
            );
        }

        /// Tampered private F07 `CheckedExecutionResult` fails closed with Deny and zero staged bytes.
        #[test]
        fn tampered_private_checked_receipt_blocks_projection_with_deny() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let mut exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            // Tamper a private row after execution without updating receipt.
            let tracker = ExactTracker::new(ExactBudget::default());
            exec_alpha.rows[0].fields.insert(
                "payroll_total_cents".to_owned(),
                Value::ExactInt(ExactBigInt::from_i128(999_999, &tracker).expect("int")),
            );

            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );
            let spec = build_spec(&fixture, public_query, Vec::new());

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate tampered receipt");

            match outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(deny_reasons.iter().any(|r| matches!(
                        r,
                        ProjectionReason::PrivateReceiptVerificationFailed { .. }
                    )));
                }
                ProjectionOutcome::Staged(_) => {
                    panic!("tampered private receipt must never stage");
                }
            }
        }

        /// Blocked U02 disclosure decision blocks projection, and Deny wins over Review.
        #[test]
        fn blocked_u02_disclosure_and_budget_exhaustion_preserve_deny_over_review() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let denied_disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.mallory",
            );
            assert_eq!(denied_disclosure.verdict(), ReleaseVerdict::Deny);

            let allowed_disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );
            let spec = build_spec(&fixture, public_query, Vec::new());

            // Denied disclosure + tiny max_cells (Review) -> Deny must win over Review!
            let tiny_limits = AnalysisLimits {
                max_units: 100,
                max_cells: 1,
                max_bytes: 1_048_576,
                max_work_steps: 100_000,
            };
            let outcome_deny = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &denied_disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec.clone(),
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: tiny_limits,
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate deny over review");
            assert!(matches!(
                outcome_deny,
                ProjectionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ..
                }
            ));

            // Allowed disclosure + tiny max_cells -> Review (budget exhausted).
            let outcome_review = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &allowed_disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec.clone(),
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: tiny_limits,
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate cell budget review");
            match outcome_review {
                ProjectionOutcome::Blocked {
                    verdict,
                    review_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Review);
                    assert!(
                        review_reasons
                            .iter()
                            .any(|r| matches!(r, ProjectionReason::AnalysisBudgetExhausted { .. }))
                    );
                }
                ProjectionOutcome::Staged(_) => panic!("exceeding max_cells must yield Review"),
            }

            // Allowed disclosure + tiny max_bytes -> Review (byte budget exhausted).
            let tiny_byte_limits = AnalysisLimits {
                max_units: 100,
                max_cells: 128,
                max_bytes: 64,
                max_work_steps: 100_000,
            };
            let outcome_bytes = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &allowed_disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: tiny_byte_limits,
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate byte budget review");
            assert!(matches!(
                outcome_bytes,
                ProjectionOutcome::Blocked {
                    verdict: ReleaseVerdict::Review,
                    ..
                }
            ));
        }

        /// Unapproved cell keys and mismatched U03 checked cell anchors are rejected fail-closed.
        #[test]
        fn unapproved_cell_keys_and_checked_anchor_mismatches_denied() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );

            // Only allow engineering, not operations -> operations row is unapproved -> Deny.
            let mut spec_restricted_cells = build_spec(&fixture, public_query.clone(), Vec::new());
            spec_restricted_cells.approved_cell_keys = Some(BTreeSet::from([BTreeMap::from([
                (
                    "department".to_owned(),
                    ProjectedScalar::String("engineering".to_owned()),
                ),
                (
                    "quarter".to_owned(),
                    ProjectedScalar::String("2026-Q1".to_owned()),
                ),
            ])]));

            let outcome_unapproved = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec_restricted_cells,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate unapproved cell key");
            match outcome_unapproved {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons
                            .iter()
                            .any(|r| matches!(r, ProjectionReason::UnapprovedCellKey { .. }))
                    );
                }
                ProjectionOutcome::Staged(_) => panic!("unapproved cell key must be denied"),
            }

            // Supply U03 checked cell anchors from history_beta (wrong cut_digest) against history_alpha -> Deny.
            let spec_wrong_anchor = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_beta),
            );
            let outcome_anchor = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec_wrong_anchor,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate mismatched U03 anchor");
            match outcome_anchor {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.iter().any(|r| matches!(
                            r,
                            ProjectionReason::CheckedCellAnchorMismatch { .. }
                        ))
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!("mismatched U03 anchor cut digest must be denied");
                }
            }
        }

        /// An `IndependentSummary` whose own U02 disclosure inventory still exposes a `ParentReference`
        /// MUST be denied (never silently strip an unassessed parent exposure).
        #[test]
        fn independent_summary_with_parent_reference_in_summary_inventory_is_denied() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let summary_with_parent_ref = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                vec![SurfaceAttachment {
                    logical_location: "branch.parent_ref".to_owned(),
                    surface_kind: SurfaceKind::LineageCommitment,
                    source_fields: BTreeSet::new(),
                    stable_references: BTreeSet::from([StableReference {
                        kind: StableReferenceKind::ParentReference,
                        domain: "ken.private-branch-parent/v1".to_owned(),
                        label: "parent_cut".to_owned(),
                        value_fingerprint: Some("c".repeat(64)),
                        source_fields: BTreeSet::new(),
                    }]),
                    explicit_roles: BTreeSet::new(),
                    association_label: None,
                    unclassified: false,
                }],
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );
            let spec = build_spec(&fixture, public_query, Vec::new());

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::IndependentSummary {
                    assessment: IndependentSummaryAssessment {
                        assessment_id: "assess.u06.leaky-summary".to_owned(),
                        summary_disclosure_decision: &summary_with_parent_ref,
                        residual_partition_digest: None,
                    },
                },
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate leaky independent summary");

            assert!(matches!(
                outcome,
                ProjectionOutcome::Blocked {
                    verdict: ReleaseVerdict::Deny,
                    ..
                }
            ));
        }

        /// Requesting an unapproved source column absent from the U02 disclosure inventory
        /// or using a Protected column as a public label in `RestrictedAggregate` mode is Denied.
        #[test]
        fn unapproved_or_protected_label_column_rejected_against_u02_inventory() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);

            let mut spec_unapproved_col = build_spec(&fixture, public_query, Vec::new());
            spec_unapproved_col
                .approved_labels
                .push(ApprovedColumnSpec {
                    source_field: "internal_code".to_owned(),
                    public_label: "secret_code".to_owned(),
                    semantic_type: SemanticType::String,
                });

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec_unapproved_col,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate unapproved source column");

            match outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(deny_reasons.iter().any(|r| matches!(
                        r,
                        ProjectionReason::UnapprovedSourceColumn { source_field, .. }
                            if source_field == "internal_code"
                    )));
                }
                ProjectionOutcome::Staged(_) => {
                    panic!("unapproved source column absent from U02 inventory must be denied");
                }
            }
        }

        /// Fuzz and stress probe (`#111` Test plan):
        /// Deterministic seeded PRNG varying private IDs, cuts, prior observations, notes,
        /// row permutations, and per-unit splits while fixing the permitted public projection
        /// across 32 distinct private histories.
        #[test]
        fn fuzz_and_stress_varying_private_ids_prior_observations_and_notes_yields_identical_bytes()
        {
            const SEED: u64 = 0x5EED_0006_DC02_CAFE;
            let mut rng = SEED;
            let mut next_u64 = || -> u64 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };

            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let summary_disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            assert_eq!(
                public_query.numeric_profile,
                fixture.public_inputs.numeric_profile
            );
            assert_eq!(
                public_query.execution_profile,
                fixture.public_inputs.execution_profile
            );

            let mut canonical_bytes: Option<Vec<u8>> = None;
            let mut mapping_digests = BTreeSet::new();

            for trial in 0..32u64 {
                let eng_splits: [i128; 5] = {
                    let s0 = 15_000 + i128::from(next_u64() % 7_000);
                    let s1 = 15_000 + i128::from(next_u64() % 7_000);
                    let s2 = 15_000 + i128::from(next_u64() % 7_000);
                    let s3 = 15_000 + i128::from(next_u64() % 7_000);
                    let s4 = 100_000 - (s0 + s1 + s2 + s3);
                    [s0, s1, s2, s3, s4]
                };
                let ops_splits: [i128; 5] = {
                    let s0 = 25_000 + i128::from(next_u64() % 10_000);
                    let s1 = 25_000 + i128::from(next_u64() % 10_000);
                    let s2 = 25_000 + i128::from(next_u64() % 10_000);
                    let s3 = 25_000 + i128::from(next_u64() % 10_000);
                    let s4 = 150_000 - (s0 + s1 + s2 + s3);
                    [s0, s1, s2, s3, s4]
                };

                let mut records = Vec::with_capacity(10);
                for (i, amt) in eng_splits.iter().enumerate() {
                    let salt = next_u64();
                    records.push(FixturePrivateRecord {
                        grain_id: format!("fuzz.g.{trial}.{i}.{salt:016x}"),
                        employee_id: format!("fuzz.emp.{trial}.{i}.{salt:016x}"),
                        department: "engineering".to_owned(),
                        quarter: "2026-Q1".to_owned(),
                        amount_cents: *amt,
                        evidence_ref: format!("ev://private/fuzz-{trial}/prior-{salt:016x}"),
                        internal_code: format!("PRIV-{salt:08x}"),
                    });
                }
                for (i, amt) in ops_splits.iter().enumerate() {
                    let salt = next_u64();
                    records.push(FixturePrivateRecord {
                        grain_id: format!("fuzz.g.{trial}.op.{i}.{salt:016x}"),
                        employee_id: format!("fuzz.emp.{trial}.op.{i}.{salt:016x}"),
                        department: "operations".to_owned(),
                        quarter: "2026-Q1".to_owned(),
                        amount_cents: *amt,
                        evidence_ref: format!("ev://private/fuzz-{trial}/op-{salt:016x}"),
                        internal_code: format!("PRIV-OP-{salt:08x}"),
                    });
                }
                // Deterministic Fisher-Yates shuffle of private record ordering.
                for i in (1..records.len()).rev() {
                    let j = usize::try_from(next_u64() % (i as u64 + 1)).expect("usize");
                    records.swap(i, j);
                }

                let cut_hi = next_u64();
                let cut_lo = next_u64();
                let history = FixturePrivateHistory {
                    label: format!("fuzz-trial-{trial}"),
                    cut_digest: format!("{cut_hi:016x}{cut_lo:016x}{trial:016x}{SEED:016x}"),
                    witness_segment_prefix: format!("seg.fuzz.{trial}.{cut_hi:08x}"),
                    issuer_key_id: format!("key-fuzz-{trial}"),
                    issuer_secret_hex: format!(
                        "{cut_lo:016x}{cut_hi:016x}{cut_hi:016x}{cut_lo:016x}"
                    ),
                    invocation_id: format!("inv-fuzz-{trial}-{cut_hi:08x}"),
                    physical_plan_id: format!("plan-fuzz-{trial}"),
                    elapsed_ms: next_u64() % 5000,
                    cache_hit: next_u64() & 1 == 1,
                    admitted_at: format!("2026-06-{:02}T10:00:00Z", 1 + (trial % 28)),
                    dispatched_at: format!("2026-06-{:02}T10:05:00Z", 1 + (trial % 28)),
                    private_note: format!("prior-obs-{cut_hi:016x}-note-{trial}"),
                    records,
                };

                let exec = execute_private_history_checked(&pair, &history);
                let anchors = resolve_u03_anchors(&history);
                let branch = PrivateBranchProvenance {
                    parent_cut_digest: format!("{trial:016x}{cut_hi:016x}{cut_lo:016x}{SEED:016x}"),
                    parent_derivation_digest: format!(
                        "{cut_lo:016x}{trial:016x}{SEED:016x}{cut_hi:016x}"
                    ),
                    overlay_digest: Some(format!(
                        "{SEED:016x}{cut_hi:016x}{trial:016x}{cut_lo:016x}"
                    )),
                    rehearsal_digest: None,
                    scenario_id: format!("priv-scenario-{trial}-{cut_lo:08x}"),
                    branch_note: Some(history.private_note.clone()),
                    parent_reference_domain: "ken.private-branch-parent/v1".to_owned(),
                    parent_link_required_for_full_replay: true,
                };

                let outcome = build_projected_claim(&ProjectionRequest {
                    private_source: &exec,
                    disclosure_decision: &disclosure,
                    release_mode: ReleaseMode::RestrictedAggregate,
                    spec: build_spec(&fixture, public_query.clone(), anchors),
                    target: PublicationTarget::IndependentSummary {
                        assessment: IndependentSummaryAssessment {
                            assessment_id: format!("assess.fuzz.{trial}"),
                            summary_disclosure_decision: &summary_disclosure,
                            residual_partition_digest: None,
                        },
                    },
                    branch_provenance: Some(branch),
                    limits: default_limits(),
                    exec_budget: ExactBudget::default(),
                })
                .expect("build fuzz trial summary");

                let ProjectionOutcome::Staged(staged) = outcome else {
                    panic!("fuzz trial {trial} (seed {SEED:#x}) unexpectedly blocked: {outcome:?}");
                };

                if let Some(expected) = &canonical_bytes {
                    assert_eq!(
                        staged.projected_bytes(),
                        expected.as_slice(),
                        "fuzz trial {trial} (seed {SEED:#x}) diverged in projected bytes"
                    );
                } else {
                    canonical_bytes = Some(staged.projected_bytes().to_vec());
                }
                assert!(
                    mapping_digests.insert(staged.private_mapping().mapping_digest().to_owned()),
                    "distinct private histories must have distinct trusted-side mapping digests"
                );
            }
            assert_eq!(mapping_digests.len(), 32);
        }

        /// F-11 regression: a caller holding an `Allow` under `RestrictedAggregate` cannot
        /// escalate `ProjectionRequest::release_mode` to `FullDisclosure` (neither on a report
        /// nor to export private parent digests on a `ReplayableBranch`).
        #[test]
        fn release_mode_escalation_beyond_disclosure_decision_is_denied() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            assert_eq!(disclosure.verdict(), ReleaseVerdict::Allow);
            assert_eq!(
                disclosure.authority_decision().release_mode(),
                ReleaseMode::RestrictedAggregate
            );
            assert_eq!(
                disclosure.authority_decision().audience(),
                AUDIENCE_RESTRICTED
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::FullDisclosure,
                spec: spec.clone(),
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate escalated release_mode");

            match outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.contains(&ProjectionReason::ReleaseModeMismatch {
                            authorized: ReleaseMode::RestrictedAggregate,
                            requested: ReleaseMode::FullDisclosure,
                        }),
                        "expected ReleaseModeMismatch, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!(
                        "escalating RestrictedAggregate decision to FullDisclosure must be Denied"
                    );
                }
            }

            // Escalation on ReplayableBranch with private parent digests must also be Denied
            // with both ReleaseModeMismatch and ForbiddenParentLink.
            let branch_provenance = PrivateBranchProvenance {
                parent_cut_digest: fixture.branch_boundary.private_parent_cut_digest.clone(),
                parent_derivation_digest: fixture
                    .branch_boundary
                    .private_parent_derivation_digest
                    .clone(),
                overlay_digest: None,
                rehearsal_digest: None,
                scenario_id: fixture.branch_boundary.private_scenario_id.clone(),
                branch_note: None,
                parent_reference_domain: fixture.branch_boundary.parent_reference_domain.clone(),
                parent_link_required_for_full_replay: true,
            };
            let branch_outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::FullDisclosure,
                spec,
                target: PublicationTarget::ReplayableBranch {
                    authorized_parent: Some(AuthorizedPublicParentRef {
                        parent_projected_cut_digest: fixture
                            .branch_boundary
                            .private_parent_cut_digest
                            .clone(),
                        parent_claim_digest: fixture
                            .branch_boundary
                            .private_parent_derivation_digest
                            .clone(),
                        public_branch_label: "escalated-parent".to_owned(),
                        authorized_relationship: "rel.parent_link".to_owned(),
                    }),
                },
                branch_provenance: Some(branch_provenance),
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate escalated ReplayableBranch");

            match branch_outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.contains(&ProjectionReason::ReleaseModeMismatch {
                            authorized: ReleaseMode::RestrictedAggregate,
                            requested: ReleaseMode::FullDisclosure,
                        }),
                        "expected ReleaseModeMismatch, got {deny_reasons:?}"
                    );
                    assert!(
                        deny_reasons
                            .iter()
                            .any(|r| matches!(r, ProjectionReason::ForbiddenParentLink { .. })),
                        "expected ForbiddenParentLink under RestrictedAggregate authority, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!(
                        "escalated ReplayableBranch exporting private parent digests must be Denied"
                    );
                }
            }
        }

        /// F-11 regression: a private execution receipt executed for a different audience
        /// than the bound `DisclosureDecision` must be denied fail-closed.
        #[test]
        fn receipt_audience_mismatch_against_disclosure_decision_is_denied() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            assert_eq!(disclosure.verdict(), ReleaseVerdict::Allow);

            let exec_other_audience = execute_private_history_checked_for_audience(
                &pair,
                &fixture.paired_histories.history_alpha,
                "audience.internal-admin",
            );
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_other_audience,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate mismatched audience receipt");

            match outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.contains(&ProjectionReason::AudienceBindingMismatch {
                            authorized: AUDIENCE_RESTRICTED.to_owned(),
                            observed: "audience.internal-admin".to_owned(),
                        }),
                        "expected AudienceBindingMismatch, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!(
                        "receipt from audience.internal-admin must not stage under audience.partner-summary decision"
                    );
                }
            }
        }

        /// F-12 regression: a lexicographically earlier `Public` surface sharing the same
        /// `output_alias` must not shadow a `Protected`/`Forbidden`/`Unknown` entry.
        #[test]
        fn public_surface_cannot_shadow_protected_entry_sharing_alias() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            // Query with two Protected measures so one can be smuggled into approved_labels
            // while the other remains a valid approved_measure.
            let two_measure_query = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Group {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "PrivatePayroll".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    keys: vec![
                        GroupKey {
                            alias: "department".to_owned(),
                            expr: Expr::Field {
                                field_id: "department".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                        GroupKey {
                            alias: "quarter".to_owned(),
                            expr: Expr::Field {
                                field_id: "quarter".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                    ],
                    measures: vec![
                        Measure {
                            alias: "payroll_total_cents".to_owned(),
                            op: AggregateOp::Sum,
                            expr: Some(Expr::Field {
                                field_id: "payroll_total_cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactInt,
                        },
                        Measure {
                            alias: "payroll_mirror_cents".to_owned(),
                            op: AggregateOp::Sum,
                            expr: Some(Expr::Field {
                                field_id: "payroll_total_cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            }),
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                },
            };
            // Attach a Public extra surface whose logical_location == "payroll_total_cents"
            // (< "rows.col.payroll_total_cents" in BTreeMap order).
            let shadowing_surface = SurfaceAttachment {
                logical_location: "payroll_total_cents".to_owned(),
                surface_kind: SurfaceKind::Metadata,
                source_fields: BTreeSet::new(),
                stable_references: BTreeSet::new(),
                explicit_roles: BTreeSet::from([EvidenceRole::Public]),
                association_label: None,
                unclassified: false,
            };
            let disclosure = evaluate_u02_disclosure_with_options(
                &pair,
                &authorizer,
                DisclosureEvalOpts {
                    query: two_measure_query.clone(),
                    audience: AUDIENCE_RESTRICTED,
                    mode: ReleaseMode::RestrictedAggregate,
                    requested_fields: BTreeSet::from([
                        "department".to_owned(),
                        "quarter".to_owned(),
                        "payroll_total_cents".to_owned(),
                    ]),
                    extra_surfaces: vec![shadowing_surface],
                    stable_references: Vec::new(),
                    principal: "analyst.alice",
                },
            );
            assert_eq!(
                disclosure.verdict(),
                ReleaseVerdict::Allow,
                "U02 disclosure should allow RestrictedAggregate: deny={:?}, review={:?}",
                disclosure.deny_reasons(),
                disclosure.review_reasons()
            );
            // Confirm shadowing precondition: two entries share output_alias == "payroll_total_cents",
            // with the lexicographically earlier one Public and the later one Protected.
            let matching_classes: Vec<_> = disclosure
                .inventory()
                .entries()
                .values()
                .filter(|e| e.output_alias == "payroll_total_cents")
                .map(|e| (e.logical_location.as_str(), e.effective_classification))
                .collect();
            assert_eq!(matching_classes.len(), 2);
            assert_eq!(matching_classes[0].0, "payroll_total_cents");
            assert_eq!(
                matching_classes[0].1,
                ken_bundle::publisher::FieldClassification::Public
            );
            assert_eq!(matching_classes[1].0, "rows.col.payroll_total_cents");
            assert_eq!(
                matching_classes[1].1,
                ken_bundle::publisher::FieldClassification::Protected
            );

            let exec_alpha = execute_private_history_checked_custom(
                &pair,
                &fixture.paired_histories.history_alpha,
                AUDIENCE_RESTRICTED,
                &two_measure_query,
            );
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = ProjectionSpec {
                public_relation: fixture.public_inputs.public_relation.clone(),
                approved_labels: vec![
                    ApprovedColumnSpec {
                        source_field: "department".to_owned(),
                        public_label: "department".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    ApprovedColumnSpec {
                        source_field: "quarter".to_owned(),
                        public_label: "quarter".to_owned(),
                        semantic_type: SemanticType::String,
                    },
                    // Attempt to export Protected column as a public label via Public alias shadow!
                    ApprovedColumnSpec {
                        source_field: "payroll_total_cents".to_owned(),
                        public_label: "leaked_total_label".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                    },
                ],
                approved_measures: vec![ApprovedColumnSpec {
                    source_field: "payroll_mirror_cents".to_owned(),
                    public_label: "total_comp_cents".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                }],
                approved_cell_keys: None,
                require_all_approved_cells: false,
                checked_cell_anchors: BTreeMap::new(),
                public_query,
            };

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate shadowed protected label");

            match outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.iter().any(|r| matches!(
                            r,
                            ProjectionReason::UnapprovedSourceColumn { source_field, .. }
                                if source_field == "payroll_total_cents"
                        )),
                        "expected UnapprovedSourceColumn for shadowed protected column, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!(
                        "Public surface sharing alias 'payroll_total_cents' must not shadow Protected row entry"
                    );
                }
            }
        }

        /// F-13 regression: `IndependentSummary` must cross-check all projected columns against
        /// `assessment.summary_disclosure_decision.inventory()`.
        #[test]
        fn independent_summary_cross_checks_projected_columns_against_summary_inventory() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let full_authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &full_authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            assert_eq!(disclosure.verdict(), ReleaseVerdict::Allow);

            // Build an independent summary disclosure decision that only covers `quarter` and
            // `payroll_total_cents` (omitting `department`).
            let summary_query_without_dept = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Group {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "PrivatePayroll".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    keys: vec![GroupKey {
                        alias: "quarter".to_owned(),
                        expr: Expr::Field {
                            field_id: "quarter".to_owned(),
                            semantic_type: SemanticType::String,
                        },
                    }],
                    measures: vec![Measure {
                        alias: "payroll_total_cents".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(Expr::Field {
                            field_id: "payroll_total_cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            };
            let summary_authorizer = synthetic_policy_with_options(
                &pair,
                AUDIENCE_RESTRICTED,
                "restricted_aggregate",
                "public",
                &["quarter", "payroll_total_cents"],
            );
            let summary_disclosure = evaluate_u02_disclosure_with_options(
                &pair,
                &summary_authorizer,
                DisclosureEvalOpts {
                    query: summary_query_without_dept,
                    audience: AUDIENCE_RESTRICTED,
                    mode: ReleaseMode::RestrictedAggregate,
                    requested_fields: BTreeSet::from([
                        "quarter".to_owned(),
                        "payroll_total_cents".to_owned(),
                    ]),
                    extra_surfaces: Vec::new(),
                    stable_references: Vec::new(),
                    principal: "analyst.alice",
                },
            );
            assert_eq!(summary_disclosure.verdict(), ReleaseVerdict::Allow);

            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::IndependentSummary {
                    assessment: IndependentSummaryAssessment {
                        assessment_id: "assess.u06.missing-summary-col".to_owned(),
                        summary_disclosure_decision: &summary_disclosure,
                        residual_partition_digest: None,
                    },
                },
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate summary inventory missing projected column");

            match outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.iter().any(|r| matches!(
                            r,
                            ProjectionReason::UnapprovedSourceColumn { source_field, .. }
                                if source_field == "department"
                        )),
                        "expected UnapprovedSourceColumn for department missing from summary inventory, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!(
                        "IndependentSummary must deny projected columns missing from summary inventory"
                    );
                }
            }
        }

        /// F-13 + F-11 regression: `IndependentSummary` must verify `summary_disclosure_decision`
        /// authority `release_mode` and `audience` match the projection request and private receipt.
        #[test]
        fn independent_summary_mismatched_summary_authority_mode_or_audience_is_denied() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            assert_eq!(disclosure.verdict(), ReleaseVerdict::Allow);

            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            // Case A: summary_disclosure authorized for FullDisclosure while request is RestrictedAggregate.
            let full_disc_authorizer = synthetic_policy_with_options(
                &pair,
                AUDIENCE_RESTRICTED,
                "full_disclosure",
                "public",
                &["department", "quarter", "payroll_total_cents"],
            );
            let summary_full_disc = evaluate_u02_disclosure_with_options(
                &pair,
                &full_disc_authorizer,
                DisclosureEvalOpts {
                    query: private_aggregate_query(),
                    audience: AUDIENCE_RESTRICTED,
                    mode: ReleaseMode::FullDisclosure,
                    requested_fields: BTreeSet::from([
                        "department".to_owned(),
                        "quarter".to_owned(),
                        "payroll_total_cents".to_owned(),
                    ]),
                    extra_surfaces: Vec::new(),
                    stable_references: Vec::new(),
                    principal: "analyst.alice",
                },
            );
            assert_eq!(summary_full_disc.verdict(), ReleaseVerdict::Allow);

            let outcome_mode = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: spec.clone(),
                target: PublicationTarget::IndependentSummary {
                    assessment: IndependentSummaryAssessment {
                        assessment_id: "assess.u06.wrong-mode".to_owned(),
                        summary_disclosure_decision: &summary_full_disc,
                        residual_partition_digest: None,
                    },
                },
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate mismatched summary mode");

            match outcome_mode {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.contains(&ProjectionReason::ReleaseModeMismatch {
                            authorized: ReleaseMode::FullDisclosure,
                            requested: ReleaseMode::RestrictedAggregate,
                        }),
                        "expected ReleaseModeMismatch on summary authority, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!("mismatched summary release_mode must be Denied");
                }
            }

            // Case B: summary_disclosure authorized for a different audience.
            let other_aud_authorizer = synthetic_policy_with_options(
                &pair,
                "audience.other-partner",
                "restricted_aggregate",
                "public",
                &["department", "quarter", "payroll_total_cents"],
            );
            let summary_other_aud = evaluate_u02_disclosure_with_options(
                &pair,
                &other_aud_authorizer,
                DisclosureEvalOpts {
                    query: private_aggregate_query(),
                    audience: "audience.other-partner",
                    mode: ReleaseMode::RestrictedAggregate,
                    requested_fields: BTreeSet::from([
                        "department".to_owned(),
                        "quarter".to_owned(),
                        "payroll_total_cents".to_owned(),
                    ]),
                    extra_surfaces: Vec::new(),
                    stable_references: Vec::new(),
                    principal: "analyst.alice",
                },
            );
            assert_eq!(summary_other_aud.verdict(), ReleaseVerdict::Allow);

            let outcome_aud = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::IndependentSummary {
                    assessment: IndependentSummaryAssessment {
                        assessment_id: "assess.u06.wrong-audience".to_owned(),
                        summary_disclosure_decision: &summary_other_aud,
                        residual_partition_digest: None,
                    },
                },
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate mismatched summary audience");

            match outcome_aud {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.contains(&ProjectionReason::AudienceBindingMismatch {
                            authorized: "audience.other-partner".to_owned(),
                            observed: AUDIENCE_RESTRICTED.to_owned(),
                        }),
                        "expected AudienceBindingMismatch on summary authority, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!("mismatched summary audience must be Denied");
                }
            }
        }

        /// F-14 regression: `check_no_private_digest_leak` must block staging if private
        /// `trust_snapshot_digest`, `admission_policy_digest`, `scope_digest`, or distinct
        /// private `query_ir_digest` appears in the staged projected bytes.
        #[test]
        fn private_trust_policy_scope_and_query_ir_digests_cannot_leak_into_projected_bytes() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let anchors = resolve_u03_anchors(&fixture.paired_histories.history_alpha);

            let private_digests = [
                (
                    "originalTrustSnapshotDigest",
                    exec_alpha.receipt.trust_snapshot_digest.as_str(),
                ),
                (
                    "originalAdmissionPolicyDigest",
                    exec_alpha.receipt.admission_policy_digest.as_str(),
                ),
                (
                    "originalScopeDigest",
                    exec_alpha.receipt.scope_digest.as_str(),
                ),
                (
                    "originalQueryIrDigest",
                    exec_alpha
                        .receipt
                        .derivation_receipt
                        .query_ir_digest
                        .as_str(),
                ),
            ];

            for (expected_label, digest) in private_digests {
                let leaky_relation = format!("PublicSummary_{digest}");
                let public_query = public_replay_query(&leaky_relation);
                let mut spec = build_spec(&fixture, public_query, anchors.clone());
                spec.public_relation = leaky_relation;

                let outcome = build_projected_claim(&ProjectionRequest {
                    private_source: &exec_alpha,
                    disclosure_decision: &disclosure,
                    release_mode: ReleaseMode::RestrictedAggregate,
                    spec,
                    target: PublicationTarget::RestrictedAggregateReport,
                    branch_provenance: None,
                    limits: default_limits(),
                    exec_budget: ExactBudget::default(),
                })
                .expect("evaluate private digest leak");

                match outcome {
                    ProjectionOutcome::Blocked {
                        verdict,
                        deny_reasons,
                        ..
                    } => {
                        assert_eq!(
                            verdict,
                            ReleaseVerdict::Deny,
                            "leaked {expected_label} must yield Deny"
                        );
                        assert!(
                            deny_reasons.iter().any(|r| matches!(
                                r,
                                ProjectionReason::PrivateDigestLeakDetected { detail }
                                    if detail.contains(expected_label)
                            )),
                            "expected PrivateDigestLeakDetected naming {expected_label}, got {deny_reasons:?}"
                        );
                    }
                    ProjectionOutcome::Staged(_) => {
                        panic!(
                            "private {expected_label} leaked into staged projected bytes without denial"
                        );
                    }
                }
            }
        }

        fn public_material_branch_fixture() -> (
            FixtureFile,
            CheckedCatalogPair,
            DisclosureDecision,
            CheckedExecutionResult,
            ProjectionSpec,
            PrivateBranchProvenance,
        ) {
            let fixture = load_fixture();
            let base = json!({
                "format": "wesley-data-catalog/v2",
                "semanticProfile": "ken.semantic/v1",
                "numericProfiles": ["bunny.exact/v1", "ken.binary64.finite/v1"],
                "lawIds": ["D01", "D02", "D03", "D04", "D05", "D06", "S01"],
                "relations": [
                    {
                        "name": "PrivatePayroll",
                        "layer": "silver",
                        "grain": ["grain_id", "department", "quarter"],
                        "fields": [
                            {
                                "id": "grain_id",
                                "physicalType": "String",
                                "semanticType": {
                                    "quantityKind": "Identifier",
                                    "unit": "unitless",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            },
                            {
                                "id": "employee_id",
                                "physicalType": "String",
                                "semanticType": {
                                    "quantityKind": "Identifier",
                                    "unit": "unitless",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            },
                            {
                                "id": "department",
                                "physicalType": "String",
                                "semanticType": {
                                    "quantityKind": "Dimension",
                                    "unit": "unitless",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            },
                            {
                                "id": "quarter",
                                "physicalType": "String",
                                "semanticType": {
                                    "quantityKind": "Dimension",
                                    "unit": "unitless",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            },
                            {
                                "id": "payroll_total_cents",
                                "physicalType": "Int64",
                                "semanticType": {
                                    "quantityKind": "Money",
                                    "unit": "USD_CENTS",
                                    "currency": "USD",
                                    "temporalRole": null,
                                    "law": "SUM",
                                    "additiveAcross": ["grain_id", "department", "quarter"],
                                    "zeroDenominator": null
                                }
                            },
                            {
                                "id": "internal_code",
                                "physicalType": "String",
                                "semanticType": {
                                    "quantityKind": "Identifier",
                                    "unit": "unitless",
                                    "currency": null,
                                    "temporalRole": null,
                                    "law": "NON_ADDITIVE",
                                    "additiveAcross": [],
                                    "zeroDenominator": null
                                }
                            }
                        ]
                    }
                ]
            });
            let base_str = serde_json::to_string(&base).expect("serialize base catalog");
            let parsed_base =
                ken_catalog::load_catalog_v2_json(&base_str).expect("parse base catalog");
            let base_digest =
                ken_catalog::catalog_digest_hex(&parsed_base).expect("digest base catalog");
            let companion = json!({
                "format": "ken.evidence-catalog/v1",
                "baseCatalogDigest": base_digest,
                "relations": {
                    "PrivatePayroll": {
                        "privacyUnit": {
                            "domain": "domain.employee.synthetic",
                            "key": ["employee_id"]
                        },
                        "fields": {
                            "grain_id": {
                                "nullable": false,
                                "domain": "domain.grain.synthetic",
                                "roles": ["direct"]
                            },
                            "employee_id": {
                                "nullable": false,
                                "domain": "domain.employee.synthetic",
                                "roles": ["direct"]
                            },
                            "department": {
                                "nullable": false,
                                "domain": null,
                                "roles": ["public"]
                            },
                            "quarter": {
                                "nullable": false,
                                "domain": null,
                                "roles": ["public"]
                            },
                            "payroll_total_cents": {
                                "nullable": false,
                                "domain": null,
                                "roles": ["public"]
                            },
                            "internal_code": {
                                "nullable": false,
                                "domain": "domain.internal-code.synthetic",
                                "roles": ["direct"]
                            }
                        }
                    }
                },
                "relationships": {}
            });
            let companion_str = serde_json::to_string(&companion).expect("serialize companion");
            let pair =
                load_checked_catalog_pair_json(&base_str, &companion_str).expect("load pair");

            let allowed_fields = ["department", "quarter", "payroll_total_cents"];
            let grant_json = json!({
                "grantId": "grant-public-material-branch",
                "effect": "allow",
                "effectiveInterval": {
                    "notBeforeEpochSecs": 1_767_225_600,
                    "notAfterEpochSecs": 1_798_761_600
                },
                "mode": "public_material",
                "principals": ["analyst.alice"],
                "audience": AUDIENCE_RESTRICTED,
                "purpose": "purpose.restricted-summary",
                "destination": "dest.partner-drop",
                "operations": ["export_summary"],
                "catalogPair": {
                    "baseCatalogDigest": pair.base_digest(),
                    "sidecarDigest": pair.companion_digest()
                },
                "scopes": ["PrivatePayroll"],
                "allowedFields": allowed_fields,
                "allowedRelationships": ["rel.public_branch_parent"],
                "allowedOutputShapes": ["claim.projected/v1"],
                "allowedTemplates": ["template.restricted-sum/v1"],
                "distributionConditions": ["cond.no-redistribution"]
            });
            let classifications_json = json!({
                "department": "public",
                "quarter": "public",
                "payroll_total_cents": "public",
                "employee_id": "forbidden",
                "grain_id": "forbidden",
                "internal_code": "forbidden"
            });
            let limits_json = json!({
                "maxUnits": 10000,
                "maxCells": 128,
                "maxBytes": 1_048_576,
                "maxWorkSteps": 200_000
            });
            let policy_json = json!({
                "version": "ken.release-policy/v1",
                "policyId": "policy.dc02.u06.public-branch",
                "revision": 1,
                "issuer": "ken.policy-owner.synthetic/v1",
                "effectiveInterval": {
                    "notBeforeEpochSecs": 1_767_225_600,
                    "notAfterEpochSecs": 1_798_761_600
                },
                "permittedPrincipals": ["analyst.alice"],
                "permittedAudiences": [AUDIENCE_RESTRICTED],
                "permittedPurposes": ["purpose.restricted-summary"],
                "permittedDestinations": ["dest.partner-drop"],
                "distributionConditions": ["cond.no-redistribution"],
                "catalogPair": {
                    "baseCatalogDigest": pair.base_digest(),
                    "sidecarDigest": pair.companion_digest()
                },
                "providerNamespaces": [NAMESPACE],
                "permittedCutScopes": ["PrivatePayroll"],
                "unitOfProtection": "employee_id",
                "identityDomains": ["domain.employee.synthetic"],
                "exportableFields": allowed_fields,
                "exportableRelationships": ["rel.public_branch_parent"],
                "permittedTransformations": ["identity", "group_key", "agg_sum", "surface_attachment"],
                "permittedOperations": ["export_summary"],
                "permittedOutputShapes": ["claim.projected/v1"],
                "permittedTemplates": ["template.restricted-sum/v1"],
                "auxiliaryKnowledgeAssumptions": ["aux.none-declared"],
                "compositionDomain": "domain.synthetic.payroll-2026",
                "restrictedAggregate": {
                    "minDistinctUnits": 5,
                    "contributionBounds": {
                        "minMinorUnits": 0,
                        "maxMinorUnits": 50000
                    }
                },
                "protectedFacts": ["fact.individual-salary"],
                "reviewTriggers": [],
                "analysisLimits": limits_json,
                "fieldClassifications": classifications_json,
                "grants": [grant_json]
            });
            let policy =
                parse_release_policy_json(&policy_json.to_string()).expect("parse public policy");
            let mut registry = TrustedPolicyRegistry::new(["ken.policy-owner.synthetic/v1"]);
            registry.register_policy(policy).expect("register policy");
            let authorizer = ReleaseAuthorizer::new(registry);

            let candidate = CandidateQuerySpec {
                dataset_id: "PrivatePayrollSummary".to_owned(),
                query: private_aggregate_query(),
                hidden_joins: Vec::new(),
                extra_surfaces: Vec::new(),
                stable_references: Vec::new(),
            };
            let auth_req = ReleaseAuthRequest {
                policy_id: "policy.dc02.u06.public-branch".to_owned(),
                policy_revision: 1,
                principal: "analyst.alice".to_owned(),
                audience: AUDIENCE_RESTRICTED.to_owned(),
                purpose: "purpose.restricted-summary".to_owned(),
                destination: "dest.partner-drop".to_owned(),
                operation: "export_summary".to_owned(),
                catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                    .expect("catalog pair binding"),
                provider_namespace: NAMESPACE.to_owned(),
                scope: "PrivatePayroll".to_owned(),
                mode: ReleaseMode::PublicMaterial,
                requested_fields: BTreeSet::from([
                    "department".to_owned(),
                    "quarter".to_owned(),
                    "payroll_total_cents".to_owned(),
                ]),
                requested_relationships: BTreeSet::from(["rel.public_branch_parent".to_owned()]),
                requested_transformations: BTreeSet::from([
                    "identity".to_owned(),
                    "group_key".to_owned(),
                    "agg_sum".to_owned(),
                ]),
                output_shape: "claim.projected/v1".to_owned(),
                template: "template.restricted-sum/v1".to_owned(),
                distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
                evaluated_at_epoch_secs: 1_775_000_000,
                query_access: QueryAccessState::Established,
                session_export: SessionExportState::Authorized,
                overlap_resolution: OverlapResolution::Resolved,
                history_availability: HistoryAvailability::Available,
                active_review_triggers: BTreeSet::new(),
            };
            let context = DisclosureContext {
                prior_releases: Vec::new(),
                auxiliary_associations: vec![AuxiliaryAssociation {
                    association_id: "public_branch_parent".to_owned(),
                    left_domains: BTreeSet::new(),
                    right_domains: BTreeSet::new(),
                    left_fields: BTreeSet::from([SourceFieldRef::new(
                        "PrivatePayroll",
                        "department",
                    )]),
                    right_fields: BTreeSet::from([SourceFieldRef::new(
                        "PrivatePayroll",
                        "department",
                    )]),
                    roles: BTreeSet::from([EvidenceRole::Public]),
                    policy_relationship_label: Some("rel.public_branch_parent".to_owned()),
                }],
                trusted_association_labels: BTreeMap::new(),
            };
            let disclosure = DisclosureClassifier::new()
                .evaluate(&pair, &authorizer, &auth_req, &candidate, &context)
                .expect("evaluate U02 disclosure for PublicMaterial branch");
            assert_eq!(
                disclosure.verdict(),
                ReleaseVerdict::Allow,
                "PublicMaterial disclosure must Allow: deny={:?}, review={:?}",
                disclosure.deny_reasons(),
                disclosure.review_reasons()
            );

            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );
            let branch_provenance = PrivateBranchProvenance {
                parent_cut_digest: fixture.branch_boundary.private_parent_cut_digest.clone(),
                parent_derivation_digest: fixture
                    .branch_boundary
                    .private_parent_derivation_digest
                    .clone(),
                overlay_digest: Some(fixture.branch_boundary.private_overlay_digest.clone()),
                rehearsal_digest: Some("d".repeat(64)),
                scenario_id: fixture.branch_boundary.private_scenario_id.clone(),
                branch_note: Some(fixture.branch_boundary.private_branch_note.clone()),
                parent_reference_domain: fixture.branch_boundary.parent_reference_domain.clone(),
                parent_link_required_for_full_replay: true,
            };

            (
                fixture,
                pair,
                disclosure,
                exec_alpha,
                spec,
                branch_provenance,
            )
        }

        /// FB-2 regression: in `PublicMaterial` mode, smuggling swapped private parent digests,
        /// overlay/rehearsal digests, or private receipt digests via `AuthorizedPublicParentRef`
        /// MUST return `Blocked(Deny)` (while a fresh public parent ref stages cleanly).
        #[test]
        fn public_material_replayable_branch_rejects_smuggled_private_digests_in_parent_ref() {
            let (_fixture, _pair, disclosure, exec_alpha, spec, bp) =
                public_material_branch_fixture();

            let fresh_public_cut = "1".repeat(64);
            let fresh_public_claim = "2".repeat(64);

            // Control: legitimate fresh public parent digests stage cleanly in PublicMaterial mode.
            let control = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::PublicMaterial,
                spec: spec.clone(),
                target: PublicationTarget::ReplayableBranch {
                    authorized_parent: Some(AuthorizedPublicParentRef {
                        parent_projected_cut_digest: fresh_public_cut.clone(),
                        parent_claim_digest: fresh_public_claim.clone(),
                        public_branch_label: "public-branch-v1".to_owned(),
                        authorized_relationship: "rel.public_branch_parent".to_owned(),
                    }),
                },
                branch_provenance: Some(bp.clone()),
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate control PublicMaterial ReplayableBranch");
            assert!(
                matches!(control, ProjectionOutcome::Staged(_)),
                "legitimate public parent ref should stage in PublicMaterial mode, got {control:?}"
            );

            let orig = &exec_alpha.receipt;
            let orig_deriv = &orig.derivation_receipt;
            let overlay = bp.overlay_digest.clone().expect("overlay digest");
            let rehearsal = bp.rehearsal_digest.clone().expect("rehearsal digest");
            let witness = orig
                .accepted_witness_digests
                .first()
                .expect("witness digest")
                .clone();

            let smuggling_cases: Vec<(&str, String, String)> = vec![
                (
                    "swapped bp.parent_derivation_digest / bp.parent_cut_digest",
                    bp.parent_derivation_digest.clone(),
                    bp.parent_cut_digest.clone(),
                ),
                (
                    "bp.parent_derivation_digest in parent_projected_cut_digest",
                    bp.parent_derivation_digest.clone(),
                    fresh_public_claim.clone(),
                ),
                (
                    "bp.parent_cut_digest in parent_claim_digest",
                    fresh_public_cut.clone(),
                    bp.parent_cut_digest.clone(),
                ),
                (
                    "bp.overlay_digest in parent_projected_cut_digest",
                    overlay.clone(),
                    fresh_public_claim.clone(),
                ),
                (
                    "bp.overlay_digest in parent_claim_digest",
                    fresh_public_cut.clone(),
                    overlay,
                ),
                (
                    "bp.rehearsal_digest in parent_projected_cut_digest",
                    rehearsal.clone(),
                    fresh_public_claim.clone(),
                ),
                (
                    "bp.rehearsal_digest in parent_claim_digest",
                    fresh_public_cut.clone(),
                    rehearsal,
                ),
                (
                    "orig.derivation_receipt.cut_digest in parent_projected_cut_digest",
                    orig_deriv.cut_digest.clone(),
                    fresh_public_claim.clone(),
                ),
                (
                    "orig.derivation_receipt.cut_digest in parent_claim_digest",
                    fresh_public_cut.clone(),
                    orig_deriv.cut_digest.clone(),
                ),
                (
                    "orig.checked_receipt_digest in parent_projected_cut_digest",
                    orig.checked_receipt_digest.clone(),
                    fresh_public_claim.clone(),
                ),
                (
                    "orig.checked_receipt_digest in parent_claim_digest",
                    fresh_public_cut.clone(),
                    orig.checked_receipt_digest.clone(),
                ),
                (
                    "orig.trust_snapshot_digest in parent_projected_cut_digest",
                    orig.trust_snapshot_digest.clone(),
                    fresh_public_claim.clone(),
                ),
                (
                    "orig.admission_policy_digest in parent_claim_digest",
                    fresh_public_cut.clone(),
                    orig.admission_policy_digest.clone(),
                ),
                (
                    "orig.scope_digest in parent_projected_cut_digest",
                    orig.scope_digest.clone(),
                    fresh_public_claim.clone(),
                ),
                (
                    "orig.derivation_receipt.query_ir_digest in parent_claim_digest",
                    fresh_public_cut.clone(),
                    orig_deriv.query_ir_digest.clone(),
                ),
                (
                    "orig.accepted_witness_digests[0] in parent_projected_cut_digest",
                    witness,
                    fresh_public_claim,
                ),
            ];

            for (case_name, cut_digest, claim_digest) in smuggling_cases {
                let outcome = build_projected_claim(&ProjectionRequest {
                    private_source: &exec_alpha,
                    disclosure_decision: &disclosure,
                    release_mode: ReleaseMode::PublicMaterial,
                    spec: spec.clone(),
                    target: PublicationTarget::ReplayableBranch {
                        authorized_parent: Some(AuthorizedPublicParentRef {
                            parent_projected_cut_digest: cut_digest,
                            parent_claim_digest: claim_digest,
                            public_branch_label: "public-branch-v1".to_owned(),
                            authorized_relationship: "rel.public_branch_parent".to_owned(),
                        }),
                    },
                    branch_provenance: Some(bp.clone()),
                    limits: default_limits(),
                    exec_budget: ExactBudget::default(),
                })
                .expect("evaluate private digest smuggling via AuthorizedPublicParentRef");

                match outcome {
                    ProjectionOutcome::Blocked {
                        verdict,
                        deny_reasons,
                        ..
                    } => {
                        assert_eq!(
                            verdict,
                            ReleaseVerdict::Deny,
                            "case `{case_name}` must yield Deny"
                        );
                        assert!(
                            deny_reasons.iter().any(|r| matches!(
                                r,
                                ProjectionReason::ForbiddenParentLink { .. }
                                    | ProjectionReason::PrivateDigestLeakDetected { .. }
                            )),
                            "case `{case_name}` must cite ForbiddenParentLink or PrivateDigestLeakDetected, got {deny_reasons:?}"
                        );
                    }
                    ProjectionOutcome::Staged(_) => {
                        panic!(
                            "FB-2 regression: smuggled private digest `{case_name}` staged in PublicMaterial mode"
                        );
                    }
                }
            }

            // Defense-in-depth: smuggling a private digest via `public_branch_label` must also be
            // caught by `check_no_private_digest_leak` in `PublicMaterial` mode.
            let label_smuggle = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::PublicMaterial,
                spec,
                target: PublicationTarget::ReplayableBranch {
                    authorized_parent: Some(AuthorizedPublicParentRef {
                        parent_projected_cut_digest: fresh_public_cut,
                        parent_claim_digest: "3".repeat(64),
                        public_branch_label: format!(
                            "branch-{}",
                            bp.overlay_digest.as_deref().unwrap_or("")
                        ),
                        authorized_relationship: "rel.public_branch_parent".to_owned(),
                    }),
                },
                branch_provenance: Some(bp),
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate private digest smuggling in public_branch_label");

            assert!(
                matches!(
                    label_smuggle,
                    ProjectionOutcome::Blocked {
                        verdict: ReleaseVerdict::Deny,
                        ..
                    }
                ),
                "smuggling private overlay digest in public_branch_label must be Denied, got {label_smuggle:?}"
            );
        }

        /// FB-11 regression: when `projected_bytes.len() > limits.max_bytes` AND the staged bytes
        /// leak a private digest, `Deny` MUST take precedence over `Review` (preserving `Review`
        /// when oversized with no private digest leak).
        #[test]
        fn oversized_projected_bytes_with_private_digest_leak_returns_deny_over_review() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let anchors = resolve_u03_anchors(&fixture.paired_histories.history_alpha);

            let tiny_byte_limits = AnalysisLimits {
                max_units: 100,
                max_cells: 128,
                max_bytes: 64,
                max_work_steps: 100_000,
            };

            // Oversized + private digest leak -> Blocked(Deny), preserving both reasons.
            let leaky_relation = format!(
                "PublicSummary_{}",
                exec_alpha.receipt.derivation_receipt.cut_digest
            );
            let leaky_query = public_replay_query(&leaky_relation);
            let mut leaky_spec = build_spec(&fixture, leaky_query, anchors.clone());
            leaky_spec.public_relation = leaky_relation;

            let leaky_outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: leaky_spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: tiny_byte_limits,
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate oversized + private digest leak");

            match leaky_outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    review_reasons,
                    ..
                } => {
                    assert_eq!(
                        verdict,
                        ReleaseVerdict::Deny,
                        "Deny must take precedence over Review when oversized candidate leaks private digest"
                    );
                    assert!(
                        deny_reasons.iter().any(|r| matches!(
                            r,
                            ProjectionReason::PrivateDigestLeakDetected { detail }
                                if detail.contains("originalCutDigest")
                        )),
                        "expected PrivateDigestLeakDetected in deny_reasons, got {deny_reasons:?}"
                    );
                    assert!(
                        review_reasons.iter().any(|r| matches!(
                            r,
                            ProjectionReason::AnalysisBudgetExhausted {
                                limit_kind: "bytes",
                                ..
                            }
                        )),
                        "expected bytes AnalysisBudgetExhausted in review_reasons, got {review_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!("oversized candidate with private digest leak must never stage");
                }
            }

            // Control: oversized with NO private digest leak still returns Blocked(Review).
            let clean_query = public_replay_query(&fixture.public_inputs.public_relation);
            let clean_spec = build_spec(&fixture, clean_query, anchors);
            let clean_outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: clean_spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: tiny_byte_limits,
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate clean oversized candidate");

            assert!(
                matches!(
                    clean_outcome,
                    ProjectionOutcome::Blocked {
                        verdict: ReleaseVerdict::Review,
                        ..
                    }
                ),
                "oversized candidate without private digest leak should preserve Review, got {clean_outcome:?}"
            );
        }

        /// CR-1 regression: an `Allow` `DisclosureDecision` evaluated for Query A (department
        /// totals) MUST be denied when paired with a `CheckedExecutionResult` produced by a
        /// different authorized private Query B (`employee_id AS department`) on the same catalog
        /// and audience.
        #[test]
        fn disclosure_decision_for_query_a_is_denied_for_query_b_alias_swap() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let decision_query_a = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            assert_eq!(decision_query_a.verdict(), ReleaseVerdict::Allow);

            // Query B projects forbidden `employee_id` under the output alias `department`.
            let query_b = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Group {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "PrivatePayroll".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    keys: vec![
                        GroupKey {
                            alias: "department".to_owned(),
                            expr: Expr::Field {
                                field_id: "employee_id".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                        GroupKey {
                            alias: "quarter".to_owned(),
                            expr: Expr::Field {
                                field_id: "quarter".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                        },
                    ],
                    measures: vec![Measure {
                        alias: "payroll_total_cents".to_owned(),
                        op: AggregateOp::Sum,
                        expr: Some(Expr::Field {
                            field_id: "payroll_total_cents".to_owned(),
                            semantic_type: SemanticType::ExactInt,
                        }),
                        semantic_type: SemanticType::ExactInt,
                    }],
                },
            };

            let exec_query_b = execute_private_history_checked_custom(
                &pair,
                &fixture.paired_histories.history_alpha,
                AUDIENCE_RESTRICTED,
                &query_b,
            );
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = build_spec(&fixture, public_query, Vec::new());

            let outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_query_b,
                disclosure_decision: &decision_query_a,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate mismatched private query against Query A disclosure decision");

            match outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(
                        verdict,
                        ReleaseVerdict::Deny,
                        "mismatched query_ir_digest must yield Deny"
                    );
                    assert_ne!(
                        decision_query_a.query_ir_digest(),
                        exec_query_b.receipt.derivation_receipt.query_ir_digest
                    );
                    assert!(
                        deny_reasons.contains(&ProjectionReason::QueryBindingMismatch {
                            assessed: decision_query_a.query_ir_digest().to_owned(),
                            observed: exec_query_b
                                .receipt
                                .derivation_receipt
                                .query_ir_digest
                                .clone(),
                        }),
                        "expected QueryBindingMismatch in deny_reasons, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!(
                        "CR-1 regression: Allow decision for Query A staged CheckedExecutionResult from Query B (employee_id AS department)"
                    );
                }
            }

            // Also verify `IndependentSummary` rejects a `summary_disclosure_decision` bound to a
            // different query than `private_source`, even when `disclosure_decision` matches.
            let projected_query_a = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(private_aggregate_query().root),
                    fields: vec![
                        ProjectedField {
                            alias: "department".to_owned(),
                            expr: Expr::Field {
                                field_id: "department".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedField {
                            alias: "quarter".to_owned(),
                            expr: Expr::Field {
                                field_id: "quarter".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedField {
                            alias: "payroll_total_cents".to_owned(),
                            expr: Expr::Field {
                                field_id: "payroll_total_cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                },
            };
            let exec_projected_a = execute_private_history_checked_custom(
                &pair,
                &fixture.paired_histories.history_alpha,
                AUDIENCE_RESTRICTED,
                &projected_query_a,
            );
            let decision_projected_a = evaluate_u02_disclosure_with_options(
                &pair,
                &authorizer,
                DisclosureEvalOpts {
                    query: projected_query_a,
                    audience: AUDIENCE_RESTRICTED,
                    mode: ReleaseMode::RestrictedAggregate,
                    requested_fields: BTreeSet::from([
                        "department".to_owned(),
                        "quarter".to_owned(),
                        "payroll_total_cents".to_owned(),
                    ]),
                    extra_surfaces: Vec::new(),
                    stable_references: Vec::new(),
                    principal: "analyst.alice",
                },
            );
            assert_eq!(
                decision_projected_a.verdict(),
                ReleaseVerdict::Allow,
                "deny={:?}, review={:?}",
                decision_projected_a.deny_reasons(),
                decision_projected_a.review_reasons()
            );
            let summary_spec = build_spec(
                &fixture,
                public_replay_query(&fixture.public_inputs.public_relation),
                Vec::new(),
            );
            let summary_outcome = build_projected_claim(&ProjectionRequest {
                private_source: &exec_projected_a,
                disclosure_decision: &decision_projected_a,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec: summary_spec,
                target: PublicationTarget::IndependentSummary {
                    assessment: IndependentSummaryAssessment {
                        assessment_id: "assess.cr1.wrong-query-summary".to_owned(),
                        summary_disclosure_decision: &decision_query_a,
                        residual_partition_digest: None,
                    },
                },
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("evaluate IndependentSummary with mismatched summary query_ir_digest");
            match summary_outcome {
                ProjectionOutcome::Blocked {
                    verdict,
                    deny_reasons,
                    ..
                } => {
                    assert_eq!(verdict, ReleaseVerdict::Deny);
                    assert!(
                        deny_reasons.contains(&ProjectionReason::QueryBindingMismatch {
                            assessed: decision_query_a.query_ir_digest().to_owned(),
                            observed: exec_projected_a
                                .receipt
                                .derivation_receipt
                                .query_ir_digest
                                .clone(),
                        }),
                        "expected QueryBindingMismatch for summary_disclosure_decision, got {deny_reasons:?}"
                    );
                }
                ProjectionOutcome::Staged(_) => {
                    panic!(
                        "IndependentSummary with summary_disclosure_decision bound to another query must be Denied"
                    );
                }
            }
        }

        /// CR-2 regression: exported `replay_projected_claim` MUST verify `projected_bytes_digest`
        /// against the canonical JCS bytes of `claim` and reject empty or mismatched digests.
        #[test]
        fn replay_projected_claim_rejects_empty_or_mismatched_bytes_digest() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            let ProjectionOutcome::Staged(staged) = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("stage valid claim") else {
                panic!("expected valid claim to stage");
            };

            // Control: exact digest succeeds and matches staged digest.
            let report = replay_projected_claim(
                staged.projected_claim(),
                staged.projected_bytes_digest().to_owned(),
                default_limits(),
                ExactBudget::default(),
            )
            .expect("valid exact projected_bytes_digest must succeed");
            assert_eq!(
                report.projected_bytes_digest,
                staged.projected_bytes_digest()
            );

            // Empty digest MUST fail with VerificationFailed.
            let empty_err = replay_projected_claim(
                staged.projected_claim(),
                String::new(),
                default_limits(),
                ExactBudget::default(),
            )
            .expect_err("empty projected_bytes_digest must be rejected");
            assert!(
                matches!(empty_err, ProjectionError::VerificationFailed { .. }),
                "expected VerificationFailed for empty digest, got {empty_err:?}"
            );

            // Wrong digest MUST fail with VerificationFailed.
            let wrong_err = replay_projected_claim(
                staged.projected_claim(),
                "0".repeat(64),
                default_limits(),
                ExactBudget::default(),
            )
            .expect_err("mismatched projected_bytes_digest must be rejected");
            assert!(
                matches!(wrong_err, ProjectionError::VerificationFailed { .. }),
                "expected VerificationFailed for wrong digest, got {wrong_err:?}"
            );
        }

        /// CR-3 regression: `replay_projected_claim_bytes` MUST reject unknown extra keys inside
        /// `ProjectedScalar` JSON objects for every variant (including `string`, `null`, and
        /// `exact_rational`).
        #[test]
        fn replay_projected_claim_bytes_rejects_unknown_keys_in_projected_scalar() {
            let fixture = load_fixture();
            let pair = synthetic_payroll_catalog_pair();
            let authorizer = synthetic_restricted_policy(&pair);
            let disclosure = evaluate_u02_disclosure(
                &pair,
                &authorizer,
                Vec::new(),
                Vec::new(),
                "analyst.alice",
            );
            let exec_alpha =
                execute_private_history_checked(&pair, &fixture.paired_histories.history_alpha);
            let public_query = public_replay_query(&fixture.public_inputs.public_relation);
            let spec = build_spec(
                &fixture,
                public_query,
                resolve_u03_anchors(&fixture.paired_histories.history_alpha),
            );

            let ProjectionOutcome::Staged(staged) = build_projected_claim(&ProjectionRequest {
                private_source: &exec_alpha,
                disclosure_decision: &disclosure,
                release_mode: ReleaseMode::RestrictedAggregate,
                spec,
                target: PublicationTarget::RestrictedAggregateReport,
                branch_provenance: None,
                limits: default_limits(),
                exec_budget: ExactBudget::default(),
            })
            .expect("stage valid claim") else {
                panic!("expected valid claim to stage");
            };

            // Case 1: unknown key injected into a `string` scalar inside `projectedCut.cells`.
            let mut string_tampered: JsonValue =
                serde_json::from_slice(staged.projected_bytes()).expect("parse staged claim");
            string_tampered["projectedCut"]["cells"][0]["publicLabels"]["department"]
                .as_object_mut()
                .expect("department scalar object")
                .insert(
                    "unaccounted".to_owned(),
                    JsonValue::String("marker".to_owned()),
                );
            let string_tampered_bytes =
                canonicalize_value_jcs(&string_tampered).expect("canonicalize string tampered");
            let string_err = replay_projected_claim_bytes(
                &string_tampered_bytes,
                default_limits(),
                ExactBudget::default(),
            )
            .expect_err("unknown key inside string ProjectedScalar must fail replay");
            assert!(
                matches!(string_err, ProjectionError::VerificationFailed { .. }),
                "expected VerificationFailed for extra key on string scalar, got {string_err:?}"
            );

            // Case 1b: unknown key injected into a `string` scalar inside `recomputedRows`.
            let mut row_string_tampered: JsonValue =
                serde_json::from_slice(staged.projected_bytes()).expect("parse staged claim");
            row_string_tampered["recomputedRows"][0]["fields"]["department"]
                .as_object_mut()
                .expect("row department scalar object")
                .insert(
                    "unaccounted".to_owned(),
                    JsonValue::String("marker".to_owned()),
                );
            let row_string_tampered_bytes =
                canonicalize_value_jcs(&row_string_tampered).expect("canonicalize row tampered");
            let row_string_err = replay_projected_claim_bytes(
                &row_string_tampered_bytes,
                default_limits(),
                ExactBudget::default(),
            )
            .expect_err(
                "unknown key inside recomputedRows string ProjectedScalar must fail replay",
            );
            assert!(
                matches!(row_string_err, ProjectionError::VerificationFailed { .. }),
                "expected VerificationFailed for extra key on row string scalar, got {row_string_err:?}"
            );

            // Case 2: unknown key injected into a `null` scalar (both `"extra": 1` and `"value": null`).
            let null_cut = ProjectedAggregateCut::materialize(
                "PublicNullSummary".to_owned(),
                ProjectedPublicationKind::RestrictedAggregateReport,
                vec![
                    PublicColumnSchema {
                        public_label: "department".to_owned(),
                        semantic_type: SemanticType::String,
                        role: PublicColumnRole::ApprovedLabel,
                    },
                    PublicColumnSchema {
                        public_label: "total_comp_cents".to_owned(),
                        semantic_type: SemanticType::ExactInt,
                        role: PublicColumnRole::ApprovedMeasure,
                    },
                ],
                vec![
                    ProjectedCell::new(
                        BTreeMap::from([("department".to_owned(), ProjectedScalar::Null)]),
                        BTreeMap::from([(
                            "total_comp_cents".to_owned(),
                            ProjectedScalar::ExactInt("42000".to_owned()),
                        )]),
                    )
                    .expect("build null-label cell"),
                ],
                None,
            )
            .expect("materialize cut with null scalar");
            let null_query = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Project {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "PublicNullSummary".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    fields: vec![
                        ProjectedField {
                            alias: "department".to_owned(),
                            expr: Expr::Field {
                                field_id: "department".to_owned(),
                                semantic_type: SemanticType::String,
                            },
                            semantic_type: SemanticType::String,
                        },
                        ProjectedField {
                            alias: "total_comp_cents".to_owned(),
                            expr: Expr::Field {
                                field_id: "total_comp_cents".to_owned(),
                                semantic_type: SemanticType::ExactInt,
                            },
                            semantic_type: SemanticType::ExactInt,
                        },
                    ],
                },
            };
            let null_claim =
                ProjectedClaim::build_from_cut(null_cut, null_query, ExactBudget::default())
                    .expect("build claim with null scalar");
            let null_bytes = null_claim.to_canonical_bytes().expect("canonical bytes");
            // Control: untampered claim with `{"kind":"null"}` replays cleanly.
            let _ =
                replay_projected_claim_bytes(&null_bytes, default_limits(), ExactBudget::default())
                    .expect("untampered null-scalar claim must replay cleanly");

            for (extra_key, extra_val) in [
                ("extra", json!(1)),
                ("value", JsonValue::Null),
                ("unaccounted", json!("marker")),
            ] {
                let mut null_tampered: JsonValue =
                    serde_json::from_slice(&null_bytes).expect("parse null claim");
                null_tampered["projectedCut"]["cells"][0]["publicLabels"]["department"]
                    .as_object_mut()
                    .expect("null scalar object")
                    .insert(extra_key.to_owned(), extra_val);
                let tampered_bytes =
                    canonicalize_value_jcs(&null_tampered).expect("canonicalize null tampered");
                let null_err = replay_projected_claim_bytes(
                    &tampered_bytes,
                    default_limits(),
                    ExactBudget::default(),
                )
                .expect_err("unknown key inside null ProjectedScalar must fail replay");
                assert!(
                    matches!(null_err, ProjectionError::VerificationFailed { .. }),
                    "expected VerificationFailed for extra key {extra_key:?} on null scalar, got {null_err:?}"
                );
            }

            // Case 3: direct serde check on all scalar variants with unknown outer/inner keys.
            for bad_scalar in [
                json!({"kind": "null", "extra": 1}),
                json!({"kind": "null", "value": null}),
                json!({"kind": "bool", "value": true, "extra": 1}),
                json!({"kind": "string", "value": "engineering", "unaccounted": "marker"}),
                json!({"kind": "exact_int", "value": "100", "extra": 1}),
                json!({"kind": "exact_rational", "value": {"num": "1", "den": "2"}, "extra": 1}),
                json!({"kind": "exact_rational", "value": {"num": "1", "den": "2", "extra": "3"}}),
                json!({"kind": "binary64_bits", "value": "3ff0000000000000", "extra": 1}),
            ] {
                let decoded: Result<ProjectedScalar, _> =
                    serde_json::from_value(bad_scalar.clone());
                assert!(
                    decoded.is_err(),
                    "ProjectedScalar must reject unknown keys in {bad_scalar}"
                );
            }
        }
    }
}
