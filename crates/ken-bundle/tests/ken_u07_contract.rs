//! Contract tests for `U07` — Account for every byte of each staged publication
//! (`RFC 12` §3, `ADR 0003`, `ADR 0004`, `DC02`, `flyingrobots/ken#112`).
//!
//! Structured into `ken_u07_contract::golden` and `ken_u07_contract::boundary` so:
//! - `cargo test -p ken-bundle --test ken_u07_contract`
//! - `cargo test -p ken-bundle --test ken_u07_contract ken_u07_contract::golden`
//! - `cargo test -p ken-bundle --test ken_u07_contract ken_u07_contract::boundary`
//!
//! execute the exact acceptance probes for `flyingrobots/ken#112`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "integration contract tests fail loudly and assemble complete fixtures inline"
)]

mod ken_u07_contract {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    use ken_bundle::publisher::{
        AnalysisLimits, ApprovedColumnSpec, CandidateQuerySpec, CatalogPairBinding,
        DisclosureClassifier, DisclosureContext, DisclosureDecision, HistoryAvailability,
        OverlapResolution, ProjectedPublicationKind, ProjectionOutcome, ProjectionRequest,
        ProjectionSpec, PublicReleaseStatus, PublicationTarget, QueryAccessState,
        RELEASE_BLOCKED_CODE, ReleaseAuthRequest, ReleaseAuthorizer, ReleaseMode, ReleasePolicy,
        ReleaseVerdict, RendererApproval, SessionExportState, StagedCarrierKind, StagedProjection,
        StagedPublicationCandidate, StagingBlockReason, StagingLimits, StagingRequest,
        StagingTarget, SurfaceCategory, SurfaceViolationKind, TrustedPolicyRegistry,
        approved_offline_reader_assets, build_bundle_v2_from_staged_projection,
        build_projected_claim, parse_release_policy_json, stage_publication,
        verify_and_stage_candidate_bytes,
    };
    use ken_bundle::{
        BundleEntryInputV2, BundleKindV2, BundleLimitsV2, BundleRoleV2, EntryAvailabilityV2,
        HTML_OFFLINE_READER_SHELL_VERSION, HtmlCarrierLimits, HtmlCarrierProfile, HtmlShellSpec,
        OfflineReaderLimits, OfflineReaderShellSpec, ParentRefV2, PortableBundleV2,
        compute_html_distribution_digest, decode_carrier_v2, decode_html_carrier_v2,
        encode_carrier_v2, export_bundle_v2, render_html_carrier_v2, render_offline_html_reader_v2,
    };
    use ken_canon::ExactInt;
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
        CheckedAuthorization, CompareOp, DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE,
        DiagnosticDisclosurePolicy, Expr, FieldMeta, GroupKey, Layer, LiteralValue, Measure,
        MeasureLaw, NullsOrder, ProjectedField, QueryIr, QueryNode, RelationMeta, RelationRef,
        SemanticType, SortDirection, SortKey, admit_checked_query,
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
    use sha2::{Digest, Sha256};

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
    const MINIMAL_VALID_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    const ALTERNATE_VALID_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x02, b'v', b'2', 0x00,
    ];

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

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct U07FixtureFile {
        synthetic_markers: SyntheticMarkers,
        shells: FixtureShells,
        policy_templates: FixturePolicyTemplates,
        stress_limits: FixtureStressLimits,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SyntheticMarkers {
        fallback: String,
        tooltip: String,
        path: String,
        query_literal: String,
        branch_note: String,
        nested_file: String,
        credential_token: String,
        private_url: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureShells {
        inert_html: FixtureInertShell,
        offline_reader_html: FixtureOfflineShell,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureInertShell {
        title: String,
        shell_version: String,
        static_summary: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureOfflineShell {
        title: String,
        shell_version: String,
        static_summary: String,
        auto_replay: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixturePolicyTemplates {
        ken_binary_output_shape: String,
        ken_binary_template: String,
        inert_html_output_shape: String,
        inert_html_template: String,
        offline_reader_output_shape: String,
        offline_reader_template: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureStressLimits {
        max_nesting_depth: usize,
        max_json_depth: usize,
        tight_decoded_bytes: usize,
        tight_work_steps: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct U06FixtureFile {
        public_inputs: U06PublicInputs,
        paired_histories: U06PairedHistories,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct U06PublicInputs {
        public_relation: String,
        approved_labels: Vec<U06Column>,
        approved_measures: Vec<U06Column>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct U06Column {
        source_field: String,
        public_label: String,
        semantic_type: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct U06PairedHistories {
        history_alpha: U06PrivateHistory,
        history_beta: U06PrivateHistory,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct U06PrivateHistory {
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
        records: Vec<U06PrivateRecord>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct U06PrivateRecord {
        grain_id: String,
        employee_id: String,
        department: String,
        quarter: String,
        amount_cents: i128,
        evidence_ref: String,
        internal_code: String,
    }

    fn load_u07_fixture() -> U07FixtureFile {
        let path = repo_root().join("fixtures/publisher/dc02_staged_publication_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc02_staged_publication_cases.json");
        serde_json::from_str(&raw).expect("parse dc02_staged_publication_cases.json")
    }

    fn load_u06_fixture() -> U06FixtureFile {
        let path = repo_root().join("fixtures/publisher/dc02_projected_claim_cases.json");
        let raw = fs::read_to_string(&path).expect("read dc02_projected_claim_cases.json");
        serde_json::from_str(&raw).expect("parse dc02_projected_claim_cases.json")
    }

    fn default_analysis_limits() -> AnalysisLimits {
        AnalysisLimits {
            max_units: 10_000,
            max_cells: 128,
            max_bytes: 16 * 1024 * 1024,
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

    fn build_staging_policy(
        pair: &CheckedCatalogPair,
        templates: &FixturePolicyTemplates,
    ) -> ReleasePolicy {
        let allowed_shapes = [
            templates.ken_binary_output_shape.as_str(),
            templates.inert_html_output_shape.as_str(),
            templates.offline_reader_output_shape.as_str(),
        ];
        let allowed_templates = [
            templates.ken_binary_template.as_str(),
            templates.inert_html_template.as_str(),
            templates.offline_reader_template.as_str(),
        ];
        let all_fields = ["department", "quarter", "payroll_total_cents"];
        let public_fields = ["department", "quarter"];

        let grants = vec![
            json!({
                "grantId": "grant-u07-restricted",
                "effect": "allow",
                "effectiveInterval": {
                    "notBeforeEpochSecs": 1_767_225_600,
                    "notAfterEpochSecs": 1_798_761_600
                },
                "mode": "restricted_aggregate",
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
                "allowedFields": all_fields,
                "allowedRelationships": [],
                "allowedOutputShapes": allowed_shapes,
                "allowedTemplates": allowed_templates,
                "distributionConditions": ["cond.no-redistribution"]
            }),
            json!({
                "grantId": "grant-u07-public",
                "effect": "allow",
                "effectiveInterval": {
                    "notBeforeEpochSecs": 1_767_225_600,
                    "notAfterEpochSecs": 1_798_761_600
                },
                "mode": "public_material",
                "principals": ["analyst.alice"],
                "audience": "audience.public-web",
                "purpose": "purpose.restricted-summary",
                "destination": "dest.partner-drop",
                "operations": ["export_summary"],
                "catalogPair": {
                    "baseCatalogDigest": pair.base_digest(),
                    "sidecarDigest": pair.companion_digest()
                },
                "scopes": ["PrivatePayroll"],
                "allowedFields": public_fields,
                "allowedRelationships": [],
                "allowedOutputShapes": allowed_shapes,
                "allowedTemplates": allowed_templates,
                "distributionConditions": ["cond.no-redistribution"]
            }),
            json!({
                "grantId": "grant-u07-full",
                "effect": "allow",
                "effectiveInterval": {
                    "notBeforeEpochSecs": 1_767_225_600,
                    "notAfterEpochSecs": 1_798_761_600
                },
                "mode": "full_disclosure",
                "principals": ["analyst.alice"],
                "audience": "audience.full-entitled",
                "purpose": "purpose.restricted-summary",
                "destination": "dest.partner-drop",
                "operations": ["export_summary"],
                "catalogPair": {
                    "baseCatalogDigest": pair.base_digest(),
                    "sidecarDigest": pair.companion_digest()
                },
                "scopes": ["PrivatePayroll"],
                "allowedFields": all_fields,
                "allowedRelationships": [],
                "allowedOutputShapes": allowed_shapes,
                "allowedTemplates": allowed_templates,
                "distributionConditions": ["cond.no-redistribution"]
            }),
        ];

        let policy_json = json!({
            "version": "ken.release-policy/v1",
            "policyId": "policy.dc02.u07.synthetic",
            "revision": 1,
            "issuer": "ken.policy-owner.synthetic/v1",
            "effectiveInterval": {
                "notBeforeEpochSecs": 1_767_225_600,
                "notAfterEpochSecs": 1_798_761_600
            },
            "permittedPrincipals": ["analyst.alice"],
            "permittedAudiences": [
                AUDIENCE_RESTRICTED,
                "audience.public-web",
                "audience.full-entitled"
            ],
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
            "exportableFields": all_fields,
            "exportableRelationships": [],
            "permittedTransformations": ["identity", "group_key", "agg_sum", "surface_attachment"],
            "permittedOperations": ["export_summary"],
            "permittedOutputShapes": allowed_shapes,
            "permittedTemplates": allowed_templates,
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
            "analysisLimits": {
                "maxUnits": 10000,
                "maxCells": 128,
                "maxBytes": 16_777_216,
                "maxWorkSteps": 200_000
            },
            "fieldClassifications": {
                "department": "public",
                "quarter": "public",
                "payroll_total_cents": "protected",
                "employee_id": "forbidden",
                "grain_id": "forbidden",
                "internal_code": "forbidden"
            },
            "grants": grants
        });
        parse_release_policy_json(&policy_json.to_string()).expect("parse U07 staging policy")
    }

    fn payroll_query_ir() -> QueryIr {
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

    fn public_replay_query_ir(public_relation: &str) -> QueryIr {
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

    fn public_only_query_ir() -> QueryIr {
        QueryIr {
            version: DATA_QUERY_IR_VERSION.to_owned(),
            numeric_profile: EXACT_PROFILE_ID.to_owned(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            parameters: BTreeMap::new(),
            root: QueryNode::Project {
                input: Box::new(QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "PrivatePayroll".to_owned(),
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
                ],
            },
        }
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

    fn execute_private_history(
        history: &U06PrivateHistory,
        pair: &CheckedCatalogPair,
        ir: &QueryIr,
    ) -> CheckedExecutionResult {
        let catalog_pair =
            PinnedCatalogPair::new(pair.base_digest(), pair.companion_digest()).expect("pair");
        let scope = ScopeBinding::new(AUDIENCE_RESTRICTED, POPULATION_SCOPE).expect("scope");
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
            allowed_audiences: vec![AUDIENCE_RESTRICTED.to_owned()],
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
            AUDIENCE_RESTRICTED,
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
            audience: AUDIENCE_RESTRICTED.to_owned(),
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
            panic!("expected Admitted, got {admission:?}");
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

    fn evaluate_disclosure(
        policy: &ReleasePolicy,
        pair: &CheckedCatalogPair,
        query: &QueryIr,
        mode: ReleaseMode,
        audience: &str,
        output_shape: &str,
        template: &str,
    ) -> DisclosureDecision {
        let mut registry = TrustedPolicyRegistry::new([policy.issuer()]);
        registry
            .register_policy(policy.clone())
            .expect("register policy");
        let authorizer = ReleaseAuthorizer::new(registry);

        let requested_fields = match mode {
            ReleaseMode::PublicMaterial => {
                BTreeSet::from(["department".to_owned(), "quarter".to_owned()])
            }
            ReleaseMode::RestrictedAggregate | ReleaseMode::FullDisclosure => BTreeSet::from([
                "department".to_owned(),
                "quarter".to_owned(),
                "payroll_total_cents".to_owned(),
            ]),
        };

        let req = ReleaseAuthRequest {
            policy_id: policy.policy_id().to_owned(),
            policy_revision: policy.revision(),
            principal: "analyst.alice".to_owned(),
            audience: audience.to_owned(),
            purpose: "purpose.restricted-summary".to_owned(),
            destination: "dest.partner-drop".to_owned(),
            operation: "export_summary".to_owned(),
            catalog_pair: CatalogPairBinding::new(pair.base_digest(), pair.companion_digest())
                .expect("catalog pair binding"),
            provider_namespace: NAMESPACE.to_owned(),
            scope: "PrivatePayroll".to_owned(),
            mode,
            requested_fields,
            requested_relationships: BTreeSet::new(),
            requested_transformations: BTreeSet::from([
                "identity".to_owned(),
                "group_key".to_owned(),
                "agg_sum".to_owned(),
            ]),
            output_shape: output_shape.to_owned(),
            template: template.to_owned(),
            distribution_conditions: BTreeSet::from(["cond.no-redistribution".to_owned()]),
            evaluated_at_epoch_secs: 1_775_000_000,
            query_access: QueryAccessState::Established,
            session_export: SessionExportState::Authorized,
            overlap_resolution: OverlapResolution::Resolved,
            history_availability: HistoryAvailability::Available,
            active_review_triggers: BTreeSet::new(),
        };
        let candidate = CandidateQuerySpec {
            dataset_id: "PrivatePayrollSummary".to_owned(),
            query: query.clone(),
            hidden_joins: Vec::new(),
            extra_surfaces: Vec::new(),
            stable_references: Vec::new(),
        };
        DisclosureClassifier::new()
            .evaluate(
                pair,
                &authorizer,
                &req,
                &candidate,
                &DisclosureContext::default(),
            )
            .expect("evaluate U02 disclosure")
    }

    fn build_staged_projection_for_history(
        u06: &U06FixtureFile,
        history: &U06PrivateHistory,
        policy: &ReleasePolicy,
        pair: &CheckedCatalogPair,
        output_shape: &str,
        template: &str,
    ) -> (DisclosureDecision, StagedProjection) {
        let query = payroll_query_ir();
        let checked = execute_private_history(history, pair, &query);
        let decision = evaluate_disclosure(
            policy,
            pair,
            &query,
            ReleaseMode::RestrictedAggregate,
            AUDIENCE_RESTRICTED,
            output_shape,
            template,
        );
        assert_eq!(
            decision.verdict(),
            ReleaseVerdict::Allow,
            "U02 disclosure decision must allow: deny={:?} review={:?}",
            decision.deny_reasons(),
            decision.review_reasons()
        );

        let spec = ProjectionSpec {
            public_relation: u06.public_inputs.public_relation.clone(),
            approved_labels: u06
                .public_inputs
                .approved_labels
                .iter()
                .map(|c| ApprovedColumnSpec {
                    source_field: c.source_field.clone(),
                    public_label: c.public_label.clone(),
                    semantic_type: parse_semantic_type(&c.semantic_type),
                })
                .collect(),
            approved_measures: u06
                .public_inputs
                .approved_measures
                .iter()
                .map(|c| ApprovedColumnSpec {
                    source_field: c.source_field.clone(),
                    public_label: c.public_label.clone(),
                    semantic_type: parse_semantic_type(&c.semantic_type),
                })
                .collect(),
            approved_cell_keys: None,
            require_all_approved_cells: false,
            checked_cell_anchors: BTreeMap::new(),
            public_query: public_replay_query_ir(&u06.public_inputs.public_relation),
        };

        let outcome = build_projected_claim(&ProjectionRequest {
            private_source: &checked,
            disclosure_decision: &decision,
            release_mode: ReleaseMode::RestrictedAggregate,
            spec,
            target: PublicationTarget::RestrictedAggregateReport,
            branch_provenance: None,
            limits: default_analysis_limits(),
            exec_budget: ExactBudget::default(),
        })
        .expect("build_projected_claim");

        let staged = match outcome {
            ProjectionOutcome::Staged(s) => *s,
            ProjectionOutcome::Blocked {
                verdict,
                deny_reasons,
                review_reasons,
                ..
            } => panic!(
                "expected Staged projection, got {verdict:?}: deny={deny_reasons:?} review={review_reasons:?}"
            ),
        };
        assert_eq!(
            staged.projected_claim().publication_kind,
            ProjectedPublicationKind::RestrictedAggregateReport
        );
        (decision, staged)
    }

    fn renderer_for_ken(templates: &FixturePolicyTemplates) -> RendererApproval {
        RendererApproval {
            template_id: templates.ken_binary_template.clone(),
            output_shape: templates.ken_binary_output_shape.clone(),
            carrier_kind: StagedCarrierKind::KenBinaryV2,
            approved_shell_version: None,
            approved_wasm_sha256: None,
            approved_script_sha256_integrity: None,
            approved_style_sha256_integrity: None,
            approved_worker_sha256: None,
            allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
            allow_nested_carriers: false,
            allow_external_entries: false,
        }
    }

    fn renderer_for_inert_html(templates: &FixturePolicyTemplates) -> RendererApproval {
        RendererApproval {
            template_id: templates.inert_html_template.clone(),
            output_shape: templates.inert_html_output_shape.clone(),
            carrier_kind: StagedCarrierKind::HtmlInertV1,
            approved_shell_version: Some("ken.shell-inert/v1".to_owned()),
            approved_wasm_sha256: None,
            approved_script_sha256_integrity: None,
            approved_style_sha256_integrity: None,
            approved_worker_sha256: None,
            allowed_bundle_roles: RendererApproval::standard_baseline_roles(),
            allow_nested_carriers: false,
            allow_external_entries: false,
        }
    }

    fn renderer_for_offline_reader(
        templates: &FixturePolicyTemplates,
        wasm_bytes: &[u8],
    ) -> RendererApproval {
        RendererApproval::for_current_offline_reader(
            templates.offline_reader_template.clone(),
            templates.offline_reader_output_shape.clone(),
            sha256_hex(wasm_bytes),
            RendererApproval::standard_baseline_roles(),
        )
    }

    fn inert_shell_from_fixture(u07: &U07FixtureFile) -> HtmlShellSpec {
        HtmlShellSpec {
            title: u07.shells.inert_html.title.clone(),
            shell_version: u07.shells.inert_html.shell_version.clone(),
            static_summary: u07.shells.inert_html.static_summary.clone(),
        }
    }

    fn offline_shell_from_fixture(u07: &U07FixtureFile) -> OfflineReaderShellSpec {
        OfflineReaderShellSpec {
            title: u07.shells.offline_reader_html.title.clone(),
            shell_version: u07.shells.offline_reader_html.shell_version.clone(),
            static_summary: u07.shells.offline_reader_html.static_summary.clone(),
            auto_replay: u07.shells.offline_reader_html.auto_replay,
        }
    }

    fn all_synthetic_markers(m: &SyntheticMarkers) -> BTreeSet<String> {
        BTreeSet::from([
            m.fallback.clone(),
            m.tooltip.clone(),
            m.path.clone(),
            m.query_literal.clone(),
            m.branch_note.clone(),
            m.nested_file.clone(),
        ])
    }

    fn embedded_entry(role: BundleRoleV2, path: &str, bytes: Vec<u8>) -> BundleEntryInputV2 {
        BundleEntryInputV2::Embedded {
            role,
            path: path.to_owned(),
            bytes,
        }
    }

    fn assert_complete_contiguous_byte_accounting(candidate: &StagedPublicationCandidate) {
        let bytes = candidate.staged_bytes();
        let inv = candidate.inventory();
        assert_eq!(inv.final_byte_len(), bytes.len());
        assert_eq!(candidate.final_byte_len(), bytes.len());
        assert_eq!(inv.total_accounted_top_level_bytes(), bytes.len());
        assert_eq!(inv.final_file_sha256(), sha256_hex(bytes));
        assert_eq!(candidate.final_file_sha256(), sha256_hex(bytes));

        let mut cursor = 0usize;
        let mut top_level_count = 0usize;
        for region in inv.entries() {
            if let Some(offset) = region.byte_offset {
                assert_eq!(region.nesting_depth, 0);
                assert_eq!(
                    offset, cursor,
                    "gap or overlap at region {}",
                    region.logical_location
                );
                let end = offset + region.byte_len;
                let slice = bytes
                    .get(offset..end)
                    .expect("region slice within staged bytes");
                assert_eq!(
                    region.sha256,
                    sha256_hex(slice),
                    "region SHA-256 mismatch at {}",
                    region.logical_location
                );
                cursor = end;
                top_level_count += 1;
            }
        }
        assert!(top_level_count > 0, "must have non-zero top-level regions");
        assert_eq!(
            cursor,
            bytes.len(),
            "top-level regions must account for every byte through EOF"
        );
    }

    fn rebuild_bundle_with_mutated_entries(
        base: &PortableBundleV2,
        kind: BundleKindV2,
        parent: Option<ParentRefV2>,
        mutator: impl FnOnce(&mut Vec<BundleEntryInputV2>),
    ) -> PortableBundleV2 {
        let file_map: BTreeMap<&str, &[u8]> = base
            .files
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        let mut inputs: Vec<BundleEntryInputV2> = base
            .manifest
            .entries
            .iter()
            .map(|e| match &e.availability {
                EntryAvailabilityV2::Embedded => BundleEntryInputV2::Embedded {
                    role: e.role,
                    path: e.path.clone(),
                    bytes: file_map
                        .get(e.path.as_str())
                        .expect("embedded bytes")
                        .to_vec(),
                },
                EntryAvailabilityV2::External { locator } => BundleEntryInputV2::External {
                    role: e.role,
                    path: e.path.clone(),
                    locator: locator.clone(),
                    size_bytes: e.size_bytes,
                    sha256: e.sha256.clone(),
                },
            })
            .collect();
        mutator(&mut inputs);
        export_bundle_v2(kind, parent, inputs, BundleLimitsV2::default())
            .expect("export mutated test bundle")
    }

    fn build_standalone_baseline_bundle(
        query_json: Vec<u8>,
        pinned_input_path: &str,
        pinned_input_bytes: Vec<u8>,
        extra_entries: Vec<BundleEntryInputV2>,
    ) -> PortableBundleV2 {
        let mut entries = vec![
            embedded_entry(BundleRoleV2::Query, "query/query.json", query_json),
            embedded_entry(
                BundleRoleV2::BaseCatalog,
                "catalog/base.json",
                br#"{"version":"wesley-data-catalog/v2","relations":[]}"#.to_vec(),
            ),
            embedded_entry(
                BundleRoleV2::EvidenceCatalog,
                "catalog/evidence.json",
                br#"{"version":"ken.evidence-catalog/v1","relations":[]}"#.to_vec(),
            ),
            embedded_entry(
                BundleRoleV2::NumericProfile,
                "profiles/numeric.json",
                br#"{"profile":"bunny.exact/v1"}"#.to_vec(),
            ),
            embedded_entry(
                BundleRoleV2::ExecutionProfile,
                "profiles/execution.json",
                br#"{"profile":"ken.exec/v1"}"#.to_vec(),
            ),
            embedded_entry(
                BundleRoleV2::CoverageManifest,
                "coverage/manifest.json",
                br#"{"version":"ken.coverage-manifest/v1","segments":[]}"#.to_vec(),
            ),
            embedded_entry(
                BundleRoleV2::PinnedInput,
                pinned_input_path,
                pinned_input_bytes,
            ),
            embedded_entry(
                BundleRoleV2::ExpectedResult,
                "expected/result.json",
                br#"{"rows":[{"dept":"eng","total":"100000"}]}"#.to_vec(),
            ),
            embedded_entry(
                BundleRoleV2::ExpectedLineage,
                "expected/lineage.json",
                br#"{"lineageRefs":["pubcell:0001"]}"#.to_vec(),
            ),
        ];
        entries.extend(extra_entries);
        export_bundle_v2(
            BundleKindV2::Baseline,
            None,
            entries,
            BundleLimitsV2::default(),
        )
        .expect("export standalone baseline bundle")
    }

    pub mod golden {
        use super::*;

        #[test]
        fn golden_rebuild_from_allowlisted_projection_accounts_for_every_byte_across_ken_and_html()
        {
            let u07 = load_u07_fixture();
            let u06 = load_u06_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);

            let (dec_ken_a, proj_a) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_alpha,
                &policy,
                &catalog_pair,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let (dec_ken_b, proj_b) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_beta,
                &policy,
                &catalog_pair,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            let bundle_a =
                build_bundle_v2_from_staged_projection(&proj_a, BundleLimitsV2::default())
                    .expect("build bundle_a from U06 projection");
            let bundle_b =
                build_bundle_v2_from_staged_projection(&proj_b, BundleLimitsV2::default())
                    .expect("build bundle_b from U06 projection");
            assert_eq!(bundle_a.artifact_digest(), bundle_b.artifact_digest());

            // 1. Stage .ken binary carrier from both histories and prove byte-for-byte determinism.
            let ken_renderer = renderer_for_ken(&u07.policy_templates);
            let ken_a = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_ken_a,
                staged_projection: Some(&proj_a),
                bundle: &bundle_a,
                renderer: &ken_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage .ken alpha")
            .staged()
            .expect("expected Staged .ken alpha")
            .clone();

            let ken_b = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_ken_b,
                staged_projection: Some(&proj_b),
                bundle: &bundle_b,
                renderer: &ken_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage .ken beta")
            .staged()
            .expect("expected Staged .ken beta")
            .clone();

            assert_complete_contiguous_byte_accounting(&ken_a);
            assert_complete_contiguous_byte_accounting(&ken_b);
            assert_eq!(ken_a.staged_bytes(), ken_b.staged_bytes());
            assert_eq!(ken_a.final_file_sha256(), ken_b.final_file_sha256());
            assert_eq!(
                ken_a.inventory().inventory_digest(),
                ken_b.inventory().inventory_digest()
            );
            assert_eq!(
                ken_a.inventory().artifact_digest(),
                bundle_a.artifact_digest()
            );

            // 2. Stage inert HTML carrier (T06) and verify carrier identity parity with .ken.
            let (dec_inert, proj_inert) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_alpha,
                &policy,
                &catalog_pair,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let inert_renderer = renderer_for_inert_html(&u07.policy_templates);
            let inert_target = StagingTarget::HtmlInertV1 {
                profile: HtmlCarrierProfile::V1,
                shell: inert_shell_from_fixture(&u07),
            };
            let html_inert = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_inert,
                staged_projection: Some(&proj_inert),
                bundle: &bundle_a,
                renderer: &inert_renderer,
                target: &inert_target,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage inert html")
            .staged()
            .expect("expected Staged inert html")
            .clone();

            assert_complete_contiguous_byte_accounting(&html_inert);
            assert_eq!(
                html_inert.inventory().artifact_digest(),
                ken_a.inventory().artifact_digest(),
                "existing artifactDigest must remain identical between .ken and inert HTML"
            );
            assert_eq!(
                html_inert.inventory().carrier_sha256(),
                ken_a.inventory().carrier_sha256(),
                "embedded .ken carrier SHA-256 must match standalone .ken carrier"
            );
            assert_eq!(
                html_inert.inventory().distribution_digest(),
                compute_html_distribution_digest(html_inert.staged_bytes())
            );
            assert!(html_inert.inventory().shell_digest().is_some());

            // 3. Stage offline executable HTML reader (T08) and verify parity + WASM pin.
            let (dec_offline, proj_offline) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_alpha,
                &policy,
                &catalog_pair,
                &u07.policy_templates.offline_reader_output_shape,
                &u07.policy_templates.offline_reader_template,
            );
            let offline_renderer =
                renderer_for_offline_reader(&u07.policy_templates, MINIMAL_VALID_WASM);
            let offline_target = StagingTarget::HtmlOfflineReaderV1 {
                profile: HtmlCarrierProfile::V1,
                shell: offline_shell_from_fixture(&u07),
                wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
            };
            let html_offline = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_offline,
                staged_projection: Some(&proj_offline),
                bundle: &bundle_a,
                renderer: &offline_renderer,
                target: &offline_target,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage offline reader html")
            .staged()
            .expect("expected Staged offline reader html")
            .clone();

            assert_complete_contiguous_byte_accounting(&html_offline);
            assert_eq!(
                html_offline.inventory().artifact_digest(),
                ken_a.inventory().artifact_digest()
            );
            assert_eq!(
                html_offline.inventory().carrier_sha256(),
                ken_a.inventory().carrier_sha256()
            );
            assert_eq!(
                html_offline.inventory().wasm_build_sha256(),
                Some(sha256_hex(MINIMAL_VALID_WASM).as_str())
            );

            // Confirm none of the synthetic markers or private cut digests appear in any staged bytes.
            for candidate in [&ken_a, &html_inert, &html_offline] {
                let raw = String::from_utf8_lossy(candidate.staged_bytes());
                for marker in &markers {
                    assert!(
                        !raw.contains(marker.as_str()),
                        "synthetic marker {marker} leaked into {:?}",
                        candidate.carrier_kind()
                    );
                }
                assert!(
                    !raw.contains(proj_a.private_mapping().original_cut_digest()),
                    "private cut digest leaked into {:?}",
                    candidate.carrier_kind()
                );
                assert!(
                    !raw.contains(proj_a.private_mapping().original_derivation_digest()),
                    "private derivation digest leaked into {:?}",
                    candidate.carrier_kind()
                );
            }
        }

        #[test]
        fn golden_synthetic_marker_in_fallback_blocks_inert_and_offline_html_staging() {
            let u07 = load_u07_fixture();
            let u06 = load_u06_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let fallback_marker = &u07.synthetic_markers.fallback;

            let (dec_inert, proj_inert) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_alpha,
                &policy,
                &catalog_pair,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let bundle =
                build_bundle_v2_from_staged_projection(&proj_inert, BundleLimitsV2::default())
                    .expect("bundle");

            let mut tainted_inert_shell = inert_shell_from_fixture(&u07);
            tainted_inert_shell.static_summary =
                format!("Summary fallback leaked {fallback_marker}");

            let outcome_inert = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_inert,
                staged_projection: Some(&proj_inert),
                bundle: &bundle,
                renderer: &renderer_for_inert_html(&u07.policy_templates),
                target: &StagingTarget::HtmlInertV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: tainted_inert_shell,
                },
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage tainted inert fallback");

            assert_eq!(outcome_inert.verdict(), ReleaseVerdict::Deny);
            assert!(outcome_inert.staged().is_none());
            assert!(outcome_inert.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::Fallback,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));

            // Same marker inside offline reader HTML fallback (`static_summary`).
            let (dec_off, proj_off) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_alpha,
                &policy,
                &catalog_pair,
                &u07.policy_templates.offline_reader_output_shape,
                &u07.policy_templates.offline_reader_template,
            );
            let mut tainted_off_shell = offline_shell_from_fixture(&u07);
            tainted_off_shell.static_summary = format!("Offline fallback {fallback_marker}");

            let outcome_off = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_off,
                staged_projection: Some(&proj_off),
                bundle: &bundle,
                renderer: &renderer_for_offline_reader(&u07.policy_templates, MINIMAL_VALID_WASM),
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: tainted_off_shell,
                    wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                },
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage tainted offline fallback");

            assert_eq!(outcome_off.verdict(), ReleaseVerdict::Deny);
            assert!(outcome_off.staged().is_none());
            assert!(outcome_off.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::Fallback,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn golden_synthetic_marker_in_tooltip_html_and_json_blocks_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let tooltip_marker = &u07.synthetic_markers.tooltip;

            let query = payroll_query_ir();
            let dec_ken = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            // 1. Tooltip / hoverCard marker inside JSON explanation entry of a .ken carrier.
            let query_bytes = serde_json::to_vec(&query).expect("query json");
            let tooltip_json = serde_json::to_vec(&json!({
                "summary": "approved cell",
                "hoverCard": {
                    "tooltip": format!("Cell details: {tooltip_marker}")
                }
            }))
            .expect("tooltip json");
            let mut renderer = renderer_for_ken(&u07.policy_templates);
            renderer
                .allowed_bundle_roles
                .insert(BundleRoleV2::ExpectedExplanation);
            let bundle = build_standalone_baseline_bundle(
                query_bytes,
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                vec![embedded_entry(
                    BundleRoleV2::ExpectedExplanation,
                    "expected/explanation.json",
                    tooltip_json,
                )],
            );

            let outcome_json = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_ken,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage tooltip json");

            assert_eq!(outcome_json.verdict(), ReleaseVerdict::Deny);
            assert!(outcome_json.staged().is_none());
            assert!(outcome_json.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::Tooltip,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));

            // 2. HTML `data-tooltip="..."` injected into staged HTML shell.
            let dec_html = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let clean_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );
            let shell = inert_shell_from_fixture(&u07);
            let doc = render_html_carrier_v2(
                &clean_bundle,
                HtmlCarrierProfile::V1,
                &shell,
                HtmlCarrierLimits::default(),
            )
            .expect("render clean html");
            let mutated_html = String::from_utf8(doc.html_bytes)
                .expect("utf8")
                .replace(
                    "<main><p>",
                    &format!("<main data-tooltip=\"{tooltip_marker}\"><p>"),
                )
                .into_bytes();

            let outcome_html = verify_and_stage_candidate_bytes(
                &mutated_html,
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec_html,
                    staged_projection: None,
                    bundle: &clean_bundle,
                    renderer: &renderer_for_inert_html(&u07.policy_templates),
                    target: &StagingTarget::HtmlInertV1 {
                        profile: HtmlCarrierProfile::V1,
                        shell,
                    },
                    protected_markers: markers,
                    limits: StagingLimits::default(),
                },
            )
            .expect("verify html with tooltip marker");

            assert_eq!(outcome_html.verdict(), ReleaseVerdict::Deny);
            assert!(outcome_html.staged().is_none());
            assert!(outcome_html.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::Tooltip,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn golden_synthetic_marker_in_archive_path_blocks_ken_and_html_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let path_marker = &u07.synthetic_markers.path;

            let query = payroll_query_ir();
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                &format!("cut/{path_marker}/cells.json"),
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );

            // Check on .ken binary carrier.
            let dec_ken = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let outcome_ken = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_ken,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage path marker ken");
            assert_eq!(outcome_ken.verdict(), ReleaseVerdict::Deny);
            assert!(outcome_ken.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::Path,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));

            // Check on offline reader HTML carrier.
            let dec_html = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.offline_reader_output_shape,
                &u07.policy_templates.offline_reader_template,
            );
            let outcome_html = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_html,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer_for_offline_reader(&u07.policy_templates, MINIMAL_VALID_WASM),
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: offline_shell_from_fixture(&u07),
                    wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                },
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage path marker html");
            assert_eq!(outcome_html.verdict(), ReleaseVerdict::Deny);
            assert!(outcome_html.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::Path,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn golden_synthetic_marker_in_query_literal_blocks_ken_and_html_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let literal_marker = &u07.synthetic_markers.query_literal;

            let tainted_query = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Filter {
                    input: Box::new(QueryNode::Scan {
                        relation: RelationRef {
                            layer: Layer::Silver,
                            name: "PrivatePayroll".to_owned(),
                            schema_digest: None,
                        },
                    }),
                    predicate: Expr::Compare {
                        cmp: CompareOp::Eq,
                        left: Box::new(Expr::Field {
                            field_id: "department".to_owned(),
                            semantic_type: SemanticType::String,
                        }),
                        right: Box::new(Expr::Literal {
                            value: LiteralValue::String(literal_marker.clone()),
                        }),
                    },
                },
            };
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&tainted_query).expect("tainted query json"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );

            let dec_ken = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &payroll_query_ir(),
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let outcome = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_ken,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage query literal marker");

            assert_eq!(outcome.verdict(), ReleaseVerdict::Deny);
            assert!(outcome.staged().is_none());
            assert!(outcome.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::QueryLiteral,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn golden_synthetic_marker_in_branch_note_blocks_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let branch_note_marker = &u07.synthetic_markers.branch_note;

            let query = payroll_query_ir();
            let dec_ken = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            let base_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );
            let branch_bundle = rebuild_bundle_with_mutated_entries(
                &base_bundle,
                BundleKindV2::Branch,
                Some(ParentRefV2 {
                    parent_artifact_digest: base_bundle.artifact_digest().to_owned(),
                }),
                |entries| {
                    entries.push(embedded_entry(
                        BundleRoleV2::ResolutionProfile,
                        "profiles/resolution.json",
                        br#"{"resolver":"ken.resolver/v1"}"#.to_vec(),
                    ));
                    entries.push(embedded_entry(
                        BundleRoleV2::AssertionOverlay,
                        "branch/overlay.json",
                        br#"{"version":"ken.assertion-overlay/v1","ops":[]}"#.to_vec(),
                    ));
                    entries.push(embedded_entry(
                        BundleRoleV2::BaselineReceipt,
                        "branch/baseline_receipt.json",
                        br#"{"digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#.to_vec(),
                    ));
                    entries.push(embedded_entry(
                        BundleRoleV2::BranchReceipt,
                        "branch/branch_receipt.json",
                        serde_json::to_vec(&json!({
                            "version": "ken.branch-receipt/v1",
                            "branchNote": format!("Rehearsal note: {branch_note_marker}")
                        }))
                        .expect("branch receipt json"),
                    ));
                },
            );

            let mut renderer = renderer_for_ken(&u07.policy_templates);
            renderer.allowed_bundle_roles = RendererApproval::standard_branch_roles();

            let outcome = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_ken,
                staged_projection: None,
                bundle: &branch_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage branch note marker");

            assert_eq!(outcome.verdict(), ReleaseVerdict::Deny);
            assert!(outcome.staged().is_none());
            assert!(outcome.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::BranchNote,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn golden_synthetic_marker_in_nested_ken_and_html_file_blocks_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let nested_marker = &u07.synthetic_markers.nested_file;

            let query = payroll_query_ir();
            let dec_ken = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            // Inner .ken carrier containing the nested-file synthetic marker inside its input.
            let inner_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/inner.json",
                format!("{{\"hidden\":\"{nested_marker}\"}}").into_bytes(),
                Vec::new(),
            );
            let inner_ken_bytes =
                encode_carrier_v2(&inner_bundle, BundleLimitsV2::default()).expect("inner ken");

            // Outer .ken carrier embeds the inner .ken bytes as a PinnedInput file.
            let outer_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_attachment.ken",
                inner_ken_bytes,
                Vec::new(),
            );

            let mut renderer = renderer_for_ken(&u07.policy_templates);
            renderer.allow_nested_carriers = true;

            let outcome = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_ken,
                staged_projection: None,
                bundle: &outer_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage nested ken with marker");

            assert_eq!(outcome.verdict(), ReleaseVerdict::Deny);
            assert!(outcome.staged().is_none());
            assert!(outcome.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::NestedFile,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));

            // Also verify nested HTML carrier inside outer HTML carrier catches the marker.
            let inner_html = render_html_carrier_v2(
                &inner_bundle,
                HtmlCarrierProfile::V1,
                &inert_shell_from_fixture(&u07),
                HtmlCarrierLimits::default(),
            )
            .expect("inner html");
            let outer_with_nested_html = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_doc.html",
                inner_html.html_bytes,
                Vec::new(),
            );
            let dec_html = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let mut html_renderer = renderer_for_inert_html(&u07.policy_templates);
            html_renderer.allow_nested_carriers = true;

            let outcome_nested_html = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_html,
                staged_projection: None,
                bundle: &outer_with_nested_html,
                renderer: &html_renderer,
                target: &StagingTarget::HtmlInertV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: inert_shell_from_fixture(&u07),
                },
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage nested html with marker");

            assert_eq!(outcome_nested_html.verdict(), ReleaseVerdict::Deny);
            assert!(outcome_nested_html.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::NestedFile,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn golden_html_entity_obfuscated_marker_blocks_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let fallback_marker = &u07.synthetic_markers.fallback;
            let obfuscated = format!("&#x53;{}", &fallback_marker[1..]);

            let query = payroll_query_ir();
            let dec_html = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let clean_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );
            let shell = inert_shell_from_fixture(&u07);
            let doc = render_html_carrier_v2(
                &clean_bundle,
                HtmlCarrierProfile::V1,
                &shell,
                HtmlCarrierLimits::default(),
            )
            .expect("render html");
            let mutated = String::from_utf8(doc.html_bytes)
                .expect("utf8")
                .replace(&shell.static_summary, &obfuscated)
                .into_bytes();

            let outcome = verify_and_stage_candidate_bytes(
                &mutated,
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec_html,
                    staged_projection: None,
                    bundle: &clean_bundle,
                    renderer: &renderer_for_inert_html(&u07.policy_templates),
                    target: &StagingTarget::HtmlInertV1 {
                        profile: HtmlCarrierProfile::V1,
                        shell,
                    },
                    protected_markers: markers,
                    limits: StagingLimits::default(),
                },
            )
            .expect("verify entity-obfuscated html");

            assert_eq!(outcome.verdict(), ReleaseVerdict::Deny);
            assert!(outcome.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::Fallback,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn golden_credentials_access_tokens_and_private_urls_blocked_in_every_release_mode() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let token = &u07.synthetic_markers.credential_token;
            let private_url = &u07.synthetic_markers.private_url;

            let modes = [
                (
                    ReleaseMode::RestrictedAggregate,
                    AUDIENCE_RESTRICTED,
                    payroll_query_ir(),
                ),
                (
                    ReleaseMode::PublicMaterial,
                    "audience.public-web",
                    public_only_query_ir(),
                ),
                (
                    ReleaseMode::FullDisclosure,
                    "audience.full-entitled",
                    payroll_query_ir(),
                ),
            ];

            for (mode, audience, query) in modes {
                let dec = evaluate_disclosure(
                    &policy,
                    &catalog_pair,
                    &query,
                    mode,
                    audience,
                    &u07.policy_templates.ken_binary_output_shape,
                    &u07.policy_templates.ken_binary_template,
                );
                assert_eq!(
                    dec.verdict(),
                    ReleaseVerdict::Allow,
                    "mode {mode:?} baseline disclosure must allow: deny={:?} review={:?}",
                    dec.deny_reasons(),
                    dec.review_reasons()
                );

                // 1. Access token / credential blocked in every mode.
                let token_bundle = build_standalone_baseline_bundle(
                    serde_json::to_vec(&query).expect("query"),
                    "cut/cells.json",
                    format!("{{\"auth\":\"{token}\"}}").into_bytes(),
                    Vec::new(),
                );
                let out_token = stage_publication(&StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &token_bundle,
                    renderer: &renderer_for_ken(&u07.policy_templates),
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: BTreeSet::new(),
                    limits: StagingLimits::default(),
                })
                .expect("stage credential token");
                assert_eq!(
                    out_token.verdict(),
                    ReleaseVerdict::Deny,
                    "access token must be blocked in mode {mode:?}"
                );
                assert!(out_token.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        violation: SurfaceViolationKind::CredentialOrAccessToken,
                        ..
                    }
                )));

                // 2. Private URL blocked in every mode (even FullDisclosure!).
                let url_bundle = build_standalone_baseline_bundle(
                    serde_json::to_vec(&query).expect("query"),
                    "cut/cells.json",
                    format!("{{\"endpoint\":\"{private_url}\"}}").into_bytes(),
                    Vec::new(),
                );
                let out_url = stage_publication(&StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &url_bundle,
                    renderer: &renderer_for_ken(&u07.policy_templates),
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: BTreeSet::new(),
                    limits: StagingLimits::default(),
                })
                .expect("stage private url");
                assert_eq!(
                    out_url.verdict(),
                    ReleaseVerdict::Deny,
                    "private URL must be blocked in mode {mode:?}"
                );
                assert!(out_url.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        violation: SurfaceViolationKind::PrivateOrExternalUrl,
                        ..
                    }
                )));
            }
        }

        #[test]
        fn golden_blocked_outcomes_emit_uniform_release_blocked_status() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                format!("{{\"leak\":\"{}\"}}", u07.synthetic_markers.fallback).into_bytes(),
                Vec::new(),
            );
            let outcome = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: all_synthetic_markers(&u07.synthetic_markers),
                limits: StagingLimits::default(),
            })
            .expect("stage blocked");

            assert_eq!(
                outcome.public_status(),
                PublicReleaseStatus::Blocked {
                    code: RELEASE_BLOCKED_CODE,
                }
            );
            assert!(outcome.staged().is_none());
            assert!(outcome.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn golden_private_derivation_mapping_leak_auto_blocked_without_explicit_markers() {
            let u07 = load_u07_fixture();
            let u06 = load_u06_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);

            let (dec, proj) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_alpha,
                &policy,
                &catalog_pair,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let bundle = build_bundle_v2_from_staged_projection(&proj, BundleLimitsV2::default())
                .expect("bundle");

            // Leak the private cut digest from U06's PrivateDerivationMapping into HTML fallback
            // with ZERO explicit protected_markers configured.
            let mut leaking_shell = inert_shell_from_fixture(&u07);
            leaking_shell.static_summary = format!(
                "Derived from private cut {}",
                proj.private_mapping().original_cut_digest()
            );

            let outcome = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: Some(&proj),
                bundle: &bundle,
                renderer: &renderer_for_inert_html(&u07.policy_templates),
                target: &StagingTarget::HtmlInertV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: leaking_shell,
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage private leak");

            assert_eq!(outcome.verdict(), ReleaseVerdict::Deny);
            assert!(outcome.staged().is_none());
            assert!(outcome.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::Fallback,
                    violation: SurfaceViolationKind::PrivateDerivationLeak,
                    ..
                }
            )));
        }
    }

    pub mod boundary {
        use super::*;

        #[test]
        fn boundary_unused_auxiliary_blob_in_ken_and_html_fails_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();

            let bundle_with_aux = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                vec![embedded_entry(
                    BundleRoleV2::Auxiliary,
                    "unused/debug_blob.bin",
                    b"unreferenced auxiliary payload".to_vec(),
                )],
            );

            // 1. Fails on .ken carrier.
            let dec_ken = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let out_ken = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_ken,
                staged_projection: None,
                bundle: &bundle_with_aux,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage aux blob ken");

            assert_eq!(out_ken.verdict(), ReleaseVerdict::Deny);
            assert!(out_ken.staged().is_none());
            assert!(out_ken.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::UnusedBlob { .. }
                    | StagingBlockReason::DisallowedBundleRole { .. }
            )));

            // 2. Fails on inert HTML carrier as well.
            let dec_html = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let out_html = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_html,
                staged_projection: None,
                bundle: &bundle_with_aux,
                renderer: &renderer_for_inert_html(&u07.policy_templates),
                target: &StagingTarget::HtmlInertV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: inert_shell_from_fixture(&u07),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage aux blob html");

            assert_eq!(out_html.verdict(), ReleaseVerdict::Deny);
            assert!(out_html.staged().is_none());
        }

        #[test]
        fn boundary_unused_html_script_template_comment_or_hidden_blob_fails_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec_html = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let clean_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );
            let shell = inert_shell_from_fixture(&u07);
            let doc = render_html_carrier_v2(
                &clean_bundle,
                HtmlCarrierProfile::V1,
                &shell,
                HtmlCarrierLimits::default(),
            )
            .expect("render html");
            let clean_str = String::from_utf8(doc.html_bytes).expect("utf8");

            let injections = [
                (
                    "html comment",
                    clean_str.replace("</body>", "<!-- hidden unused note -->\n</body>"),
                ),
                (
                    "extra inert script blob",
                    clean_str.replace(
                        "</body>",
                        "<script id=\"unused-blob\" type=\"application/octet-stream\">AAAA</script>\n</body>",
                    ),
                ),
                (
                    "unused template blob",
                    clean_str.replace("</body>", "<template>unused hidden markup</template>\n</body>"),
                ),
                (
                    "hidden div blob",
                    clean_str.replace("</body>", "<div hidden>unused hidden payload</div>\n</body>"),
                ),
            ];

            for (label, mutated_html) in injections {
                let outcome = verify_and_stage_candidate_bytes(
                    mutated_html.as_bytes(),
                    &StagingRequest {
                        policy: &policy,
                        disclosure_decision: &dec_html,
                        staged_projection: None,
                        bundle: &clean_bundle,
                        renderer: &renderer_for_inert_html(&u07.policy_templates),
                        target: &StagingTarget::HtmlInertV1 {
                            profile: HtmlCarrierProfile::V1,
                            shell: shell.clone(),
                        },
                        protected_markers: BTreeSet::new(),
                        limits: StagingLimits::default(),
                    },
                )
                .expect("verify injected html");

                assert_eq!(
                    outcome.verdict(),
                    ReleaseVerdict::Deny,
                    "{label} must fail staging"
                );
                assert!(outcome.staged().is_none());
                assert!(
                    outcome.deny_reasons().iter().any(|r| matches!(
                        r,
                        StagingBlockReason::UnusedBlob { .. }
                            | StagingBlockReason::HiddenAlternateRepresentation { .. }
                    )),
                    "{label} must report UnusedBlob or HiddenAlternateRepresentation, got {:?}",
                    outcome.deny_reasons()
                );
            }
        }

        #[test]
        fn boundary_trailing_content_in_ken_and_html_fails_staging() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );

            // 1. Trailing bytes appended to .ken carrier.
            let dec_ken = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let mut ken_bytes =
                encode_carrier_v2(&bundle, BundleLimitsV2::default()).expect("encode ken");
            ken_bytes.extend_from_slice(b"TRAILING");

            let out_ken = verify_and_stage_candidate_bytes(
                &ken_bytes,
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec_ken,
                    staged_projection: None,
                    bundle: &bundle,
                    renderer: &renderer_for_ken(&u07.policy_templates),
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: BTreeSet::new(),
                    limits: StagingLimits::default(),
                },
            )
            .expect("verify trailing ken");
            assert_eq!(out_ken.verdict(), ReleaseVerdict::Deny);
            assert!(out_ken.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::TrailingContent { extra_bytes: 8, .. }
            )));

            // 2. Trailing byte appended after </html>\n in inert HTML carrier.
            let dec_inert = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let inert_shell = inert_shell_from_fixture(&u07);
            let mut inert_html = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &inert_shell,
                HtmlCarrierLimits::default(),
            )
            .expect("render inert html")
            .html_bytes;
            inert_html.push(b' ');

            let out_inert = verify_and_stage_candidate_bytes(
                &inert_html,
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec_inert,
                    staged_projection: None,
                    bundle: &bundle,
                    renderer: &renderer_for_inert_html(&u07.policy_templates),
                    target: &StagingTarget::HtmlInertV1 {
                        profile: HtmlCarrierProfile::V1,
                        shell: inert_shell,
                    },
                    protected_markers: BTreeSet::new(),
                    limits: StagingLimits::default(),
                },
            )
            .expect("verify trailing inert html");
            assert_eq!(out_inert.verdict(), ReleaseVerdict::Deny);
            assert!(out_inert.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::TrailingContent { extra_bytes: 1, .. }
            )));

            // 3. Trailing bytes appended after </html>\n in offline executable HTML reader.
            let dec_off = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.offline_reader_output_shape,
                &u07.policy_templates.offline_reader_template,
            );
            let off_shell = offline_shell_from_fixture(&u07);
            let mut off_html = render_offline_html_reader_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &off_shell,
                MINIMAL_VALID_WASM,
                OfflineReaderLimits::default(),
            )
            .expect("render offline html")
            .html_bytes;
            off_html.extend_from_slice(b"<!-- tail -->");

            let out_off = verify_and_stage_candidate_bytes(
                &off_html,
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec_off,
                    staged_projection: None,
                    bundle: &bundle,
                    renderer: &renderer_for_offline_reader(
                        &u07.policy_templates,
                        MINIMAL_VALID_WASM,
                    ),
                    target: &StagingTarget::HtmlOfflineReaderV1 {
                        profile: HtmlCarrierProfile::V1,
                        shell: off_shell,
                        wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                    },
                    protected_markers: BTreeSet::new(),
                    limits: StagingLimits::default(),
                },
            )
            .expect("verify trailing offline html");
            assert_eq!(out_off.verdict(), ReleaseVerdict::Deny);
            assert!(out_off.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::TrailingContent {
                    extra_bytes: 13,
                    ..
                }
            )));
        }

        #[test]
        fn boundary_changed_offline_reader_wasm_js_worker_css_or_shell_version_fails_and_invalidates_approvals()
         {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.offline_reader_output_shape,
                &u07.policy_templates.offline_reader_template,
            );
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );
            let shell = offline_shell_from_fixture(&u07);
            let approved_v1 =
                renderer_for_offline_reader(&u07.policy_templates, MINIMAL_VALID_WASM);

            // Baseline v1 stages cleanly.
            let cand_v1 = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &approved_v1,
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: shell.clone(),
                    wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage v1")
            .staged()
            .expect("v1 staged")
            .clone();

            // 1. Different WASM binary against v1 approval fails (`ChangedOrUnapprovedReader`).
            let out_wasm = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &approved_v1,
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: shell.clone(),
                    wasm_bytes: ALTERNATE_VALID_WASM.to_vec(),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage changed wasm");
            assert_eq!(out_wasm.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_wasm
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::ChangedOrUnapprovedReader { .. }))
            );

            // 2. Changed script/worker/style pins in approval fail against current compiled reader.
            let assets = approved_offline_reader_assets();
            let mut wrong_script_pin = approved_v1.clone();
            wrong_script_pin.approved_script_sha256_integrity =
                Some("sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned());
            let out_js = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &wrong_script_pin,
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: shell.clone(),
                    wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage changed script pin");
            assert_eq!(out_js.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_js
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::ChangedOrUnapprovedReader { .. }))
            );

            let mut wrong_worker_pin = approved_v1.clone();
            wrong_worker_pin.approved_worker_sha256 = Some("0".repeat(64));
            let out_worker = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &wrong_worker_pin,
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: shell.clone(),
                    wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage changed worker pin");
            assert_eq!(out_worker.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_worker
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::ChangedOrUnapprovedReader { .. }))
            );

            let mut wrong_style_pin = approved_v1.clone();
            wrong_style_pin.approved_style_sha256_integrity =
                Some("sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_owned());
            let out_css = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &wrong_style_pin,
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: shell.clone(),
                    wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage changed style pin");
            assert_eq!(out_css.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_css
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::ChangedOrUnapprovedReader { .. }))
            );

            // 3. Changed shell version fails against v1 approval.
            let mut v2_shell = shell.clone();
            v2_shell.shell_version = "ken.shell-offline-reader/v2".to_owned();
            assert_eq!(assets.shell_version, HTML_OFFLINE_READER_SHELL_VERSION);
            let out_shell_ver = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &approved_v1,
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: v2_shell,
                    wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage changed shell version");
            assert_eq!(out_shell_ver.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_shell_ver
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::ChangedOrUnapprovedReader { .. }))
            );

            // 4. Approving a NEW WASM build invalidates prior byte approvals while preserving
            //    existing artifact_digest & carrier_sha256 (`ADR 0004`, `#112` Risks).
            let approved_v2 =
                renderer_for_offline_reader(&u07.policy_templates, ALTERNATE_VALID_WASM);
            let cand_v2 = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &approved_v2,
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell,
                    wasm_bytes: ALTERNATE_VALID_WASM.to_vec(),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage v2")
            .staged()
            .expect("v2 staged")
            .clone();

            assert_ne!(
                cand_v1.inventory().renderer_binding_digest(),
                cand_v2.inventory().renderer_binding_digest()
            );
            assert_ne!(cand_v1.final_file_sha256(), cand_v2.final_file_sha256());
            assert_ne!(
                cand_v1.inventory().inventory_digest(),
                cand_v2.inventory().inventory_digest()
            );
            assert_ne!(cand_v1.candidate_digest(), cand_v2.candidate_digest());
            assert_eq!(
                cand_v1.inventory().artifact_digest(),
                cand_v2.inventory().artifact_digest()
            );
            assert_eq!(
                cand_v1.inventory().carrier_sha256(),
                cand_v2.inventory().carrier_sha256()
            );
        }

        #[test]
        fn boundary_changed_or_disallowed_bundle_role_fails_and_invalidates_approvals() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            let bundle_plain = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );
            let bundle_with_explanation = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                vec![embedded_entry(
                    BundleRoleV2::ExpectedExplanation,
                    "expected/explanation.json",
                    br#"{"note":"public summary"}"#.to_vec(),
                )],
            );

            let baseline_renderer = renderer_for_ken(&u07.policy_templates);

            let blocked = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_with_explanation,
                renderer: &baseline_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage disallowed role");
            assert_eq!(blocked.verdict(), ReleaseVerdict::Deny);
            assert!(blocked.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::DisallowedBundleRole { role, .. }
                    if role == "expectedExplanation"
            )));

            let cand_plain = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_plain,
                renderer: &baseline_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage plain")
            .staged()
            .expect("plain staged")
            .clone();

            let mut expanded_renderer = baseline_renderer;
            expanded_renderer
                .allowed_bundle_roles
                .insert(BundleRoleV2::ExpectedExplanation);
            let cand_expanded = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_plain,
                renderer: &expanded_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage expanded roles")
            .staged()
            .expect("expanded staged")
            .clone();

            assert_ne!(
                cand_plain.inventory().renderer_binding_digest(),
                cand_expanded.inventory().renderer_binding_digest()
            );
            assert_ne!(
                cand_plain.inventory().inventory_digest(),
                cand_expanded.inventory().inventory_digest()
            );
            assert_ne!(
                cand_plain.candidate_digest(),
                cand_expanded.candidate_digest()
            );
        }

        #[test]
        fn boundary_inventory_binds_exact_byte_length_and_file_digest_rejecting_single_byte_tamper()
        {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[{"dept":"eng","val":100}]}"#.to_vec(),
                Vec::new(),
            );
            let req = StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            };
            let candidate = stage_publication(&req)
                .expect("stage")
                .staged()
                .expect("staged")
                .clone();

            assert_complete_contiguous_byte_accounting(&candidate);
            let decoded = decode_carrier_v2(candidate.staged_bytes(), BundleLimitsV2::default())
                .expect("decode staged ken");
            assert_eq!(
                decoded.artifact_digest(),
                candidate.inventory().artifact_digest()
            );

            let mut tampered = candidate.staged_bytes().to_vec();
            let mid = tampered.len() / 2;
            tampered[mid] ^= 0x01;
            let out = verify_and_stage_candidate_bytes(&tampered, &req).expect("verify tampered");
            assert_eq!(out.verdict(), ReleaseVerdict::Deny);
            assert!(out.staged().is_none());
        }

        #[test]
        fn boundary_non_allow_disclosure_unapproved_template_and_deny_over_review_precedence() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );

            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let mut unapproved_renderer = renderer_for_ken(&u07.policy_templates);
            unapproved_renderer.template_id = "template.unapproved/v99".to_owned();
            let tight_limits = StagingLimits {
                max_work_steps: 1,
                ..StagingLimits::default()
            };

            let out = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &unapproved_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: tight_limits,
            })
            .expect("stage unapproved template");
            assert_eq!(out.verdict(), ReleaseVerdict::Deny);
            assert!(
                out.deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::UnapprovedTemplateOrShape { .. }))
            );

            // External entry availability rejected by default (`DisallowedExternalEntry`).
            let ext_bundle = rebuild_bundle_with_mutated_entries(
                &bundle,
                BundleKindV2::Baseline,
                None,
                |entries| {
                    entries.push(BundleEntryInputV2::External {
                        role: BundleRoleV2::PinnedInput,
                        path: "cut/external_ref.json".to_owned(),
                        locator: "ext://vault/item-1".to_owned(),
                        size_bytes: 128,
                        sha256: "a".repeat(64),
                    });
                },
            );
            let out_ext = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &ext_bundle,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage external entry");
            assert_eq!(out_ext.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_ext
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DisallowedExternalEntry { .. }))
            );
        }

        #[test]
        fn boundary_projection_mismatch_and_swapped_bundle_payload_rejected() {
            let u07 = load_u07_fixture();
            let u06 = load_u06_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);

            let (dec, proj) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_alpha,
                &policy,
                &catalog_pair,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let unrelated_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&proj.projected_claim().public_query).expect("query"),
                "cut/projected_claim.json",
                br#"{"fake":"not the staged U06 projected claim"}"#.to_vec(),
                Vec::new(),
            );
            let out = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: Some(&proj),
                bundle: &unrelated_bundle,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage mismatched projection bundle");
            assert_eq!(out.verdict(), ReleaseVerdict::Deny);
            assert!(
                out.deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::ProjectionBindingMismatch { .. }))
            );
        }

        #[test]
        fn boundary_mutating_every_html_shell_section_fails_closed() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );

            // 1. Mutate EVERY top-level section of `HtmlInertV1`.
            let dec_inert = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let inert_req = StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_inert,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer_for_inert_html(&u07.policy_templates),
                target: &StagingTarget::HtmlInertV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: inert_shell_from_fixture(&u07),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            };
            let inert_cand = stage_publication(&inert_req)
                .expect("stage inert")
                .staged()
                .expect("inert staged")
                .clone();

            let inert_top_regions: Vec<_> = inert_cand
                .inventory()
                .entries()
                .iter()
                .filter(|r| r.byte_offset.is_some())
                .collect();
            assert!(
                inert_top_regions.len() >= 5,
                "inert HTML must account for at least 5 distinct shell/payload sections"
            );
            for region in inert_top_regions {
                let offset = region.byte_offset.unwrap();
                let mut mutated = inert_cand.staged_bytes().to_vec();
                let target_idx = offset + (region.byte_len / 2);
                mutated[target_idx] = if mutated[target_idx] == b'X' {
                    b'Y'
                } else {
                    b'X'
                };
                let res = verify_and_stage_candidate_bytes(&mutated, &inert_req)
                    .expect("verify mutated inert section");
                assert_eq!(
                    res.verdict(),
                    ReleaseVerdict::Deny,
                    "mutating inert HTML section {} must fail closed",
                    region.logical_location
                );
                assert!(res.staged().is_none());
            }

            // 2. Mutate EVERY top-level section of `HtmlOfflineReaderV1`.
            let dec_off = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.offline_reader_output_shape,
                &u07.policy_templates.offline_reader_template,
            );
            let off_req = StagingRequest {
                policy: &policy,
                disclosure_decision: &dec_off,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer_for_offline_reader(&u07.policy_templates, MINIMAL_VALID_WASM),
                target: &StagingTarget::HtmlOfflineReaderV1 {
                    profile: HtmlCarrierProfile::V1,
                    shell: offline_shell_from_fixture(&u07),
                    wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
                },
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            };
            let off_cand = stage_publication(&off_req)
                .expect("stage offline")
                .staged()
                .expect("offline staged")
                .clone();

            let off_top_regions: Vec<_> = off_cand
                .inventory()
                .entries()
                .iter()
                .filter(|r| r.byte_offset.is_some())
                .collect();
            assert!(
                off_top_regions.len() >= 14,
                "offline reader HTML must account for every shell, style, fallback, payload, WASM, worker, and script section"
            );
            for region in off_top_regions {
                let offset = region.byte_offset.unwrap();
                let mut mutated = off_cand.staged_bytes().to_vec();
                let target_idx = offset + (region.byte_len / 2);
                mutated[target_idx] = if mutated[target_idx] == b'Z' {
                    b'Q'
                } else {
                    b'Z'
                };
                let res = verify_and_stage_candidate_bytes(&mutated, &off_req)
                    .expect("verify mutated offline section");
                assert_eq!(
                    res.verdict(),
                    ReleaseVerdict::Deny,
                    "mutating offline reader HTML section {} must fail closed",
                    region.logical_location
                );
                assert!(res.staged().is_none());
            }

            let extracted = decode_html_carrier_v2(
                off_cand.staged_bytes(),
                HtmlCarrierProfile::V1,
                HtmlCarrierLimits::default(),
            )
            .expect("T06 data-only extraction");
            assert_eq!(
                extracted.bundle.artifact_digest(),
                off_cand.inventory().artifact_digest()
            );
        }

        #[test]
        fn boundary_nested_carrier_depth_and_json_depth_limits_enforced() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            let mut current_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/leaf.json",
                br#"{"leaf":true}"#.to_vec(),
                Vec::new(),
            );
            let mut depth_2_bundle = current_bundle.clone();
            for level in 1..=3 {
                let nested_bytes = encode_carrier_v2(&current_bundle, BundleLimitsV2::default())
                    .expect("encode nested");
                current_bundle = build_standalone_baseline_bundle(
                    serde_json::to_vec(&query).expect("query"),
                    &format!("cut/nested_l{level}.ken"),
                    nested_bytes,
                    Vec::new(),
                );
                if level == u07.stress_limits.max_nesting_depth {
                    depth_2_bundle = current_bundle.clone();
                }
            }
            let depth_3_bundle = current_bundle;

            let mut renderer = renderer_for_ken(&u07.policy_templates);
            renderer.allow_nested_carriers = true;
            let mut limits = StagingLimits {
                max_nesting_depth: u07.stress_limits.max_nesting_depth,
                ..StagingLimits::default()
            };

            let ok_nested = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &depth_2_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits,
            })
            .expect("stage depth 2");
            assert_eq!(ok_nested.verdict(), ReleaseVerdict::Allow);
            let cand = ok_nested.staged().expect("depth 2 staged");
            assert_complete_contiguous_byte_accounting(cand);
            assert!(
                cand.inventory()
                    .entries()
                    .iter()
                    .any(|e| e.nesting_depth == u07.stress_limits.max_nesting_depth),
                "inventory must record entries at max_nesting_depth"
            );

            let too_deep = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &depth_3_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits,
            })
            .expect("stage depth 3");
            assert_eq!(too_deep.verdict(), ReleaseVerdict::Review);
            assert!(too_deep.review_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::NestingDepthExceeded {
                    limit_kind: "carrier_nesting_depth",
                    ..
                }
            )));

            let mut deep_json = String::new();
            let depth = u07.stress_limits.max_json_depth + 4;
            for _ in 0..depth {
                deep_json.push_str("{\"a\":");
            }
            deep_json.push('1');
            for _ in 0..depth {
                deep_json.push('}');
            }
            let deep_json_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/deep.json",
                deep_json.into_bytes(),
                Vec::new(),
            );
            limits.max_json_depth = u07.stress_limits.max_json_depth;
            let deep_json_out = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &deep_json_bundle,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits,
            })
            .expect("stage deep json");
            assert_eq!(deep_json_out.verdict(), ReleaseVerdict::Review);
            assert!(deep_json_out.review_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::NestingDepthExceeded {
                    limit_kind: "json_depth",
                    ..
                }
            )));
        }

        #[test]
        fn boundary_decoded_size_and_work_step_limits_enforced_before_allocation() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let payload_len = u07.stress_limits.tight_decoded_bytes + 512;
            let large_input = format!("{{\"pad\":\"{}\"}}", "a".repeat(payload_len)).into_bytes();
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/large.json",
                large_input,
                Vec::new(),
            );
            let shell = inert_shell_from_fixture(&u07);
            let doc = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &shell,
                HtmlCarrierLimits::default(),
            )
            .expect("render large html");

            let tight_decoded = StagingLimits {
                max_total_decoded_bytes: u07.stress_limits.tight_decoded_bytes,
                ..StagingLimits::default()
            };
            let out_decoded = verify_and_stage_candidate_bytes(
                &doc.html_bytes,
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &bundle,
                    renderer: &renderer_for_inert_html(&u07.policy_templates),
                    target: &StagingTarget::HtmlInertV1 {
                        profile: HtmlCarrierProfile::V1,
                        shell: shell.clone(),
                    },
                    protected_markers: BTreeSet::new(),
                    limits: tight_decoded,
                },
            )
            .expect("verify tight decoded limit");
            assert_eq!(out_decoded.verdict(), ReleaseVerdict::Review);
            assert!(
                out_decoded
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DecodedSizeLimitExceeded { .. }))
            );

            let tight_work = StagingLimits {
                max_work_steps: u07.stress_limits.tight_work_steps,
                ..StagingLimits::default()
            };
            let out_work = verify_and_stage_candidate_bytes(
                &doc.html_bytes,
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &bundle,
                    renderer: &renderer_for_inert_html(&u07.policy_templates),
                    target: &StagingTarget::HtmlInertV1 {
                        profile: HtmlCarrierProfile::V1,
                        shell,
                    },
                    protected_markers: BTreeSet::new(),
                    limits: tight_work,
                },
            )
            .expect("verify tight work steps");
            assert_eq!(out_work.verdict(), ReleaseVerdict::Review);
            assert!(out_work.review_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::WorkBudgetExhausted {
                    limit_kind: "work_steps",
                    ..
                }
            )));
        }

        #[test]
        fn boundary_disallowed_nested_carrier_and_base64_smuggled_nested_carrier_blocked() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            let inner_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/inner.json",
                br#"{"ok":true}"#.to_vec(),
                Vec::new(),
            );
            let inner_ken =
                encode_carrier_v2(&inner_bundle, BundleLimitsV2::default()).expect("inner ken");

            // 1. Raw nested .ken carrier rejected when allow_nested_carriers == false.
            let outer_raw = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested.ken",
                inner_ken.clone(),
                Vec::new(),
            );
            let out_raw = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_raw,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage disallowed raw nested");
            assert_eq!(out_raw.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_raw
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DisallowedNestedCarrier { .. }))
            );

            // 2. Base64-smuggled nested .ken inside JSON rejected when allow_nested_carriers == false.
            let smuggled_b64 = encode_std_base64(&inner_ken);
            let outer_b64 = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/smuggled.json",
                format!("{{\"blob\":\"{smuggled_b64}\"}}").into_bytes(),
                Vec::new(),
            );
            let out_b64 = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_b64,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage disallowed b64 nested");
            assert_eq!(out_b64.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_b64
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DisallowedNestedCarrier { .. }))
            );
        }

        #[test]
        fn boundary_nested_html_script_bodies_and_executable_scripts_fail_closed() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let mut renderer = renderer_for_ken(&u07.policy_templates);
            renderer.allow_nested_carriers = true;

            // 1a. Executable <script> inside nested HTML with marker, credential, and URL.
            let nested_script_html = format!(
                "<!doctype html><html><body><script>const m = \"{}\"; const t = \"Bearer {}\"; const u = \"{}\";</script></body></html>",
                u07.synthetic_markers.nested_file,
                u07.synthetic_markers.credential_token,
                u07.synthetic_markers.private_url,
            );
            let bundle_exec_secret = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_exec_secret.html",
                nested_script_html.into_bytes(),
                Vec::new(),
            );
            let out_exec_secret = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_exec_secret,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage nested html executable script with secrets");
            assert_eq!(out_exec_secret.verdict(), ReleaseVerdict::Deny);
            assert!(out_exec_secret.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::NestedFile,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
            assert!(out_exec_secret.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::NestedFile,
                    violation: SurfaceViolationKind::CredentialOrAccessToken,
                    ..
                }
            )));
            assert!(out_exec_secret.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::NestedFile,
                    violation: SurfaceViolationKind::PrivateOrExternalUrl,
                    ..
                }
            )));
            assert!(
                out_exec_secret
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::UnusedBlob { .. }))
            );

            // 1b. Even a benign executable <script> in nested HTML is forbidden (Deny).
            let benign_exec_html =
                b"<!doctype html><html><body><script>const ok = 1;</script></body></html>".to_vec();
            let bundle_benign_exec = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_benign_exec.html",
                benign_exec_html,
                Vec::new(),
            );
            let out_benign_exec = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_benign_exec,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage nested html benign executable script");
            assert_eq!(out_benign_exec.verdict(), ReleaseVerdict::Deny);

            // 1c. Non-executable <script type="application/json"> body in nested HTML is still scanned.
            let inert_json_script_html = format!(
                "<!doctype html><html><body><script type=\"application/json\">{{\"leak\":\"{}\"}}</script></body></html>",
                u07.synthetic_markers.nested_file
            );
            let bundle_inert_script = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_inert_script.html",
                inert_json_script_html.into_bytes(),
                Vec::new(),
            );
            let out_inert_script = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_inert_script,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage nested html inert script with marker");
            assert_eq!(out_inert_script.verdict(), ReleaseVerdict::Deny);
            assert!(out_inert_script.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::NestedFile,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));

            // 1d. Malformed #ken-investigation-payload fails closed and still scans its body.
            let malformed_payload_html = format!(
                "<!doctype html><html><body><script id=\"ken-investigation-payload\" type=\"application/vnd.ken.carrier+base64\" data-ken-profile=\"ken.html-carrier/v1\" data-ken-encoding=\"base64\">not-base64-{}</script></body></html>",
                u07.synthetic_markers.nested_file
            );
            let bundle_malformed_payload = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_malformed_payload.html",
                malformed_payload_html.into_bytes(),
                Vec::new(),
            );
            let out_malformed = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_malformed_payload,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage nested html malformed payload");
            assert_eq!(out_malformed.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_malformed
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::MalformedStagedCarrier { .. }))
            );
            assert!(out_malformed.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::NestedFile,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
            // 1e. Clean valid inert nested HTML carrier still stages when allow_nested_carriers == true.
            let clean_inner_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/clean_inner.json",
                br#"{"ok":true}"#.to_vec(),
                Vec::new(),
            );
            let clean_inner_html = render_html_carrier_v2(
                &clean_inner_bundle,
                HtmlCarrierProfile::V1,
                &inert_shell_from_fixture(&u07),
                HtmlCarrierLimits::default(),
            )
            .expect("render clean inner html");
            let bundle_clean_nested_html = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_clean.html",
                clean_inner_html.html_bytes,
                Vec::new(),
            );
            let out_clean_nested_html = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_clean_nested_html,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage clean nested html");
            assert_eq!(out_clean_nested_html.verdict(), ReleaseVerdict::Allow);
            let clean_cand = out_clean_nested_html
                .staged()
                .expect("clean nested html staged");
            assert_complete_contiguous_byte_accounting(clean_cand);
            assert!(
                clean_cand
                    .inventory()
                    .entries()
                    .iter()
                    .any(|e| e.nesting_depth == 1),
                "recursively reparsed nested HTML carrier must populate depth-1 inventory entries"
            );
        }

        #[test]
        fn boundary_nested_html_entity_obfuscated_marker_fails_closed() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let nested_marker = &u07.synthetic_markers.nested_file;
            let obfuscated = format!("&#x53;{}", &nested_marker[1..]);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let mut renderer = renderer_for_ken(&u07.policy_templates);
            renderer.allow_nested_carriers = true;

            let entity_html =
                format!("<!doctype html><html><body><p>{obfuscated}</p></body></html>");
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_entity.html",
                entity_html.into_bytes(),
                Vec::new(),
            );
            let out = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage nested html entity marker");
            assert_eq!(out.verdict(), ReleaseVerdict::Deny);
            assert!(out.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    surface: SurfaceCategory::NestedFile,
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn boundary_oversized_nested_html_payload_enforces_remaining_decoded_budget() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let mut renderer = renderer_for_ken(&u07.policy_templates);
            renderer.allow_nested_carriers = true;

            // Build a valid nested HTML carrier whose inner decoded .ken is ~4 KiB.
            let inner_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/inner_pad.json",
                format!("{{\"pad\":\"{}\"}}", "p".repeat(3000)).into_bytes(),
                Vec::new(),
            );
            let inner_html = render_html_carrier_v2(
                &inner_bundle,
                HtmlCarrierProfile::V1,
                &inert_shell_from_fixture(&u07),
                HtmlCarrierLimits::default(),
            )
            .expect("render nested html");
            let outer_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_oversized.html",
                inner_html.html_bytes.clone(),
                Vec::new(),
            );
            let outer_ken =
                encode_carrier_v2(&outer_bundle, BundleLimitsV2::default()).expect("outer ken");

            // Allow outer .ken + raw nested HTML bytes, leaving less than inner decoded .ken size.
            let tight_budget = outer_ken.len() + inner_html.html_bytes.len() + 256;
            assert!(
                inner_html.carrier_bytes.len() > 256,
                "inner decoded .ken must exceed remaining decoded budget"
            );
            let limits = StagingLimits {
                max_total_decoded_bytes: tight_budget,
                ..StagingLimits::default()
            };
            let out = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits,
            })
            .expect("stage oversized nested html");
            assert_eq!(out.verdict(), ReleaseVerdict::Review);
            assert!(
                out.review_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DecodedSizeLimitExceeded { .. }))
            );
            assert_eq!(out.deny_reasons(), []);

            // Pre-allocation proof: nested HTML carrying an oversized non-.ken base64 payload
            // must fail with Review(DecodedSizeLimitExceeded) BEFORE allocation/carrier decode
            // (instead of allocating, failing .ken verification, and returning Allow or Malformed).
            let huge_non_ken_b64 = "AAAA".repeat(1024);
            let oversized_non_ken_html = format!(
                "<!doctype html><html><body><script id=\"ken-investigation-payload\" type=\"application/vnd.ken.carrier+base64\" data-ken-profile=\"ken.html-carrier/v1\" data-ken-encoding=\"base64\">{huge_non_ken_b64}</script></body></html>"
            );
            let outer_non_ken_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_oversized_non_ken.html",
                oversized_non_ken_html.as_bytes().to_vec(),
                Vec::new(),
            );
            let outer_non_ken_bytes =
                encode_carrier_v2(&outer_non_ken_bundle, BundleLimitsV2::default())
                    .expect("outer non-ken");
            let pre_alloc_limits = StagingLimits {
                max_total_decoded_bytes: outer_non_ken_bytes.len()
                    + oversized_non_ken_html.len()
                    + 256,
                ..StagingLimits::default()
            };
            let out_pre_alloc = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_non_ken_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: pre_alloc_limits,
            })
            .expect("stage oversized non-ken nested html");
            assert_eq!(out_pre_alloc.verdict(), ReleaseVerdict::Review);
            assert!(
                out_pre_alloc
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DecodedSizeLimitExceeded { .. }))
            );
            assert_eq!(out_pre_alloc.deny_reasons(), []);

            // Also verify nested HTML exceeding html.max_encoded_payload_bytes yields Review
            // instead of silently ignoring decode_html_carrier_v2's LimitExceeded error.
            let mut tight_encoded_limits = StagingLimits::default();
            tight_encoded_limits.html.max_encoded_payload_bytes = 256;
            let out_encoded = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: tight_encoded_limits,
            })
            .expect("stage nested html exceeding max_encoded_payload_bytes");
            assert_eq!(out_encoded.verdict(), ReleaseVerdict::Review);
            assert!(out_encoded.review_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::DecodedSizeLimitExceeded {
                    limit_kind: "encoded_payload_bytes",
                    ..
                }
            )));
        }

        #[test]
        fn boundary_non_utf8_embedded_entry_and_invalid_utf8_json_fail_closed() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let renderer = renderer_for_ken(&u07.policy_templates);

            // 1. Non-UTF-8 raw embedded entry with synthetic marker and Bearer credential.
            let mut raw_non_utf8 = vec![0xff];
            raw_non_utf8.extend_from_slice(
                format!(
                    "{} Bearer {}",
                    u07.synthetic_markers.fallback, u07.synthetic_markers.credential_token
                )
                .as_bytes(),
            );
            let bundle_raw = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/raw_non_utf8.bin",
                raw_non_utf8,
                Vec::new(),
            );
            let out_raw = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_raw,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage non-utf8 raw entry");
            assert_eq!(out_raw.verdict(), ReleaseVerdict::Deny);
            assert!(out_raw.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
            assert!(out_raw.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    violation: SurfaceViolationKind::CredentialOrAccessToken,
                    ..
                }
            )));

            // 2. Invalid-UTF-8 JSON entry starting with `{` containing synthetic marker.
            let mut json_non_utf8 = vec![b'{', 0xff];
            json_non_utf8.extend_from_slice(
                format!("\"x\":\"{}\"}}", u07.synthetic_markers.fallback).as_bytes(),
            );
            let bundle_json = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/invalid_utf8.json",
                json_non_utf8,
                Vec::new(),
            );
            let out_json = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_json,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage non-utf8 json entry");
            assert_eq!(out_json.verdict(), ReleaseVerdict::Deny);
            assert!(out_json.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::ProtectedMarkerDetected {
                    violation: SurfaceViolationKind::SyntheticProtectedMarker,
                    ..
                }
            )));
        }

        #[test]
        fn boundary_reordered_html_script_attributes_enforce_pre_allocation_decoded_limit() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/small.json",
                br#"{"ok":true}"#.to_vec(),
                Vec::new(),
            );
            let shell = inert_shell_from_fixture(&u07);
            let doc = render_html_carrier_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &shell,
                HtmlCarrierLimits::default(),
            )
            .expect("render inert html");
            let orig_html = String::from_utf8(doc.html_bytes).expect("utf8 html");

            // Reorder attributes (`type` before `id`) and inject an oversized non-.ken base64
            // payload (4096 bytes encoded -> 3072 bytes decoded) so unclamped decoding would
            // allocate and fail with MalformedStagedCarrier instead of LimitExceeded.
            let canonical_open = "<script id=\"ken-investigation-payload\" type=\"application/vnd.ken.carrier+base64\"";
            let reordered_open = "<script type=\"application/vnd.ken.carrier+base64\" id=\"ken-investigation-payload\"";
            assert!(
                orig_html.contains(canonical_open),
                "expected canonical inert script opening tag"
            );
            let tag_start = orig_html.find(canonical_open).expect("find script tag");
            let body_start = tag_start + orig_html[tag_start..].find('>').expect("find >") + 1;
            let body_end = body_start
                + orig_html[body_start..]
                    .find("</script>")
                    .expect("find </script>");
            let oversized_b64 = "AAAA".repeat(1024);
            let reordered_html = format!(
                "{}{}{}",
                orig_html[..body_start].replace(canonical_open, reordered_open),
                oversized_b64,
                &orig_html[body_end..]
            );
            let reordered_bytes = reordered_html.into_bytes();

            // Budget admits the HTML document bytes themselves, leaving only 256 bytes for decode.
            let tight_limits = StagingLimits {
                max_total_decoded_bytes: reordered_bytes.len() + 256,
                ..StagingLimits::default()
            };
            let out = verify_and_stage_candidate_bytes(
                &reordered_bytes,
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &bundle,
                    renderer: &renderer_for_inert_html(&u07.policy_templates),
                    target: &StagingTarget::HtmlInertV1 {
                        profile: HtmlCarrierProfile::V1,
                        shell,
                    },
                    protected_markers: BTreeSet::new(),
                    limits: tight_limits,
                },
            )
            .expect("verify reordered html with tight decoded limit");

            assert!(out.staged().is_none());
            assert!(
                out.review_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DecodedSizeLimitExceeded { .. })),
                "reordered <script> attributes must trigger pre-allocation DecodedSizeLimitExceeded; review={:?} deny={:?}",
                out.review_reasons(),
                out.deny_reasons()
            );
            assert!(
                !out.deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::MalformedStagedCarrier { .. })),
                "pre-allocation limit must fire before base64/carrier decode produces MalformedStagedCarrier; deny={:?}",
                out.deny_reasons()
            );
        }

        #[test]
        fn boundary_base64_wrapped_ken_in_json_enforces_depth_roles_and_size_limits() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let mut renderer = renderer_for_ken(&u07.policy_templates);
            renderer.allow_nested_carriers = true;

            // 1. Depth-2 base64-wrapped .ken carrier exceeds max_nesting_depth = 1 -> Review.
            let leaf_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/leaf.json",
                br#"{"leaf":true}"#.to_vec(),
                Vec::new(),
            );
            let leaf_ken =
                encode_carrier_v2(&leaf_bundle, BundleLimitsV2::default()).expect("leaf ken");
            let mid_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/mid_b64.json",
                format!("{{\"nested\":\"{}\"}}", encode_std_base64(&leaf_ken)).into_bytes(),
                Vec::new(),
            );
            let mid_ken =
                encode_carrier_v2(&mid_bundle, BundleLimitsV2::default()).expect("mid ken");
            let outer_depth2 = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/outer_b64.json",
                format!("{{\"nested\":\"{}\"}}", encode_std_base64(&mid_ken)).into_bytes(),
                Vec::new(),
            );
            let depth1_limits = StagingLimits {
                max_nesting_depth: 1,
                ..StagingLimits::default()
            };
            let out_depth2 = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_depth2,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: depth1_limits,
            })
            .expect("stage depth-2 base64 ken");
            assert_eq!(out_depth2.verdict(), ReleaseVerdict::Review);
            assert!(out_depth2.review_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::NestingDepthExceeded {
                    limit_kind: "carrier_nesting_depth",
                    ..
                }
            )));

            // 2. Disallowed inner role inside base64-wrapped .ken carrier in JSON -> Deny.
            let disallowed_inner = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/inner.json",
                br#"{"ok":true}"#.to_vec(),
                vec![embedded_entry(
                    BundleRoleV2::ExpectedExplanation,
                    "expected/explanation.json",
                    br#"{"explain":"not approved"}"#.to_vec(),
                )],
            );
            let disallowed_inner_ken =
                encode_carrier_v2(&disallowed_inner, BundleLimitsV2::default())
                    .expect("disallowed inner ken");
            let outer_disallowed_role = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/wrapped_role.json",
                format!(
                    "{{\"nested\":\"{}\"}}",
                    encode_std_base64(&disallowed_inner_ken)
                )
                .into_bytes(),
                Vec::new(),
            );
            let out_role = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_disallowed_role,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage base64 ken with disallowed inner role");
            assert_eq!(out_role.verdict(), ReleaseVerdict::Deny);
            assert!(out_role.deny_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::DisallowedBundleRole { role, .. }
                    if role == "expectedExplanation"
            )));

            // 3. Oversized base64 .ken string in JSON exceeding html.max_encoded_payload_bytes -> Review.
            let outer_oversized_b64 = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/oversized_b64.json",
                format!("{{\"nested\":\"{}\"}}", encode_std_base64(&leaf_ken)).into_bytes(),
                Vec::new(),
            );
            let mut tight_b64_limits = StagingLimits::default();
            tight_b64_limits.html.max_encoded_payload_bytes = 256;
            let out_oversized = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_oversized_b64,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: tight_b64_limits,
            })
            .expect("stage oversized base64 ken string");
            assert_eq!(out_oversized.verdict(), ReleaseVerdict::Review);
            assert!(out_oversized.review_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::DecodedSizeLimitExceeded {
                    limit_kind: "encoded_payload_bytes",
                    ..
                }
            )));

            // 4. Malformed base64 string starting with KEN magic prefix -> Deny(MalformedStagedCarrier).
            let outer_malformed_b64 = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/malformed_b64.json",
                br#"{"nested":"S0VOQlVORA!!!invalid-base64"}"#.to_vec(),
                Vec::new(),
            );
            let out_malformed = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_malformed_b64,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage malformed base64 ken string");
            assert_eq!(out_malformed.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_malformed
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::MalformedStagedCarrier { .. }))
            );

            // 5. Clean depth-1 base64-wrapped .ken carrier stages and records depth-1 inventory entries.
            let out_clean_b64 = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_oversized_b64,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage clean base64 ken");
            assert_eq!(out_clean_b64.verdict(), ReleaseVerdict::Allow);
            let clean_b64_cand = out_clean_b64.staged().expect("clean b64 staged");
            assert_complete_contiguous_byte_accounting(clean_b64_cand);
            assert!(
                clean_b64_cand
                    .inventory()
                    .entries()
                    .iter()
                    .any(|e| e.nesting_depth == 1),
                "base64-wrapped .ken carrier must be recursively reparsed into depth-1 inventory entries"
            );
        }

        #[test]
        fn boundary_bare_base64_ken_entry_blocked_and_inspected() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            let inner_marked = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/inner.json",
                format!("{{\"leak\":\"{}\"}}", u07.synthetic_markers.nested_file).into_bytes(),
                Vec::new(),
            );
            let inner_marked_ken =
                encode_carrier_v2(&inner_marked, BundleLimitsV2::default()).expect("inner ken");
            let bare_b64 = encode_std_base64(&inner_marked_ken);
            let wrapped_ws_b64 = format!("\n  {}\n{}\n", &bare_b64[..4], &bare_b64[4..]);

            for (label, payload) in [
                ("bare", bare_b64.as_bytes()),
                ("whitespace_split", wrapped_ws_b64.as_bytes()),
            ] {
                let outer = build_standalone_baseline_bundle(
                    serde_json::to_vec(&query).expect("query"),
                    "cut/bare_smuggled.txt",
                    payload.to_vec(),
                    Vec::new(),
                );

                // allow_nested_carriers == false -> Deny(DisallowedNestedCarrier)
                let out_disallowed = stage_publication(&StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &outer,
                    renderer: &renderer_for_ken(&u07.policy_templates),
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: markers.clone(),
                    limits: StagingLimits::default(),
                })
                .expect("stage disallowed bare b64");
                assert_eq!(
                    out_disallowed.verdict(),
                    ReleaseVerdict::Deny,
                    "{label}: bare base64 .ken must be denied when nested carriers are disallowed"
                );
                assert!(
                    out_disallowed
                        .deny_reasons()
                        .iter()
                        .any(|r| matches!(r, StagingBlockReason::DisallowedNestedCarrier { .. })),
                    "{label}: expected DisallowedNestedCarrier, got {:?}",
                    out_disallowed.deny_reasons()
                );

                // allow_nested_carriers == true -> Deny(ProtectedMarkerDetected on NestedFile)
                let mut allow_renderer = renderer_for_ken(&u07.policy_templates);
                allow_renderer.allow_nested_carriers = true;
                let out_allowed = stage_publication(&StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &outer,
                    renderer: &allow_renderer,
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: markers.clone(),
                    limits: StagingLimits::default(),
                })
                .expect("stage allowed bare b64 with marker");
                assert_eq!(
                    out_allowed.verdict(),
                    ReleaseVerdict::Deny,
                    "{label}: protected marker inside bare base64 .ken must be caught"
                );
                assert!(
                    out_allowed.deny_reasons().iter().any(|r| matches!(
                        r,
                        StagingBlockReason::ProtectedMarkerDetected {
                            surface: SurfaceCategory::NestedFile,
                            violation: SurfaceViolationKind::SyntheticProtectedMarker,
                            ..
                        }
                    )),
                    "{label}: expected NestedFile SyntheticProtectedMarker, got {:?}",
                    out_allowed.deny_reasons()
                );
                assert!(
                    !out_allowed
                        .deny_reasons()
                        .iter()
                        .any(|r| matches!(r, StagingBlockReason::DisallowedNestedCarrier { .. })),
                    "{label}: should not emit DisallowedNestedCarrier when allowed"
                );
            }

            // Clean bare base64 .ken stages cleanly when allow_nested_carriers == true.
            let inner_clean = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/clean_inner.json",
                br#"{"ok":true}"#.to_vec(),
                Vec::new(),
            );
            let inner_clean_ken =
                encode_carrier_v2(&inner_clean, BundleLimitsV2::default()).expect("clean ken");
            let outer_clean = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/bare_clean.txt",
                encode_std_base64(&inner_clean_ken).into_bytes(),
                Vec::new(),
            );
            let mut allow_renderer = renderer_for_ken(&u07.policy_templates);
            allow_renderer.allow_nested_carriers = true;
            let out_clean = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_clean,
                renderer: &allow_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage clean bare b64");
            assert_eq!(out_clean.verdict(), ReleaseVerdict::Allow);
            let cand = out_clean.staged().expect("staged clean bare b64");
            assert_complete_contiguous_byte_accounting(cand);
            assert!(
                cand.inventory()
                    .entries()
                    .iter()
                    .any(|e| e.nesting_depth == 1)
            );
        }

        #[test]
        fn boundary_top_level_json_string_base64_ken_entry_blocked_and_inspected() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            let inner_marked = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/inner.json",
                format!("{{\"leak\":\"{}\"}}", u07.synthetic_markers.nested_file).into_bytes(),
                Vec::new(),
            );
            let inner_marked_ken =
                encode_carrier_v2(&inner_marked, BundleLimitsV2::default()).expect("inner ken");
            let top_json_str = serde_json::to_vec(&serde_json::Value::String(encode_std_base64(
                &inner_marked_ken,
            )))
            .expect("serialize top-level json string");

            let outer = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/top_string.json",
                top_json_str,
                Vec::new(),
            );

            // allow_nested_carriers == false -> Deny(DisallowedNestedCarrier)
            let out_disallowed = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage disallowed top-level json string");
            assert_eq!(out_disallowed.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_disallowed
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DisallowedNestedCarrier { .. })),
                "expected DisallowedNestedCarrier, got {:?}",
                out_disallowed.deny_reasons()
            );

            // allow_nested_carriers == true -> Deny(ProtectedMarkerDetected)
            let mut allow_renderer = renderer_for_ken(&u07.policy_templates);
            allow_renderer.allow_nested_carriers = true;
            let out_allowed = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer,
                renderer: &allow_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage allowed top-level json string");
            assert_eq!(out_allowed.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_allowed.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::NestedFile,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "expected NestedFile SyntheticProtectedMarker, got {:?}",
                out_allowed.deny_reasons()
            );

            // Valid non-JSON text starting with a quote must not be false-denied.
            let quoted_plain_text = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/quoted_note.txt",
                b"\"quoted note\" - non-json plain text".to_vec(),
                Vec::new(),
            );
            let out_quoted_plain = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &quoted_plain_text,
                renderer: &renderer_for_ken(&u07.policy_templates),
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage quoted plain text");
            assert_eq!(
                out_quoted_plain.verdict(),
                ReleaseVerdict::Allow,
                "quoted non-JSON text must not false-deny: deny={:?} review={:?}",
                out_quoted_plain.deny_reasons(),
                out_quoted_plain.review_reasons()
            );
        }

        #[test]
        fn boundary_json_string_wrapped_html_carrier_blocked_and_inspected() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );

            let inner_marked = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/inner.json",
                format!("{{\"leak\":\"{}\"}}", u07.synthetic_markers.nested_file).into_bytes(),
                Vec::new(),
            );
            let inner_marked_html = render_html_carrier_v2(
                &inner_marked,
                HtmlCarrierProfile::V1,
                &inert_shell_from_fixture(&u07),
                HtmlCarrierLimits::default(),
            )
            .expect("render marked inner html");
            let inner_html_str =
                String::from_utf8(inner_marked_html.html_bytes).expect("utf8 html");

            let obj_bytes = serde_json::to_vec(&serde_json::json!({ "doc": inner_html_str }))
                .expect("json object");
            let escaped_id_obj_bytes = String::from_utf8(obj_bytes.clone())
                .expect("utf8 json")
                .replace(
                    "ken-investigation-payload",
                    "ken-investigation-\\u0070ayload",
                )
                .into_bytes();
            let arr_bytes =
                serde_json::to_vec(&serde_json::json!([inner_html_str])).expect("json array");
            let top_str_bytes =
                serde_json::to_vec(&serde_json::Value::String(inner_html_str.clone()))
                    .expect("top json string");
            let script_only_html = format!(
                "<!doctype html><html><body><script>const m = \"{}\";</script></body></html>",
                u07.synthetic_markers.nested_file
            );
            let script_only_obj =
                serde_json::to_vec(&serde_json::json!({ "doc": script_only_html }))
                    .expect("script only json");

            let cases: [(&str, Vec<u8>, bool); 5] = [
                ("json_object_html_carrier", obj_bytes, true),
                (
                    "json_object_unicode_escaped_payload_id",
                    escaped_id_obj_bytes,
                    true,
                ),
                ("json_array_html_carrier", arr_bytes, true),
                ("top_level_json_string_html_carrier", top_str_bytes, true),
                ("json_object_script_html", script_only_obj, false),
            ];

            for (label, payload, is_inert_carrier) in cases {
                let outer = build_standalone_baseline_bundle(
                    serde_json::to_vec(&query).expect("query"),
                    "cut/wrapped_html.json",
                    payload,
                    Vec::new(),
                );

                // allow_nested_carriers == false -> Deny(DisallowedNestedCarrier)
                let out_disallowed = stage_publication(&StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &outer,
                    renderer: &renderer_for_ken(&u07.policy_templates),
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: markers.clone(),
                    limits: StagingLimits::default(),
                })
                .expect("stage disallowed json-wrapped html");
                assert_eq!(
                    out_disallowed.verdict(),
                    ReleaseVerdict::Deny,
                    "{label}: must be denied when nested carriers are disallowed"
                );
                assert!(
                    out_disallowed
                        .deny_reasons()
                        .iter()
                        .any(|r| matches!(r, StagingBlockReason::DisallowedNestedCarrier { .. })),
                    "{label}: expected DisallowedNestedCarrier, got {:?}",
                    out_disallowed.deny_reasons()
                );

                // allow_nested_carriers == true -> recursively inspected and marker caught
                let mut allow_renderer = renderer_for_ken(&u07.policy_templates);
                allow_renderer.allow_nested_carriers = true;
                let out_allowed = stage_publication(&StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &outer,
                    renderer: &allow_renderer,
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: markers.clone(),
                    limits: StagingLimits::default(),
                })
                .expect("stage allowed json-wrapped html");
                assert_eq!(
                    out_allowed.verdict(),
                    ReleaseVerdict::Deny,
                    "{label}: protected marker inside JSON-wrapped HTML must be caught"
                );
                assert!(
                    out_allowed.deny_reasons().iter().any(|r| matches!(
                        r,
                        StagingBlockReason::ProtectedMarkerDetected {
                            surface: SurfaceCategory::NestedFile,
                            violation: SurfaceViolationKind::SyntheticProtectedMarker,
                            ..
                        }
                    )),
                    "{label}: expected NestedFile SyntheticProtectedMarker, got {:?}",
                    out_allowed.deny_reasons()
                );
                assert!(
                    !out_allowed
                        .deny_reasons()
                        .iter()
                        .any(|r| matches!(r, StagingBlockReason::DisallowedNestedCarrier { .. })),
                    "{label}: must not emit DisallowedNestedCarrier when allowed"
                );
                if is_inert_carrier {
                    assert!(
                        !out_allowed.deny_reasons().iter().any(|r| matches!(
                            r,
                            StagingBlockReason::MalformedStagedCarrier { .. }
                        )),
                        "{label}: valid JSON-wrapped inert HTML carrier must not fail as MalformedStagedCarrier: {:?}",
                        out_allowed.deny_reasons()
                    );
                }
            }

            // Clean JSON-wrapped inert HTML carrier stages cleanly when allowed, and respects depth/byte limits.
            let inner_clean = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/clean_inner.json",
                br#"{"ok":true}"#.to_vec(),
                Vec::new(),
            );
            let clean_html = render_html_carrier_v2(
                &inner_clean,
                HtmlCarrierProfile::V1,
                &inert_shell_from_fixture(&u07),
                HtmlCarrierLimits::default(),
            )
            .expect("render clean inner html");
            let clean_html_str = String::from_utf8(clean_html.html_bytes).expect("utf8 html");
            let outer_clean = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/wrapped_clean_html.json",
                serde_json::to_vec(&serde_json::json!({ "doc": clean_html_str }))
                    .expect("clean json"),
                Vec::new(),
            );
            let mut allow_renderer = renderer_for_ken(&u07.policy_templates);
            allow_renderer.allow_nested_carriers = true;

            let out_clean = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_clean,
                renderer: &allow_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: StagingLimits::default(),
            })
            .expect("stage clean json-wrapped html");
            assert_eq!(
                out_clean.verdict(),
                ReleaseVerdict::Allow,
                "clean json-wrapped html should stage when allowed: deny={:?} review={:?}",
                out_clean.deny_reasons(),
                out_clean.review_reasons()
            );
            let cand = out_clean.staged().expect("clean json-wrapped html staged");
            assert_complete_contiguous_byte_accounting(cand);
            assert!(
                cand.inventory()
                    .entries()
                    .iter()
                    .any(|e| e.nesting_depth == 1)
            );

            // Respects max_nesting_depth.
            let depth0_limits = StagingLimits {
                max_nesting_depth: 0,
                ..StagingLimits::default()
            };
            let out_depth0 = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_clean,
                renderer: &allow_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: BTreeSet::new(),
                limits: depth0_limits,
            })
            .expect("stage depth0 json-wrapped html");
            assert_eq!(out_depth0.verdict(), ReleaseVerdict::Review);
            assert!(out_depth0.review_reasons().iter().any(|r| matches!(
                r,
                StagingBlockReason::NestingDepthExceeded {
                    limit_kind: "carrier_nesting_depth",
                    ..
                }
            )));
        }

        #[test]
        fn boundary_verify_candidate_offline_reader_wasm_limit_exceeded_returns_review() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.offline_reader_output_shape,
                &u07.policy_templates.offline_reader_template,
            );
            let bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );
            let shell = offline_shell_from_fixture(&u07);
            let candidate_html = render_offline_html_reader_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &shell,
                MINIMAL_VALID_WASM,
                OfflineReaderLimits::default(),
            )
            .expect("render offline html")
            .html_bytes;

            let renderer = renderer_for_offline_reader(&u07.policy_templates, MINIMAL_VALID_WASM);
            let target = StagingTarget::HtmlOfflineReaderV1 {
                profile: HtmlCarrierProfile::V1,
                shell,
                wasm_bytes: MINIMAL_VALID_WASM.to_vec(),
            };

            let mut tight_limits = StagingLimits::default();
            tight_limits.offline_reader.max_wasm_bytes = MINIMAL_VALID_WASM.len() - 1;

            let req = StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle,
                renderer: &renderer,
                target: &target,
                protected_markers: BTreeSet::new(),
                limits: tight_limits,
            };

            let staged_out = stage_publication(&req).expect("stage_publication");
            assert_eq!(staged_out.verdict(), ReleaseVerdict::Review);
            assert!(
                staged_out.deny_reasons().is_empty(),
                "stage_publication deny_reasons must be empty, got {:?}",
                staged_out.deny_reasons()
            );
            assert!(
                staged_out
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DecodedSizeLimitExceeded { .. })),
                "stage_publication review_reasons must contain DecodedSizeLimitExceeded, got {:?}",
                staged_out.review_reasons()
            );

            let verified_out = verify_and_stage_candidate_bytes(&candidate_html, &req)
                .expect("verify_and_stage_candidate_bytes");
            assert_eq!(
                verified_out.verdict(),
                ReleaseVerdict::Review,
                "verify_and_stage_candidate_bytes must return Review (not Deny); deny={:?} review={:?}",
                verified_out.deny_reasons(),
                verified_out.review_reasons()
            );
            assert!(
                verified_out.deny_reasons().is_empty(),
                "verify_and_stage_candidate_bytes deny_reasons must be empty, got {:?}",
                verified_out.deny_reasons()
            );
            assert!(
                verified_out
                    .review_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::DecodedSizeLimitExceeded { .. })),
                "verify_and_stage_candidate_bytes review_reasons must contain DecodedSizeLimitExceeded, got {:?}",
                verified_out.review_reasons()
            );
        }

        #[test]
        fn boundary_cr3_jsonl_pinned_input_unicode_escaped_marker_and_malformed_json_fail_closed() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let renderer = renderer_for_ken(&u07.policy_templates);

            // Unicode-escape the first character of the synthetic marker so raw byte scan misses it.
            let marker = &u07.synthetic_markers.fallback;
            let first_ch = marker.chars().next().expect("non-empty marker");
            let rest = &marker[first_ch.len_utf8()..];
            let escaped_marker = format!("\\u{:04X}{rest}", u32::from(first_ch));

            // 1. Multi-line JSONL with unicode-escaped marker on line 1 followed by second record.
            let jsonl_first = format!("{{\"leak\":\"{escaped_marker}\"}}\n{{\"ok\":1}}\n");
            let bundle_first = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/history.jsonl",
                jsonl_first.into_bytes(),
                Vec::new(),
            );
            let out_first = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_first,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage jsonl marker line 1");
            assert_eq!(
                out_first.verdict(),
                ReleaseVerdict::Deny,
                "JSONL unicode-escaped marker on line 1 must be denied; deny={:?} review={:?}",
                out_first.deny_reasons(),
                out_first.review_reasons()
            );
            assert!(
                out_first.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::BundlePayload,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "expected BundlePayload SyntheticProtectedMarker on JSONL record 1, got {:?}",
                out_first.deny_reasons()
            );

            // 2. Multi-line JSONL with clean record on line 1 and unicode-escaped marker on line 2.
            let jsonl_second = format!("{{\"ok\":1}}\n{{\"leak\":\"{escaped_marker}\"}}\n");
            let bundle_second = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/history_line2.jsonl",
                jsonl_second.into_bytes(),
                Vec::new(),
            );
            let out_second = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_second,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage jsonl marker line 2");
            assert_eq!(out_second.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_second.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::BundlePayload,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "expected BundlePayload SyntheticProtectedMarker on JSONL record 2, got {:?}",
                out_second.deny_reasons()
            );

            // 3. Clean multi-line JSONL stages cleanly (no false positives).
            let bundle_clean = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/clean_history.jsonl",
                b"{\"id\":1,\"ok\":true}\n{\"id\":2,\"ok\":false}\n".to_vec(),
                Vec::new(),
            );
            let out_clean = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_clean,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage clean jsonl");
            assert_eq!(
                out_clean.verdict(),
                ReleaseVerdict::Allow,
                "clean multi-line JSONL must stage cleanly; deny={:?} review={:?}",
                out_clean.deny_reasons(),
                out_clean.review_reasons()
            );

            // 4. Truncated/malformed JSON-like payload fails closed instead of silently falling back.
            let truncated = format!("{{\"ok\":1}}\n{{\"leak\":\"{escaped_marker}\"");
            let bundle_truncated = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/truncated.jsonl",
                truncated.into_bytes(),
                Vec::new(),
            );
            let out_truncated = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bundle_truncated,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage truncated jsonl");
            assert_eq!(
                out_truncated.verdict(),
                ReleaseVerdict::Deny,
                "truncated JSONL must fail closed; deny={:?} review={:?}",
                out_truncated.deny_reasons(),
                out_truncated.review_reasons()
            );
            assert!(
                out_truncated
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::MalformedStagedCarrier { .. })),
                "expected MalformedStagedCarrier for truncated JSONL, got {:?}",
                out_truncated.deny_reasons()
            );
        }

        #[test]
        fn boundary_cr4_json_scalar_literal_protected_markers_caught_and_ordinary_literals_allowed()
        {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let renderer = renderer_for_ken(&u07.policy_templates);

            // 1. Numeric protected marker inside JSON object must be caught.
            let num_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/scalar_num.json",
                br#"{"secret_account_id":918273645,"ok":true}"#.to_vec(),
                Vec::new(),
            );
            let num_markers = BTreeSet::from(["918273645".to_owned()]);
            let out_num = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &num_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: num_markers,
                limits: StagingLimits::default(),
            })
            .expect("stage numeric scalar marker");
            assert_eq!(
                out_num.verdict(),
                ReleaseVerdict::Deny,
                "numeric JSON scalar matching protected marker must be denied; deny={:?}",
                out_num.deny_reasons()
            );
            assert!(
                out_num.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::BundlePayload,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "expected SyntheticProtectedMarker for numeric literal, got {:?}",
                out_num.deny_reasons()
            );

            // 2. Boolean protected marker inside JSON object must be caught.
            let bool_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/scalar_bool.json",
                br#"{"flag":false}"#.to_vec(),
                Vec::new(),
            );
            let bool_markers = BTreeSet::from(["false".to_owned()]);
            let out_bool = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &bool_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: bool_markers,
                limits: StagingLimits::default(),
            })
            .expect("stage boolean scalar marker");
            assert_eq!(out_bool.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_bool.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::BundlePayload,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "expected SyntheticProtectedMarker for boolean literal, got {:?}",
                out_bool.deny_reasons()
            );

            // 3. Null protected marker inside JSON array must be caught.
            let null_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/scalar_null.json",
                br#"{"items":[null]}"#.to_vec(),
                Vec::new(),
            );
            let null_markers = BTreeSet::from(["null".to_owned()]);
            let out_null = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &null_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: null_markers,
                limits: StagingLimits::default(),
            })
            .expect("stage null scalar marker");
            assert_eq!(out_null.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_null.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::BundlePayload,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "expected SyntheticProtectedMarker for null literal, got {:?}",
                out_null.deny_reasons()
            );

            // 4. Ordinary JSON scalars matching no protected marker remain allowed.
            let ordinary_markers = BTreeSet::from(["999999999".to_owned()]);
            let out_ok = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &num_bundle,
                renderer: &renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: ordinary_markers,
                limits: StagingLimits::default(),
            })
            .expect("stage ordinary json scalars");
            assert_eq!(
                out_ok.verdict(),
                ReleaseVerdict::Allow,
                "ordinary JSON scalars must remain allowed; deny={:?} review={:?}",
                out_ok.deny_reasons(),
                out_ok.review_reasons()
            );
        }

        #[test]
        fn boundary_cr5_html_uppercase_attribute_name_protected_marker_caught_top_level_and_nested()
        {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let query = payroll_query_ir();
            let attr_marker = "SYNTH_UPPER_ATTR_TOKEN";
            let markers = BTreeSet::from([attr_marker.to_owned()]);

            // 1. Top-level inert HTML with uppercase protected marker in attribute name.
            let dec_html = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.inert_html_output_shape,
                &u07.policy_templates.inert_html_template,
            );
            let clean_bundle = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/cells.json",
                br#"{"cells":[]}"#.to_vec(),
                Vec::new(),
            );
            let shell = inert_shell_from_fixture(&u07);
            let rendered_html = render_html_carrier_v2(
                &clean_bundle,
                HtmlCarrierProfile::V1,
                &shell,
                HtmlCarrierLimits::default(),
            )
            .expect("render inert html")
            .html_bytes;
            let html_str = String::from_utf8(rendered_html).expect("utf8 html");
            let tampered_html =
                html_str.replacen("<main", &format!("<main data-{attr_marker}=\"1\""), 1);
            assert_ne!(tampered_html, html_str, "expected <main tag in inert HTML");

            let out_top = verify_and_stage_candidate_bytes(
                tampered_html.as_bytes(),
                &StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec_html,
                    staged_projection: None,
                    bundle: &clean_bundle,
                    renderer: &renderer_for_inert_html(&u07.policy_templates),
                    target: &StagingTarget::HtmlInertV1 {
                        profile: HtmlCarrierProfile::V1,
                        shell,
                    },
                    protected_markers: markers.clone(),
                    limits: StagingLimits::default(),
                },
            )
            .expect("verify tampered top-level html attribute name");
            assert_eq!(out_top.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_top.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::HtmlAttribute,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "top-level HTML uppercase attribute name marker must be detected on HtmlAttribute; got {:?}",
                out_top.deny_reasons()
            );

            // 2. Nested HTML (both valued attribute and boolean attribute) with uppercase marker in name.
            let dec_ken = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let mut allow_renderer = renderer_for_ken(&u07.policy_templates);
            allow_renderer.allow_nested_carriers = true;

            for (label, nested_html) in [
                (
                    "valued_attr",
                    format!(
                        "<!doctype html><html><body><div data-{attr_marker}=\"ok\">clean</div></body></html>"
                    ),
                ),
                (
                    "boolean_attr",
                    format!(
                        "<!doctype html><html><body><div {attr_marker}>clean</div></body></html>"
                    ),
                ),
            ] {
                let outer = build_standalone_baseline_bundle(
                    serde_json::to_vec(&query).expect("query"),
                    "cut/nested_attr_name.html",
                    nested_html.into_bytes(),
                    Vec::new(),
                );
                let out_nested = stage_publication(&StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec_ken,
                    staged_projection: None,
                    bundle: &outer,
                    renderer: &allow_renderer,
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: markers.clone(),
                    limits: StagingLimits::default(),
                })
                .expect("stage nested html uppercase attr name");
                assert_eq!(
                    out_nested.verdict(),
                    ReleaseVerdict::Deny,
                    "{label}: nested HTML uppercase attribute name marker must be denied"
                );
                assert!(
                    out_nested.deny_reasons().iter().any(|r| matches!(
                        r,
                        StagingBlockReason::ProtectedMarkerDetected {
                            surface: SurfaceCategory::NestedFile,
                            violation: SurfaceViolationKind::SyntheticProtectedMarker,
                            ..
                        }
                    )),
                    "{label}: expected NestedFile SyntheticProtectedMarker, got {:?}",
                    out_nested.deny_reasons()
                );
            }
        }

        fn build_wasm_with_custom_section(name: &str, payload: &[u8]) -> Vec<u8> {
            fn push_uleb128(out: &mut Vec<u8>, mut v: usize) {
                loop {
                    let mut byte = u8::try_from(v & 0x7f).expect("7-bit value fits in u8");
                    v >>= 7;
                    if v != 0 {
                        byte |= 0x80;
                    }
                    out.push(byte);
                    if v == 0 {
                        break;
                    }
                }
            }
            let mut section = Vec::new();
            push_uleb128(&mut section, name.len());
            section.extend_from_slice(name.as_bytes());
            section.extend_from_slice(payload);

            let mut wasm = MINIMAL_VALID_WASM.to_vec();
            wasm.push(0x00); // custom section id
            push_uleb128(&mut wasm, section.len());
            wasm.extend_from_slice(&section);
            wasm
        }

        #[test]
        fn boundary_cr2_1_offline_reader_decoded_wasm_protected_marker_and_private_leak_denied() {
            let u07 = load_u07_fixture();
            let u06 = load_u06_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let (dec, proj) = build_staged_projection_for_history(
                &u06,
                &u06.paired_histories.history_alpha,
                &policy,
                &catalog_pair,
                &u07.policy_templates.offline_reader_output_shape,
                &u07.policy_templates.offline_reader_template,
            );
            let bundle = build_bundle_v2_from_staged_projection(&proj, BundleLimitsV2::default())
                .expect("build bundle from projection");
            let shell = offline_shell_from_fixture(&u07);

            // 1. Synthetic protected marker embedded in decoded WASM binary (even when WASM SHA is pinned).
            let marked_wasm = build_wasm_with_custom_section(
                "ken.meta",
                u07.synthetic_markers.nested_file.as_bytes(),
            );
            let marked_renderer = renderer_for_offline_reader(&u07.policy_templates, &marked_wasm);
            let marked_target = StagingTarget::HtmlOfflineReaderV1 {
                profile: HtmlCarrierProfile::V1,
                shell: shell.clone(),
                wasm_bytes: marked_wasm.clone(),
            };
            let marked_req = StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: Some(&proj),
                bundle: &bundle,
                renderer: &marked_renderer,
                target: &marked_target,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            };

            let out_stage = stage_publication(&marked_req).expect("stage marked wasm");
            assert_eq!(
                out_stage.verdict(),
                ReleaseVerdict::Deny,
                "stage_publication must deny protected marker in decoded WASM; deny={:?} review={:?}",
                out_stage.deny_reasons(),
                out_stage.review_reasons()
            );
            assert!(out_stage.staged().is_none());
            assert!(
                out_stage.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::Wasm,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "expected Wasm SyntheticProtectedMarker on stage_publication, got {:?}",
                out_stage.deny_reasons()
            );
            assert!(
                !out_stage
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::ChangedOrUnapprovedReader { .. })),
                "pinned marked WASM must fail due to ProtectedMarkerDetected, not pin mismatch: {:?}",
                out_stage.deny_reasons()
            );

            let rendered_marked = render_offline_html_reader_v2(
                &bundle,
                HtmlCarrierProfile::V1,
                &shell,
                &marked_wasm,
                OfflineReaderLimits::default(),
            )
            .expect("render marked offline html")
            .html_bytes;
            let out_verify = verify_and_stage_candidate_bytes(&rendered_marked, &marked_req)
                .expect("verify marked wasm candidate");
            assert_eq!(out_verify.verdict(), ReleaseVerdict::Deny);
            assert!(out_verify.staged().is_none());
            assert!(
                out_verify.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::Wasm,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "expected Wasm SyntheticProtectedMarker on verify_and_stage_candidate_bytes, got {:?}",
                out_verify.deny_reasons()
            );

            // 2. Private derivation digest from U06 projection embedded in decoded WASM binary.
            let leaked_cut_digest = proj.private_mapping().original_cut_digest();
            let leak_wasm =
                build_wasm_with_custom_section("ken.leak", leaked_cut_digest.as_bytes());
            let leak_renderer = renderer_for_offline_reader(&u07.policy_templates, &leak_wasm);
            let leak_target = StagingTarget::HtmlOfflineReaderV1 {
                profile: HtmlCarrierProfile::V1,
                shell: shell.clone(),
                wasm_bytes: leak_wasm,
            };
            let out_leak = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: Some(&proj),
                bundle: &bundle,
                renderer: &leak_renderer,
                target: &leak_target,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage private-leak wasm");
            assert_eq!(out_leak.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_leak.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::Wasm,
                        violation: SurfaceViolationKind::PrivateDerivationLeak,
                        ..
                    }
                )),
                "expected Wasm PrivateDerivationLeak, got {:?}",
                out_leak.deny_reasons()
            );

            // 3. Clean WASM containing incidental URL/token-like ASCII bytes must NOT false-positive.
            let benign_wasm = build_wasm_with_custom_section(
                "name",
                b"https://example.invalid token=abc bearer xyz password=123",
            );
            let benign_renderer = renderer_for_offline_reader(&u07.policy_templates, &benign_wasm);
            let benign_target = StagingTarget::HtmlOfflineReaderV1 {
                profile: HtmlCarrierProfile::V1,
                shell,
                wasm_bytes: benign_wasm,
            };
            let out_benign = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: Some(&proj),
                bundle: &bundle,
                renderer: &benign_renderer,
                target: &benign_target,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage benign wasm");
            assert_eq!(
                out_benign.verdict(),
                ReleaseVerdict::Allow,
                "binary WASM must not false-positive on text credential/URL heuristics; deny={:?} review={:?}",
                out_benign.deny_reasons(),
                out_benign.review_reasons()
            );
            assert_complete_contiguous_byte_accounting(
                out_benign.staged().expect("benign wasm staged"),
            );
        }

        #[test]
        fn boundary_cr2_2_nested_html_inert_json_script_unicode_escaped_markers_denied() {
            let u07 = load_u07_fixture();
            let catalog_pair = synthetic_payroll_catalog_pair();
            let policy = build_staging_policy(&catalog_pair, &u07.policy_templates);
            let markers = all_synthetic_markers(&u07.synthetic_markers);
            let query = payroll_query_ir();
            let dec = evaluate_disclosure(
                &policy,
                &catalog_pair,
                &query,
                ReleaseMode::RestrictedAggregate,
                AUDIENCE_RESTRICTED,
                &u07.policy_templates.ken_binary_output_shape,
                &u07.policy_templates.ken_binary_template,
            );
            let mut allow_renderer = renderer_for_ken(&u07.policy_templates);
            allow_renderer.allow_nested_carriers = true;

            // Unicode-escape the first character of the synthetic marker so raw text scan misses it.
            let marker = &u07.synthetic_markers.nested_file;
            let first_ch = marker.chars().next().expect("non-empty marker");
            let rest = &marker[first_ch.len_utf8()..];
            let escaped_marker = format!("\\u{:04X}{rest}", u32::from(first_ch));

            // 1. JSON-escaped protected marker inside nested inert <script type="application/json">.
            let cases = [
                (
                    "application_json_object",
                    format!(
                        "<!doctype html><html><body><script type=\"application/json\">{{\"leak\":\"{escaped_marker}\"}}</script></body></html>"
                    ),
                ),
                (
                    "application_ld_json_with_charset",
                    format!(
                        "<!doctype html><html><body><script type=\"application/ld+json; charset=utf-8\">[\"{escaped_marker}\"]</script></body></html>"
                    ),
                ),
                (
                    "application_ndjson_jsonl_line2",
                    format!(
                        "<!doctype html><html><body><script type=\"application/x-ndjson\">{{\"ok\":1}}\n{{\"leak\":\"{escaped_marker}\"}}\n</script></body></html>"
                    ),
                ),
            ];
            for (label, nested_html) in cases {
                let outer = build_standalone_baseline_bundle(
                    serde_json::to_vec(&query).expect("query"),
                    "cut/nested_inert_json_escaped.html",
                    nested_html.into_bytes(),
                    Vec::new(),
                );
                let out = stage_publication(&StagingRequest {
                    policy: &policy,
                    disclosure_decision: &dec,
                    staged_projection: None,
                    bundle: &outer,
                    renderer: &allow_renderer,
                    target: &StagingTarget::KenBinaryV2,
                    protected_markers: markers.clone(),
                    limits: StagingLimits::default(),
                })
                .expect("stage nested html inert json script");
                assert_eq!(
                    out.verdict(),
                    ReleaseVerdict::Deny,
                    "{label}: JSON-escaped marker inside nested inert JSON script must be denied; deny={:?} review={:?}",
                    out.deny_reasons(),
                    out.review_reasons()
                );
                assert!(
                    out.deny_reasons().iter().any(|r| matches!(
                        r,
                        StagingBlockReason::ProtectedMarkerDetected {
                            surface: SurfaceCategory::NestedFile,
                            violation: SurfaceViolationKind::SyntheticProtectedMarker,
                            ..
                        }
                    )),
                    "{label}: expected NestedFile SyntheticProtectedMarker, got {:?}",
                    out.deny_reasons()
                );
            }

            // 2. JSON-escaped private URL inside nested inert <script type="application/json">.
            let escaped_url_html = "<!doctype html><html><body><script type=\"application/json\">{\"url\":\"https:\\u002f\\u002fprivate.internal/report\"}</script></body></html>";
            let outer_url = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_inert_json_url.html",
                escaped_url_html.as_bytes().to_vec(),
                Vec::new(),
            );
            let out_url = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_url,
                renderer: &allow_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage nested html inert json escaped url");
            assert_eq!(out_url.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_url.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::NestedFile,
                        violation: SurfaceViolationKind::PrivateOrExternalUrl,
                        ..
                    }
                )),
                "expected NestedFile PrivateOrExternalUrl, got {:?}",
                out_url.deny_reasons()
            );

            // 3. Raw-text checks retained on malformed <script type="application/json"> AND fails closed.
            let malformed_json_html = format!(
                "<!doctype html><html><body><script type=\"application/json\">{{\"leak\":\"{marker}\"</script></body></html>"
            );
            let outer_malformed = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_inert_json_malformed.html",
                malformed_json_html.into_bytes(),
                Vec::new(),
            );
            let out_malformed = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_malformed,
                renderer: &allow_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: StagingLimits::default(),
            })
            .expect("stage nested html malformed json script");
            assert_eq!(out_malformed.verdict(), ReleaseVerdict::Deny);
            assert!(
                out_malformed.deny_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::ProtectedMarkerDetected {
                        surface: SurfaceCategory::NestedFile,
                        violation: SurfaceViolationKind::SyntheticProtectedMarker,
                        ..
                    }
                )),
                "raw-text marker check must remain active on malformed JSON script; got {:?}",
                out_malformed.deny_reasons()
            );
            assert!(
                out_malformed
                    .deny_reasons()
                    .iter()
                    .any(|r| matches!(r, StagingBlockReason::MalformedStagedCarrier { .. })),
                "malformed <script type=\"application/json\"> must fail closed; got {:?}",
                out_malformed.deny_reasons()
            );

            // 4. Deep JSON inside nested inert <script type="application/json"> respects max_json_depth.
            let deep_json_html = "<!doctype html><html><body><script type=\"application/json\">[[[[[[1]]]]]]</script></body></html>";
            let outer_deep = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_inert_json_deep.html",
                deep_json_html.as_bytes().to_vec(),
                Vec::new(),
            );
            let tight_json_limits = StagingLimits {
                max_json_depth: 5,
                ..StagingLimits::default()
            };
            let out_deep = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_deep,
                renderer: &allow_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers.clone(),
                limits: tight_json_limits,
            })
            .expect("stage nested html deep json script");
            assert_eq!(out_deep.verdict(), ReleaseVerdict::Review);
            assert!(
                out_deep.review_reasons().iter().any(|r| matches!(
                    r,
                    StagingBlockReason::NestingDepthExceeded {
                        limit_kind: "json_depth",
                        ..
                    }
                )),
                "expected json_depth NestingDepthExceeded, got review={:?} deny={:?}",
                out_deep.review_reasons(),
                out_deep.deny_reasons()
            );

            // 5. Clean <script type="application/json"> in nested HTML still stages cleanly.
            let clean_json_html = "<!doctype html><html><body><script type=\"application/json\">{\"ok\":true,\"count\":42}</script></body></html>";
            let outer_clean = build_standalone_baseline_bundle(
                serde_json::to_vec(&query).expect("query"),
                "cut/nested_inert_json_clean.html",
                clean_json_html.as_bytes().to_vec(),
                Vec::new(),
            );
            let out_clean = stage_publication(&StagingRequest {
                policy: &policy,
                disclosure_decision: &dec,
                staged_projection: None,
                bundle: &outer_clean,
                renderer: &allow_renderer,
                target: &StagingTarget::KenBinaryV2,
                protected_markers: markers,
                limits: StagingLimits::default(),
            })
            .expect("stage nested html clean json script");
            assert_eq!(
                out_clean.verdict(),
                ReleaseVerdict::Allow,
                "clean nested inert JSON script must stage cleanly; deny={:?} review={:?}",
                out_clean.deny_reasons(),
                out_clean.review_reasons()
            );
        }

        fn encode_std_base64(input: &[u8]) -> String {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
            for chunk in input.chunks(3) {
                let b0 = u32::from(chunk[0]);
                let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
                let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
                out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
                out.push(if chunk.len() > 1 {
                    char::from(TABLE[((n >> 6) & 0x3f) as usize])
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    char::from(TABLE[(n & 0x3f) as usize])
                } else {
                    '='
                });
            }
            out
        }
    }
}
